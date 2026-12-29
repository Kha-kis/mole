"""
MOLE Configuration Management
"""

import ipaddress
import os
import re
import subprocess
import math
from urllib.parse import urlsplit
from pathlib import Path
from typing import Dict, Any, List, Tuple

from .constants import (
    DEFAULT_CONFIG_FILE,
    DEFAULT_CONFIG_DIR,
    DEFAULT_STATE_DIR,
    DEFAULT_WG_CONF,
    DEFAULT_PROTON_CLIENT_VERSION,
)
from .instance import CONFIG_ROOT, configure_instance, read_private


def exit_observation_count(config) -> int:
    value = config.get('PROTON_EXIT_OBSERVATIONS', '1')
    if value not in ('1', '2'):
        raise ValueError('PROTON_EXIT_OBSERVATIONS must be 1 or 2')
    return int(value)


def validate_proton_client_version(value: str) -> str:
    """Only a plain numeric release may enter the fixed provider identity."""
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', value):
        raise ValueError('PROTON_CLIENT_VERSION must be a numeric major.minor.patch release')
    return value


def load_config(config_path: str = DEFAULT_CONFIG_FILE) -> Dict[str, str]:
    """Load configuration from config file and environment variables"""
    config = {}

    # Load from config file
    config_file = Path(config_path)
    if config_file.exists():
        named = CONFIG_ROOT in config_file.absolute().parents
        with (read_private(config_file.absolute()) if named else open(config_file)) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    key, _, value = line.partition('=')
                    config[key.strip()] = value.strip()

    # Environment variables override config file
    for key in config.keys():
        if key in os.environ:
            config[key] = os.environ[key]

    # Also check for any MOLE_ prefixed env vars
    for key, value in os.environ.items():
        if key.startswith('MOLE_'):
            config[key[5:]] = value  # Strip MOLE_ prefix

    return config


class Config:
    """Application configuration"""
    def __init__(self, config_path: str = DEFAULT_CONFIG_FILE):
        self.instance, self._data = configure_instance(config_path, load_config(config_path))

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def get_int(self, key: str, default: int = 0) -> int:
        try:
            return int(self._data.get(key, default))
        except (ValueError, TypeError):
            return default

    @property
    def vpn_provider(self) -> str:
        return self.get('VPN_PROVIDER', 'pia')

    @property
    def proton_connection_mode(self) -> str:
        value = self.get('PROTON_CONNECTION_MODE', 'api')
        if value not in ('api', 'provisioned'):
            raise ValueError('PROTON_CONNECTION_MODE must be api or provisioned')
        return value

    @property
    def proton_profile_dir(self) -> str:
        value = self.get('PROTON_PROFILE_DIR', str(Path(self.state_dir) / 'profiles'))
        if (not isinstance(value, str) or not Path(value).is_absolute() or
                '..' in Path(value).parts or any(ord(c) < 33 or ord(c) == 127 for c in value)):
            raise ValueError('PROTON_PROFILE_DIR must be an absolute trusted directory')
        return value

    @property
    def proton_client_version(self) -> str:
        return validate_proton_client_version(self.get('PROTON_CLIENT_VERSION', DEFAULT_PROTON_CLIENT_VERSION))

    @property
    def proton_recovery_mode(self) -> str:
        value = self.get('PROTON_RECOVERY_MODE', 'legacy')
        if value not in ('legacy', 'validated'):
            raise ValueError('PROTON_RECOVERY_MODE must be legacy or validated')
        return value

    def _bounded_int(self, key, default, minimum, maximum):
        value = self.get(key, str(default))
        if not isinstance(value, str) or not re.fullmatch(r'[0-9]+', value):
            raise ValueError(key + ' must be an integer')
        number = int(value)
        if not minimum <= number <= maximum:
            raise ValueError(key + ' is outside its allowed range')
        return number

    @property
    def proton_discovery_max_age(self) -> int:
        return self._bounded_int('PROTON_DISCOVERY_MAX_AGE', 86400, 0, 86400)

    @property
    def proton_recovery_cycle_timeout(self) -> int:
        return self._bounded_int('PROTON_RECOVERY_CYCLE_TIMEOUT', 300, 120, 600)

    @property
    def proton_boot_clock_wait_seconds(self) -> int:
        return self._bounded_int('PROTON_BOOT_CLOCK_WAIT_SECONDS', 35, 0, 45)

    def validate_proton_recovery(self):
        observations = exit_observation_count(self)
        self.proton_discovery_max_age
        self.proton_recovery_cycle_timeout
        profile = self.vpn_provider.lower() in ('proton', 'protonvpn') and self.proton_connection_mode == 'provisioned'
        if profile:
            self.proton_profile_dir
            self.proton_boot_clock_wait_seconds
        if not profile and self.proton_recovery_mode == 'legacy':
            if observations == 2:
                raise ValueError('Two exit observations require validated Proton recovery')
            return
        if self.vpn_provider.lower() not in ('proton', 'protonvpn') or (not profile and not self.proton_failover_enabled):
            raise ValueError('Validated recovery requires Proton and explicit approved-list failover')
        self.validate_proton_failover()
        for key in ('PROTON_EXIT_VALIDATOR', 'PROTON_VALIDATION_CGROUP_ROOT'):
            path = self.get(key, '')
            if (not isinstance(path, str) or not path.startswith('/') or
                    '..' in Path(path).parts or any(ord(c) < 33 or ord(c) == 127 for c in path)):
                raise ValueError(key + ' must be an absolute path without control characters')

    @property
    def proton_failover_enabled(self) -> bool:
        value = self.get('PROTON_FAILOVER_ENABLED', 'false').lower()
        if value not in ('true', 'false', '1', '0', 'yes', 'no', 'on', 'off'):
            raise ValueError('PROTON_FAILOVER_ENABLED must be a boolean')
        return value in ('true', '1', 'yes', 'on')

    @property
    def proton_failover_servers(self) -> List[str]:
        return [name.strip() for name in self.get('PROTON_FAILOVER_SERVERS', '').split(',') if name.strip()]

    @property
    def proton_failover_cooldown(self) -> float:
        try:
            value = float(self.get('PROTON_FAILOVER_COOLDOWN', '900'))
            if not math.isfinite(value) or not 900 <= value <= 86400:
                raise ValueError
            return value
        except (TypeError, ValueError):
            raise ValueError('PROTON_FAILOVER_COOLDOWN must be between 900 and 86400 seconds') from None

    @property
    def proton_failover_max_attempts(self) -> int:
        try:
            value = int(self.get('PROTON_FAILOVER_MAX_ATTEMPTS', '3'))
            if not 1 <= value <= 3:
                raise ValueError
            return value
        except (TypeError, ValueError):
            raise ValueError('PROTON_FAILOVER_MAX_ATTEMPTS must be between 1 and 3') from None

    def validate_proton_failover(self):
        if self.proton_failover_enabled:
            from .recovery import ApprovedServerPolicy
            self.proton_failover_max_attempts
            ApprovedServerPolicy(self.proton_failover_servers, self.get('PROTON_SERVER', '').strip(),
                                 self.proton_failover_cooldown)

    @property
    def vpn_ready_timeout(self) -> float:
        try:
            value = float(self.get('VPN_READY_TIMEOUT', '30'))
            if not math.isfinite(value) or not 1 <= value <= 120:
                raise ValueError
            return value
        except (TypeError, ValueError):
            raise ValueError('VPN_READY_TIMEOUT must be between 1 and 120 seconds') from None

    @property
    def vpn_ready_probes(self) -> List[str]:
        urls = self.get('VPN_READY_PROBES', 'https://www.cloudflare.com/,https://www.wikipedia.org/').split(',')
        if len(urls) != 2 or len(set(urls)) != 2:
            raise ValueError('VPN_READY_PROBES requires two distinct public HTTPS URLs')
        try:
            for url in urls:
                parsed = urlsplit(url)
                host = parsed.hostname or ''
                if (parsed.scheme != 'https' or parsed.username or parsed.password or parsed.query or
                        parsed.fragment or not host or '.' not in host or host.endswith(('.local', '.localhost', '.internal')) or
                        parsed.port not in (None, 443) or any(c.isspace() or ord(c) < 32 for c in url)):
                    raise ValueError
                try:
                    address = ipaddress.ip_address(host)
                except ValueError:
                    pass
                else:
                    if not address.is_global:
                        raise ValueError
            return urls
        except ValueError:
            raise ValueError('VPN_READY_PROBES requires public HTTPS URLs without credentials, query or fragment') from None

    @property
    def netns(self) -> str:
        return self.get('NETNS_NAME', 'vpn')

    @property
    def veth_host_ip(self) -> str:
        return self.get('VETH_HOST_IP', '10.200.200.1')

    @property
    def veth_vpn_ip(self) -> str:
        return self.get('VETH_VPN_IP', '10.200.200.2')

    @property
    def host_interface(self) -> str:
        return self.get('HOST_INTERFACE', 'eth0')

    @property
    def wg_conf(self) -> str:
        return self.get('WG_CONF', DEFAULT_WG_CONF)

    @property
    def wg_dns_in_conf(self) -> bool:
        """
        Whether to emit `DNS = ...` into the generated WireGuard config.

        Default: False. With the default netns layout, DNS is configured via
        the static /etc/netns/<NS>/resolv.conf bind mount (which appears as
        /etc/resolv.conf inside the namespace), so a `DNS = ...` line in the
        WG conf is redundant.

        It is also harmful by default: with the bind mount in place,
        `/run/resolvconf/resolv.conf` is non-replaceable via mv, and wg-quick's
        resolvconf hook fails with `mv: cannot move ...: Device or resource
        busy`. The wg-quick failure tears the interface down and forces a
        full watchdog recovery cycle (3 health-check failures = ~3 minute
        outage), repeated daily on the renewal schedule.

        Set to True only when running mole without netns isolation and you
        want wg-quick's resolvconf integration to manage system DNS.
        """
        val = self.get('WG_DNS_IN_CONF', 'false').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def config_dir(self) -> str:
        return self.get('CONFIG_DIR', DEFAULT_CONFIG_DIR)

    @property
    def state_dir(self) -> str:
        return self.get('STATE_DIR', DEFAULT_STATE_DIR)

    @property
    def port_forward(self) -> bool:
        val = self.get('PORT_FORWARD', 'true').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def torrent_client(self) -> str:
        return self.get('TORRENT_CLIENT', 'qbittorrent')

    @property
    def qb_api_url(self) -> str:
        # Build URL from components if QB_PORT is set, otherwise use legacy QB_API_URL
        port = self.get('QB_PORT', '')
        if port:
            return f"http://{self.veth_vpn_ip}:{port}/api/v2/app"
        return self.get('QB_API_URL', 'http://localhost:8080/api/v2/app')

    @property
    def qb_port(self) -> int:
        # Get from QB_PORT, or extract from QB_API_URL for backwards compatibility
        port = self.get('QB_PORT', '')
        if port:
            try:
                return int(port)
            except ValueError:
                pass  # Fall through to try QB_API_URL or default
        # Try to extract from QB_API_URL
        url = self.get('QB_API_URL', '')
        match = re.search(r':(\d+)(?:/|$)', url)
        if match:
            return int(match.group(1))
        return 8080

    @property
    def qb_user(self) -> str:
        return self.get('QB_USER', '')

    @property
    def qb_dns_resolv_conf(self) -> str:
        """Optional mandatory resolver bind for the generated qBittorrent unit."""
        value = self.get('QB_DNS_RESOLV_CONF', '').strip()
        if value:
            namespace = self.netns
            if (not re.fullmatch(r'[A-Za-z0-9_.-]+', namespace)
                    or namespace in ('.', '..')):
                raise ValueError('QB_DNS_RESOLV_CONF requires a valid NETNS_NAME')
        if value == 'auto':
            value = f'/etc/netns/{namespace}/resolv.conf'
        if value and (not value.startswith('/') or any(
                char.isspace() or ord(char) < 32 or ord(char) == 127
                or char in ":%\\\"'" for char in value)):
            raise ValueError(
                'QB_DNS_RESOLV_CONF must be auto or an absolute path without '
                'whitespace, control characters, colons, percent signs, quotes or backslashes'
            )
        return value

    @property
    def qb_api_auth_file(self) -> str:
        """File containing Basic credentials for Mole's qBittorrent API calls."""
        return self.get(
            'QB_API_AUTH_FILE',
            self.qb_passthrough_upstream_auth_file,
        ).strip()

    @property
    def qb_passthrough_bind(self) -> str:
        # Address the passthrough listener binds on. Default 127.0.0.1
        # (host-only). Set to a Docker bridge gateway to allow containers on
        # that bridge to connect directly.
        return self.get('QB_PASSTHROUGH_BIND', '127.0.0.1')

    @property
    def qb_passthrough_mode(self) -> str:
        """Passthrough implementation used for qBittorrent's Web API."""
        return self.get('QB_PASSTHROUGH_MODE', 'socat').strip().lower()

    @property
    def qb_passthrough_allowed_cidrs(self) -> str:
        """Source networks allowed to use the Nginx passthrough."""
        return self.get('QB_PASSTHROUGH_ALLOWED_CIDRS', '').strip()

    @property
    def qb_passthrough_upstream_auth_file(self) -> str:
        """File containing the qBittorrent username and password."""
        return self.get('QB_PASSTHROUGH_UPSTREAM_AUTH_FILE', '').strip()

    @property
    def qb_api_timeout(self) -> int:
        # qBittorrent's WebUI is single-threaded for some operations and at
        # high torrent counts (10k+) can pause for several seconds during
        # internal sweeps. 5s was producing spurious hourly ERRORs; 15s is
        # tolerant of the realistic worst case without masking real outages.
        return self.get_int('QB_API_TIMEOUT', 15)

    @property
    def renewal_interval(self) -> int:
        # Default 7 days. Each renewal tears down and re-establishes the
        # WG tunnel, which is a ~5-10s outage; the post-PR-15 NAT-PMP
        # keepalive keeps the port forward alive between renewals so the
        # daily-renewal-as-a-port-forward-refresh pattern is no longer
        # load-bearing. Operators who want more aggressive re-validation
        # of cert/server health can lower this; lower bound 1h is checked
        # by validate_config().
        return self.get_int('RENEWAL_INTERVAL', 604800)

    @property
    def keepalive_interval(self) -> int:
        """Seconds between port-forward keepalive refreshes.

        Provider-aware default: ProtonVPN's NAT-PMP mapping has a ~60s
        TTL and must refresh roughly every 45 seconds, so a Proton-on-
        default config without an explicit value would otherwise have
        its port forward expire 15 seconds after each `mole init` and
        stay broken until the next renewal. PIA uses a long-lived
        signed-payload model where 900s is plenty.

        Operators who set KEEPALIVE_INTERVAL explicitly (e.g. via the
        `mole init` wizard, which writes 45 for Proton + port_forward)
        keep their configured value -- the provider-aware fallback
        only fires when no explicit value is set. validate_config
        still warns at startup if the chosen value is wrong for the
        configured provider.
        """
        explicit = self.get('KEEPALIVE_INTERVAL', '').strip()
        if explicit:
            try:
                return int(explicit)
            except ValueError:
                pass  # fall through to default
        provider = (self.vpn_provider or '').strip().lower()
        if provider == 'proton':
            return 45
        return 900

    @property
    def watchdog_interval(self) -> int:
        return self.get_int('WATCHDOG_INTERVAL', 60)

    @property
    def watchdog_max_failures(self) -> int:
        return self.get_int('WATCHDOG_MAX_FAILURES', 3)

    # HTTP Control API
    @property
    def http_api_enabled(self) -> bool:
        val = self.get('HTTP_API_ENABLED', 'false').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def http_api_port(self) -> int:
        return self.get_int('HTTP_API_PORT', 8080)

    @property
    def http_api_bind(self) -> str:
        # API runs IN namespace, 0.0.0.0 makes it accessible from host via veth
        return self.get('HTTP_API_BIND', '0.0.0.0')

    @property
    def http_api_key(self) -> str:
        return self.get('HTTP_API_KEY', '')

    @property
    def http_api_require_auth(self) -> str:
        """
        Tri-state policy for whether HTTP_API_KEY must be set:

          - 'true'  : key is required regardless of bind address
          - 'false' : key is never required (legacy unauthenticated mode;
                      foot-gun if you bind non-loopback)
          - 'auto'  : (default) require a key whenever the API is bound to
                      a non-loopback address. Loopback-only binds without
                      a key are allowed.

        Aliases accepted: 1/yes/on for true, 0/no/off for false. Anything
        else (including the empty string) resolves to 'auto'.
        """
        val = (self.get('HTTP_API_REQUIRE_AUTH', 'auto') or '').strip().lower()
        if val in ('true', '1', 'yes', 'on'):
            return 'true'
        if val in ('false', '0', 'no', 'off'):
            return 'false'
        return 'auto'

    def http_api_auth_required(self) -> bool:
        """Returns True if the current configuration requires HTTP_API_KEY."""
        mode = self.http_api_require_auth
        if mode == 'true':
            return True
        if mode == 'false':
            return False
        # auto: required iff bound non-loopback
        bind_addr = (self.http_api_bind or '').strip()
        return bind_addr not in ('127.0.0.1', 'localhost', '::1', '[::1]')

    # HTTP Proxy
    @property
    def proxy_enabled(self) -> bool:
        val = self.get('PROXY_ENABLED', 'false').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def proxy_port(self) -> int:
        return self.get_int('PROXY_PORT', 8888)

    @property
    def proxy_bind(self) -> str:
        # Proxy runs IN namespace, 0.0.0.0 makes it accessible from host via veth
        return self.get('PROXY_BIND', '0.0.0.0')

    @property
    def proxy_user(self) -> str:
        return self.get('PROXY_USER', 'mole')

    @property
    def proxy_pass(self) -> str:
        return self.get('PROXY_PASS', '')

    # DNS over TLS
    @property
    def dot_enabled(self) -> bool:
        val = self.get('DOT_ENABLED', 'false').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def dot_port(self) -> int:
        return self.get_int('DOT_PORT', 53)

    @property
    def dot_bind(self) -> str:
        # DNS server runs IN namespace, serves apps in namespace
        # 127.0.0.1 for namespace-local, 0.0.0.0 to also serve host via veth
        return self.get('DOT_BIND', '127.0.0.1')

    @property
    def dot_upstream(self) -> str:
        return self.get('DOT_UPSTREAM', 'cloudflare')

    @property
    def dot_custom_server(self) -> str:
        return self.get('DOT_CUSTOM_SERVER', '')

    @property
    def dot_custom_sni(self) -> str:
        """
        Optional SNI hostname for the `custom` DoT upstream.

        When DOT_UPSTREAM=custom, the SNI sent during the TLS handshake
        normally matches the connect target from DOT_CUSTOM_SERVER. That
        forces the connect target to be a hostname for cert validation,
        which creates a bootstrap-circular dependency if the resolver
        doing the lookup *is* the listener being started.

        Setting DOT_CUSTOM_SNI to the cert hostname while leaving
        DOT_CUSTOM_SERVER as a literal IP:port lets you connect by IP
        (no DNS) but still validate against the upstream's certificate.
        Empty (default) preserves the prior behavior.
        """
        return self.get('DOT_CUSTOM_SNI', '')

    @property
    def dot_block_ads(self) -> bool:
        val = self.get('DOT_BLOCK_ADS', 'true').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def dot_block_malware(self) -> bool:
        val = self.get('DOT_BLOCK_MALWARE', 'true').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def dot_block_tracking(self) -> bool:
        val = self.get('DOT_BLOCK_TRACKING', 'false').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def dot_caching(self) -> bool:
        """Enable DNS response caching for improved performance"""
        val = self.get('DOT_CACHING', 'true').lower()
        return val in ('true', '1', 'yes', 'on')

    @property
    def dot_cache_ttl(self) -> int:
        """Maximum cache TTL in seconds (0 = use response TTL)"""
        return self.get_int('DOT_CACHE_TTL', 0)

    @property
    def dot_update_period(self) -> int:
        """Blocklist update period in seconds (0 = disabled, default 24h)"""
        val = self.get('DOT_UPDATE_PERIOD', '86400')  # 24 hours
        # Parse time strings like "24h", "1d", "30m"
        val = val.strip().lower()
        if val.endswith('h'):
            return int(val[:-1]) * 3600
        elif val.endswith('d'):
            return int(val[:-1]) * 86400
        elif val.endswith('m'):
            return int(val[:-1]) * 60
        return int(val)

    @property
    def dot_upstreams(self) -> List[str]:
        """Ordered list of upstream DNS providers. Accepts the same values as
        DOT_UPSTREAM (named preset or 'custom') as a comma-separated list.
        Rotated on failover."""
        raw = self.get('DOT_UPSTREAM', 'cloudflare')
        return [u.strip() for u in raw.split(',') if u.strip()]

    @property
    def dot_pool_size(self) -> int:
        """Persistent TLS connections per upstream. Higher = more parallelism
        absorbed before queueing; 2 is plenty for most workloads."""
        return max(1, self.get_int('DOT_POOL_SIZE', 2))

    @property
    def dot_query_timeout(self) -> float:
        """Per-attempt upstream query timeout, seconds. Applies to the whole
        send+receive cycle (not per-stage)."""
        try:
            return max(0.1, float(self.get('DOT_QUERY_TIMEOUT', '2.0')))
        except (ValueError, TypeError):
            return 2.0

    @property
    def dot_query_retries(self) -> int:
        """Retries per upstream before failing over to the next upstream.
        Total attempts = (retries + 1) * len(dot_upstreams)."""
        return max(0, self.get_int('DOT_QUERY_RETRIES', 2))

    @property
    def dot_retry_backoff_ms(self) -> int:
        """Bounded delay between retries, milliseconds."""
        return max(0, self.get_int('DOT_RETRY_BACKOFF_MS', 200))

    # Hooks
    @property
    def post_connect_hook(self) -> str:
        """Script to run after VPN connects (runs in namespace)"""
        return self.get('POST_CONNECT_HOOK', '')

    @property
    def post_disconnect_hook(self) -> str:
        """Script to run before VPN disconnects"""
        return self.get('POST_DISCONNECT_HOOK', '')


def validate_config(config_path: str = DEFAULT_CONFIG_FILE) -> Tuple[bool, List[str]]:
    """Validate configuration file and return (is_valid, list of errors/warnings)"""
    errors = []
    warnings = []

    config_file = Path(config_path)

    # Check if config file exists
    if not config_file.exists():
        errors.append(f"Config file not found: {config_path}")
        return False, errors

    # Load config
    try:
        config = Config(config_path)
    except Exception as e:
        errors.append(f"Failed to parse config: {e}")
        return False, errors

    try:
        config.validate_proton_recovery()
    except ValueError as exc:
        errors.append(str(exc))

    # Required fields for PIA
    for setting in ('vpn_ready_timeout', 'vpn_ready_probes'):
        try:
            getattr(config, setting)
        except ValueError as exc:
            errors.append(str(exc))
    if config.vpn_provider.lower() == 'pia':
        if not config.get('PIA_USER') or config.get('PIA_USER') == 'your_username':
            errors.append("PIA_USER is not set or still has default value")
        if not config.get('PIA_PASS') or config.get('PIA_PASS') == 'your_password':
            errors.append("PIA_PASS is not set or still has default value")

        # Validate credentials don't contain dangerous characters
        for key in ['PIA_USER', 'PIA_PASS']:
            value = config.get(key, '')
            if value:
                # Check for control characters, null bytes, or newlines
                if any(ord(c) < 32 or ord(c) == 127 for c in value):
                    errors.append(f"{key} contains invalid control characters")
                # Check for overly long credentials (prevent DoS/buffer issues)
                if len(value) > 256:
                    errors.append(f"{key} is too long (max 256 characters)")

        # Validate PIA_REGION (supports comma-separated fallback list)
        region_str = config.get('PIA_REGION', '')
        if not region_str:
            warnings.append("PIA_REGION not set - will auto-detect on first run")
        else:
            regions = [r.strip() for r in region_str.split(',') if r.strip()]
            if not regions:
                warnings.append("PIA_REGION is empty - will auto-detect on first run")
            elif len(regions) > 1:
                warnings.append(f"Using fallback regions: {', '.join(regions)}")

        # Validate PIA_SERVER if set (optional)
        server_hostname = config.get('PIA_SERVER', '').strip()
        if server_hostname:
            warnings.append(f"Using specific server: {server_hostname}")

        # Validate PIA_DIP_TOKEN if set (optional)
        dip_token = config.get('PIA_DIP_TOKEN', '').strip()
        if dip_token:
            warnings.append("Using Dedicated IP token")
            if not dip_token.startswith('dip_'):
                warnings.append("PIA_DIP_TOKEN should start with 'dip_' - verify token format")

        # Validate PIA_MAX_LATENCY if set (optional)
        max_latency = config.get('PIA_MAX_LATENCY', '').strip()
        if max_latency:
            try:
                lat_val = int(max_latency)
                if lat_val < 0:
                    errors.append("PIA_MAX_LATENCY must be a positive number")
                elif lat_val > 0 and lat_val < 10:
                    warnings.append(f"PIA_MAX_LATENCY ({lat_val}ms) is very low - may exclude all servers")
                else:
                    warnings.append(f"Server selection limited to <{lat_val}ms latency")
            except ValueError:
                errors.append(f"PIA_MAX_LATENCY must be a number, got: {max_latency}")

        # Check CA cert exists
        ca_cert = Path(config.config_dir) / "providers" / "pia-ca.crt"
        if not ca_cert.exists():
            errors.append(f"PIA CA certificate not found: {ca_cert}")

    # Profile mode never validates account credentials or imports the optional SDK.
    proton_profile_mode = (config.vpn_provider.lower() in ('proton', 'protonvpn') and
                           config.get('PROTON_CONNECTION_MODE', 'api') == 'provisioned')
    if proton_profile_mode:
        try:
            from .profiles import ProfileStore
            ProfileStore(Path(config.proton_profile_dir), os.geteuid())
        except (ValueError, OSError):
            errors.append('Provisioned profile store is missing or not private/trusted')
        if config.port_forward:
            result = subprocess.run(['which', 'natpmpc'], capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                errors.append('natpmpc not installed (required for port forwarding)')

    # Existing API-backed configurations retain their original requirements.
    if config.vpn_provider.lower() in ('proton', 'protonvpn') and not proton_profile_mode:
        warnings.append('Proton account API mode is retained for compatibility; migrate to provisioned profiles')
        try:
            config.proton_client_version
            config.validate_proton_failover()
        except ValueError as exc:
            errors.append(str(exc))
        if not config.get('PROTON_USER'):
            errors.append("PROTON_USER is not set")
        if not config.get('PROTON_PASS'):
            errors.append("PROTON_PASS is not set")

        # Validate credentials don't contain dangerous characters
        for key in ['PROTON_USER', 'PROTON_PASS']:
            value = config.get(key, '')
            if value:
                if any(ord(c) < 32 or ord(c) == 127 for c in value):
                    errors.append(f"{key} contains invalid control characters")
                if len(value) > 256:
                    errors.append(f"{key} is too long (max 256 characters)")

        # Validate PROTON_COUNTRY if set (supports comma-separated fallback list)
        country_str = config.get('PROTON_COUNTRY', '').strip()
        if country_str:
            countries = [c.strip().upper() for c in country_str.split(',') if c.strip()]
            if not countries:
                warnings.append("PROTON_COUNTRY is empty")
            else:
                for country in countries:
                    if len(country) != 2:
                        warnings.append(f"PROTON_COUNTRY should be 2-letter codes (e.g., US, CH), got: {country}")
                        break
                else:
                    if len(countries) > 1:
                        warnings.append(f"Using fallback countries: {', '.join(countries)}")
                    else:
                        warnings.append(f"Using country filter: {countries[0]}")

        # Validate PROTON_SERVER if set
        server = config.get('PROTON_SERVER', '').strip()
        if server:
            warnings.append(f"Using specific server: {server}")

        # Validate PROTON_MAX_LATENCY if set
        max_latency = config.get('PROTON_MAX_LATENCY', '').strip()
        if max_latency:
            try:
                lat_val = int(max_latency)
                if lat_val < 0:
                    errors.append("PROTON_MAX_LATENCY must be a positive number")
                elif lat_val > 0 and lat_val < 10:
                    warnings.append(f"PROTON_MAX_LATENCY ({lat_val}ms) is very low - may exclude all servers")
                else:
                    warnings.append(f"Server selection limited to <{lat_val}ms latency")
            except ValueError:
                errors.append(f"PROTON_MAX_LATENCY must be a number, got: {max_latency}")

        # Validate PROTON_NETSHIELD if set
        netshield = config.get('PROTON_NETSHIELD', '').strip()
        if netshield:
            try:
                ns_val = int(netshield)
                if ns_val not in (0, 1, 2):
                    errors.append("PROTON_NETSHIELD must be 0 (off), 1 (block malware), or 2 (block malware+ads+trackers)")
                elif ns_val == 1:
                    warnings.append("NetShield enabled: blocking malware")
                elif ns_val == 2:
                    warnings.append("NetShield enabled: blocking malware, ads, and trackers")
            except ValueError:
                errors.append(f"PROTON_NETSHIELD must be 0, 1, or 2, got: {netshield}")

        # Validate tier
        tier = config.get('PROTON_TIER', '').strip()
        if tier:
            try:
                tier_val = int(tier)
                if tier_val not in (0, 1, 2):
                    warnings.append(f"PROTON_TIER should be 0 (free), 1 (basic), or 2 (plus)")
            except ValueError:
                errors.append(f"PROTON_TIER must be a number (0, 1, or 2), got: {tier}")

        # Check for port forwarding requirements
        if config.port_forward:
            tier_val = int(config.get('PROTON_TIER', '2'))
            if tier_val < 2:
                warnings.append("Port forwarding requires ProtonVPN Plus plan (tier 2)")

            # Check natpmpc is installed
            result = subprocess.run(["which", "natpmpc"], capture_output=True, text=True)
            if result.returncode != 0:
                errors.append("natpmpc not installed (required for port forwarding). Install with: apt install natpmpc")

        # Check proton-client is installed
        try:
            import proton.api
        except ImportError:
            errors.append("proton-client not installed. Install with: pip install proton-client")

    # Validate network settings
    host_iface = config.host_interface
    result = subprocess.run(["ip", "link", "show", host_iface],
                          capture_output=True, text=True)
    if result.returncode != 0:
        warnings.append(f"HOST_INTERFACE '{host_iface}' not found (may be OK if using different name)")

    # Validate IP addresses
    ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')

    for key in ['VETH_HOST_IP', 'VETH_VPN_IP']:
        value = config.get(key, '')
        if value and not ip_pattern.match(value):
            errors.append(f"{key} is not a valid IP address: {value}")

    # Validate timing values
    if config.renewal_interval < 3600:
        warnings.append(f"RENEWAL_INTERVAL ({config.renewal_interval}s) is less than 1 hour")
    if config.keepalive_interval < 30:
        warnings.append(f"KEEPALIVE_INTERVAL ({config.keepalive_interval}s) is less than 30 seconds")

    # Provider-specific keepalive requirements
    provider = config.vpn_provider.lower()
    if provider == 'pia':
        if config.keepalive_interval > 900:
            warnings.append(f"KEEPALIVE_INTERVAL ({config.keepalive_interval}s) exceeds PIA's 15-minute requirement")
    elif provider in ('proton', 'protonvpn'):
        if config.port_forward and config.keepalive_interval > 45:
            warnings.append(f"KEEPALIVE_INTERVAL ({config.keepalive_interval}s) exceeds ProtonVPN NAT-PMP's ~60s timeout")
            warnings.append("Consider setting KEEPALIVE_INTERVAL=45 for ProtonVPN with port forwarding")

    # Validate torrent client settings
    if config.torrent_client.lower() == 'qbittorrent':
        try:
            config.qb_dns_resolv_conf
        except ValueError as exc:
            errors.append(str(exc))

        qb_url = config.qb_api_url
        if not qb_url.startswith('http'):
            errors.append(f"QB_API_URL must start with http:// or https://")

        supported_passthrough_modes = ['socat', 'nginx']
        if config.qb_passthrough_mode not in supported_passthrough_modes:
            errors.append(
                f"QB_PASSTHROUGH_MODE '{config.qb_passthrough_mode}' is not supported. "
                f"Use: {', '.join(supported_passthrough_modes)}"
            )

        allowed_cidrs = re.split(
            r'[,\s]+', config.qb_passthrough_allowed_cidrs
        )
        for cidr in filter(None, allowed_cidrs):
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                errors.append(
                    f"QB_PASSTHROUGH_ALLOWED_CIDRS contains an invalid subnet: {cidr}"
                )
                continue
            if network.version != 4:
                errors.append(
                    f"QB_PASSTHROUGH_ALLOWED_CIDRS supports IPv4 subnets only: {cidr}"
                )

        auth_files = (
            (
                'QB_API_AUTH_FILE',
                config.get('QB_API_AUTH_FILE', '').strip(),
            ),
            (
                'QB_PASSTHROUGH_UPSTREAM_AUTH_FILE',
                config.qb_passthrough_upstream_auth_file,
            ),
        )
        for setting, auth_file in auth_files:
            if not auth_file:
                continue
            try:
                with (read_private(auth_file) if config.instance else open(auth_file, encoding='utf-8')) as handle:
                    credential = handle.readline().rstrip('\r\n')
            except (OSError, ValueError, RuntimeError):
                errors.append(
                    f"{setting} is not readable: {auth_file}"
                )
            else:
                username, separator, password = credential.partition(':')
                if not separator or not username or not password:
                    errors.append(
                        f"{setting} must contain username:password"
                    )

    # Check provider is supported
    supported_providers = ['pia', 'proton', 'protonvpn']
    if config.vpn_provider.lower() not in supported_providers:
        errors.append(f"VPN_PROVIDER '{config.vpn_provider}' is not supported. Use: pia, proton")

    # Check torrent client is supported
    supported_clients = ['qbittorrent', 'none', 'disabled', '']
    if config.torrent_client.lower() not in supported_clients:
        errors.append(f"TORRENT_CLIENT '{config.torrent_client}' is not supported. Use: qbittorrent or none")

    # Check port forwarding / torrent client combination
    if not config.port_forward:
        if config.torrent_client.lower() not in ('none', 'disabled', ''):
            warnings.append(f"TORRENT_CLIENT is set but PORT_FORWARD is disabled - port won't be updated")
    else:
        if config.torrent_client.lower() in ('none', 'disabled', ''):
            warnings.append(f"PORT_FORWARD is enabled but TORRENT_CLIENT is disabled - port will be forwarded but not used")

    # Check HTTP API security configuration. The default policy
    # (HTTP_API_REQUIRE_AUTH=auto) refuses to run when the API is bound to
    # a non-loopback address without an HTTP_API_KEY. Operators who have a
    # specific reason to keep the legacy unauthenticated-on-LAN behavior can
    # set HTTP_API_REQUIRE_AUTH=false to opt out (a warning is still logged
    # so the choice is visible in the journal).
    if config.http_api_enabled:
        bind_addr = config.http_api_bind
        if config.http_api_auth_required() and not config.http_api_key:
            errors.append(
                f"HTTP_API_KEY is not set but the current configuration "
                f"requires authentication (HTTP_API_REQUIRE_AUTH="
                f"{config.http_api_require_auth}, HTTP_API_BIND='{bind_addr}'). "
                f"Generate a key with 'sudo mole api-key generate' or set "
                f"HTTP_API_REQUIRE_AUTH=false to explicitly opt out (not "
                f"recommended for non-loopback binds)."
            )
        elif (
            config.http_api_require_auth == 'false'
            and not config.http_api_key
            and bind_addr not in ('127.0.0.1', 'localhost', '::1', '[::1]')
        ):
            warnings.append(
                f"HTTP_API_REQUIRE_AUTH=false with HTTP_API_BIND='{bind_addr}' "
                f"and no HTTP_API_KEY — the API is reachable without auth. "
                f"This is the legacy behavior and is the operator's choice."
            )

    # Check HTTP Proxy authentication
    if config.proxy_enabled and not config.proxy_pass:
        errors.append("PROXY_ENABLED is true but PROXY_PASS is not set - proxy requires authentication")

    all_issues = errors + [f"Warning: {w}" for w in warnings]
    return len(errors) == 0, all_issues
