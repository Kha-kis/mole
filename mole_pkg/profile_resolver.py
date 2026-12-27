"""Static resolver prerequisites shared by provisioned setup and activation."""
import ipaddress
import os
from pathlib import Path
import re
import stat
from typing import List, Optional, Tuple

from .services.dns_upstream import resolve_upstream

NETNS_CONFIG_ROOT = Path('/etc/netns')
_MAX_RESOLV_BYTES = 4096
_MAX_RESOLVERS = 3
# Match the cached-only limit in DOTServer._load_blocklists.
_MAX_BLOCKLIST_BYTES = 32 * 1024 * 1024
_ZERO_NET = ipaddress.IPv4Network('0.0.0.0/8')


class BlocklistCacheError(ValueError):
    """An enabled filter is missing a usable cache for cached-only startup."""


def _usable_ipv4(value: str) -> ipaddress.IPv4Address:
    address = ipaddress.IPv4Address(value)
    if (str(address) != value or address in _ZERO_NET or address.is_multicast or address.is_reserved or
            address.is_link_local):
        raise ValueError('unusable IPv4 resolver address')
    return address


def _port(value: int) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError('invalid resolver port')
    return value


def _local_dot_resolvers(config, servers):
    if not config.dot_enabled:
        return set()
    bind = ipaddress.IPv4Address(config.dot_bind)
    if not bind.is_unspecified:
        return {str(bind)}.intersection(servers)
    # Only use wildcard destinations with known namespace UDP reply addresses.
    return {'127.0.0.1', getattr(config, 'veth_vpn_ip', None)}.intersection(servers)


def require_named_resolver(info: os.stat_result) -> None:
    """The unprivileged client must be able to read the daemon's resolver."""
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) not in (0o644, 0o444)):
        raise ValueError('named resolver must be a root-owned regular file with mode 0644 or 0444')


def read_namespace_resolvers(config) -> List[str]:
    """Read up to three usable IPv4 nameservers without probing or writing."""
    from .instance import Instance, trusted_path

    namespace = config.netns
    if namespace in ('.', '..') or not re.fullmatch(r'[A-Za-z0-9_.-]+', namespace):
        raise ValueError('invalid DNS namespace name')
    path = NETNS_CONFIG_ROOT / namespace / 'resolv.conf'
    named = isinstance(getattr(config, 'instance', None), Instance)
    extra_flags = os.O_NONBLOCK
    if named:
        try:
            trusted_path(path, regular=True)
        except RuntimeError as exc:
            raise ValueError('untrusted named resolver path') from exc
        extra_flags |= os.O_NOFOLLOW
    with open(path, 'rb', opener=lambda name, flags: os.open(name, flags | extra_flags)) as stream:
        info = os.fstat(stream.fileno())
        if named:
            require_named_resolver(info)
        elif not stat.S_ISREG(info.st_mode):
            raise ValueError('namespace resolver file is not regular')
        data = stream.read(_MAX_RESOLV_BYTES + 1)
    if len(data) > _MAX_RESOLV_BYTES or b'\0' in data:
        raise ValueError('invalid namespace resolver file')

    servers = []
    for line in data.splitlines():
        fields = line.split(b'#', 1)[0].split(b';', 1)[0].split()
        if fields and fields[0] == b'nameserver':
            if len(fields) != 2:
                raise ValueError('invalid nameserver directive')
            servers.append(str(_usable_ipv4(fields[1].decode('ascii'))))
    servers = servers[:_MAX_RESOLVERS]
    if not servers:
        raise ValueError('no IPv4 namespace resolvers configured')
    local = _local_dot_resolvers(config, servers)
    if any(ipaddress.IPv4Address(server).is_loopback and server not in local for server in servers):
        raise ValueError('loopback resolver requires the Mole DoT listener')
    if local:
        # Config.dot_port otherwise falls back to 53 for malformed settings.
        port = _port(int(config.get('DOT_PORT', config.dot_port)))
        if named and port != 53:
            raise ValueError('named qBittorrent requires a local DNS listener on port 53')
    return servers


def resolver_endpoints(config, servers: List[str]) -> List[Tuple[str, int]]:
    """Pair each nameserver with the local DoT port or standard UDP DNS port."""
    local = _local_dot_resolvers(config, servers)
    local_port = _port(config.dot_port) if local else 53
    return [(server, local_port if server in local else 53) for server in servers]


def _require_blocklist_caches(config) -> None:
    for name in ('ads', 'malware', 'tracking'):
        if not getattr(config, 'dot_block_' + name, False):
            continue
        filename = name + '.txt'
        error = (f'Required DoT blocklist cache <STATE_DIR>/blocklists/{filename} must be '
                 'a nonempty regular file (not a symlink) of at most 32 MiB.')
        try:
            info = (Path(config.state_dir) / 'blocklists' / filename).lstat()
        except OSError:
            raise BlocklistCacheError(error) from None
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _MAX_BLOCKLIST_BYTES:
            raise BlocklistCacheError(error)


def dot_trial_endpoints(config, *, servers: Optional[List[str]] = None) -> List[Tuple[str, int]]:
    """Check cached-only prerequisites and return the selected listener's TCP destinations."""
    if not config.dot_enabled:
        return []
    if servers is None:
        servers = read_namespace_resolvers(config)
    if not _local_dot_resolvers(config, servers):
        return []
    names = config.dot_upstreams or ['cloudflare']
    endpoints = []
    for name in names:
        target, port, _ = resolve_upstream(name, config.dot_custom_server, config.dot_custom_sni)
        address = _usable_ipv4(target)
        if address.is_loopback:
            raise ValueError('DoT trial upstream must not be loopback')
        endpoint = (str(address), _port(port))
        if endpoint not in endpoints:
            endpoints.append(endpoint)
    _require_blocklist_caches(config)
    return endpoints
