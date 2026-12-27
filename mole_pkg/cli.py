#!/usr/bin/env python3
"""
MOLE CLI - Command Line Interface
"""

import argparse
import asyncio
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .config import Config, validate_config
from .constants import (
    DEFAULT_CONFIG_FILE,
    DEFAULT_CONFIG_DIR,
    DEFAULT_PROTON_CLIENT_VERSION,
    DEFAULT_STATE_DIR,
    PIA_CA_CERT,
)
from .utils import (
    log,
    run_cmd,
    run_in_netns,
    secure_write_file,
    setup_logging,
)


# ═══════════════════════════════════════════════════════════════════════════
# Helper Functions
# ═══════════════════════════════════════════════════════════════════════════

def _fetch_pia_regions() -> List[Dict]:
    """Fetch PIA regions from API"""
    with urllib.request.urlopen(
        "https://serverlist.piaservers.net/vpninfo/servers/v6",
        timeout=30
    ) as resp:
        data = resp.readline().decode()
        servers = json.loads(data)

    regions = []
    for region in servers.get("regions", []):
        if region.get("servers", {}).get("wg"):
            regions.append({
                "id": region["id"],
                "name": region["name"],
                "port_forward": region.get("port_forward", False),
                "servers": region.get("servers", {}).get("wg", [])
            })
    return regions


def _fetch_proton_servers(tier: int = 2) -> List[Dict]:
    """Fetch ProtonVPN servers using authenticated session.

    ProtonVPN requires authentication to fetch the server list.
    This function tries to use an existing session from /var/lib/mole/proton_session.json.

    Args:
        tier: User tier (0=free, 1=basic, 2=plus). Filters servers by tier.

    Returns:
        List of server dicts with: name, hostname, country, city, load,
        tier, features, entry_ip, has_p2p
    """
    session_file = Path(DEFAULT_STATE_DIR) / "proton_session.json"

    if not session_file.exists():
        raise Exception(
            "ProtonVPN requires authentication to list servers.\n"
            "Run 'sudo mole init' to set up ProtonVPN first, or start the service\n"
            "with 'sudo systemctl start mole' to create a session."
        )

    # Load session and make authenticated request
    try:
        from proton import Session as ProtonAPISession

        dump = json.loads(session_file.read_text())
        session = ProtonAPISession.load(dump, TLSPinning=False, timeout=30)

        # Try to refresh the session and save it
        try:
            session.refresh()
            # Save refreshed session
            new_dump = session.dump()
            if isinstance(new_dump, dict):
                new_dump = json.dumps(new_dump)
            session_file.write_text(new_dump)
        except Exception:
            pass  # May fail if already valid

        response = session.api_request("/vpn/logicals")

        if response.get("Code") != 1000:
            raise Exception(f"API error: {response.get('Error', 'Unknown error')}")

        data = response

    except ImportError:
        raise Exception(
            "proton-client package not installed.\n"
            "Install with: pip3 install proton-client"
        )
    except Exception as e:
        if "proton_session" in str(e).lower() or "session" in str(e).lower():
            raise Exception(
                "ProtonVPN session expired or invalid.\n"
                "Start the service with 'sudo systemctl start mole' to refresh."
            )
        raise

    servers = []
    for server in data.get("LogicalServers", []):
        # Skip disabled servers
        if server.get("Status") == 0:
            continue

        # Skip servers above user's tier
        if server.get("Tier", 0) > tier:
            continue

        # Get WireGuard server info
        server_list = server.get("Servers", [])
        entry_ip = None
        for s in server_list:
            if s.get("X25519PublicKey"):
                entry_ip = s.get("EntryIP")
                break

        if not entry_ip:
            continue

        features = server.get("Features", 0)
        has_p2p = bool(features & 4)  # Feature bit 4 = P2P

        servers.append({
            "name": server.get("Name"),
            "hostname": server.get("Domain"),
            "country": server.get("ExitCountry"),
            "city": server.get("City", ""),
            "load": server.get("Load", 0),
            "tier": server.get("Tier", 0),
            "features": features,
            "entry_ip": entry_ip,
            "has_p2p": has_p2p,
        })

    return servers


def _get_proton_countries(servers: List[Dict]) -> Dict[str, Dict]:
    """Group ProtonVPN servers by country.

    Returns:
        Dict mapping country code to {name, servers, has_p2p}
    """
    # Country code to name mapping (common ones)
    country_names = {
        "US": "United States", "GB": "United Kingdom", "CA": "Canada",
        "AU": "Australia", "DE": "Germany", "FR": "France", "NL": "Netherlands",
        "CH": "Switzerland", "SE": "Sweden", "NO": "Norway", "DK": "Denmark",
        "FI": "Finland", "AT": "Austria", "BE": "Belgium", "CZ": "Czech Republic",
        "ES": "Spain", "IT": "Italy", "PL": "Poland", "JP": "Japan",
        "SG": "Singapore", "HK": "Hong Kong", "BR": "Brazil", "MX": "Mexico",
        "AR": "Argentina", "ZA": "South Africa", "IN": "India", "KR": "South Korea",
        "IE": "Ireland", "PT": "Portugal", "RO": "Romania", "HU": "Hungary",
        "IS": "Iceland", "NZ": "New Zealand", "LU": "Luxembourg",
    }

    countries = {}
    for server in servers:
        cc = server["country"]
        if cc not in countries:
            countries[cc] = {
                "code": cc,
                "name": country_names.get(cc, cc),
                "servers": [],
                "has_p2p": False,
            }
        countries[cc]["servers"].append(server)
        if server["has_p2p"]:
            countries[cc]["has_p2p"] = True

    return countries


def _ping_server(server_ip: str, netns: str = None) -> Optional[float]:
    """Ping a server and return latency in ms, or None if failed"""
    try:
        if netns:
            result = run_in_netns(["ping", "-c", "1", "-W", "2", server_ip], netns, check=False)
        else:
            result = run_cmd(["ping", "-c", "1", "-W", "2", server_ip], check=False)

        if result.returncode == 0:
            for part in result.stdout.split():
                if part.startswith("time="):
                    return float(part[5:])
    except Exception:
        pass
    return None


def _apply_region_to_config(region: str, server: str = None) -> bool:
    """Apply region (and optionally server) selection to config file"""

    try:
        with open(DEFAULT_CONFIG_FILE, 'r') as f:
            config_content = f.read()

        # Update or add PIA_REGION
        if re.search(r'^PIA_REGION=', config_content, re.MULTILINE):
            config_content = re.sub(
                r'^PIA_REGION=.*$',
                f'PIA_REGION={region}',
                config_content,
                flags=re.MULTILINE
            )
        else:
            if not config_content.endswith('\n'):
                config_content += '\n'
            config_content += f'\nPIA_REGION={region}\n'

        # Update or add/remove PIA_SERVER
        if server:
            if re.search(r'^PIA_SERVER=', config_content, re.MULTILINE):
                config_content = re.sub(
                    r'^PIA_SERVER=.*$',
                    f'PIA_SERVER={server}',
                    config_content,
                    flags=re.MULTILINE
                )
            elif re.search(r'^#\s*PIA_SERVER=', config_content, re.MULTILINE):
                config_content = re.sub(
                    r'^#\s*PIA_SERVER=.*$',
                    f'PIA_SERVER={server}',
                    config_content,
                    flags=re.MULTILINE
                )
            else:
                config_content = re.sub(
                    r'^(PIA_REGION=.*)$',
                    f'\\1\nPIA_SERVER={server}',
                    config_content,
                    flags=re.MULTILINE
                )
        else:
            if re.search(r'^PIA_SERVER=', config_content, re.MULTILINE):
                config_content = re.sub(
                    r'^PIA_SERVER=(.*)$',
                    r'# PIA_SERVER=\1',
                    config_content,
                    flags=re.MULTILINE
                )

        with open(DEFAULT_CONFIG_FILE, 'w') as f:
            f.write(config_content)

        if server:
            print(f"\nConfig updated:")
            print(f"  PIA_REGION={region}")
            print(f"  PIA_SERVER={server}")
        else:
            print(f"\nConfig updated: PIA_REGION={region}")

        print("Restart MOLE for changes to take effect: sudo systemctl restart mole")
        return True

    except PermissionError:
        print(f"\nError: Permission denied writing to {DEFAULT_CONFIG_FILE}")
        print("Run with sudo to update config, or add manually:")
        print(f"  PIA_REGION={region}")
        if server:
            print(f"  PIA_SERVER={server}")
        return False
    except Exception as e:
        print(f"\nError updating config: {e}")
        return False


def _apply_proton_config(country: str, server: str = None) -> bool:
    """Apply ProtonVPN country (and optionally server) selection to config file"""

    try:
        with open(DEFAULT_CONFIG_FILE, 'r') as f:
            config_content = f.read()

        # Update or add PROTON_COUNTRY
        if re.search(r'^PROTON_COUNTRY=', config_content, re.MULTILINE):
            config_content = re.sub(
                r'^PROTON_COUNTRY=.*$',
                f'PROTON_COUNTRY={country}',
                config_content,
                flags=re.MULTILINE
            )
        elif re.search(r'^#\s*PROTON_COUNTRY=', config_content, re.MULTILINE):
            config_content = re.sub(
                r'^#\s*PROTON_COUNTRY=.*$',
                f'PROTON_COUNTRY={country}',
                config_content,
                flags=re.MULTILINE
            )
        else:
            if not config_content.endswith('\n'):
                config_content += '\n'
            config_content += f'\nPROTON_COUNTRY={country}\n'

        # Update or add/remove PROTON_SERVER
        if server:
            if re.search(r'^PROTON_SERVER=', config_content, re.MULTILINE):
                config_content = re.sub(
                    r'^PROTON_SERVER=.*$',
                    f'PROTON_SERVER={server}',
                    config_content,
                    flags=re.MULTILINE
                )
            elif re.search(r'^#\s*PROTON_SERVER=', config_content, re.MULTILINE):
                config_content = re.sub(
                    r'^#\s*PROTON_SERVER=.*$',
                    f'PROTON_SERVER={server}',
                    config_content,
                    flags=re.MULTILINE
                )
            else:
                config_content = re.sub(
                    r'^(PROTON_COUNTRY=.*)$',
                    f'\\1\nPROTON_SERVER={server}',
                    config_content,
                    flags=re.MULTILINE
                )
        else:
            if re.search(r'^PROTON_SERVER=', config_content, re.MULTILINE):
                config_content = re.sub(
                    r'^PROTON_SERVER=(.*)$',
                    r'# PROTON_SERVER=\1',
                    config_content,
                    flags=re.MULTILINE
                )

        with open(DEFAULT_CONFIG_FILE, 'w') as f:
            f.write(config_content)

        if server:
            print(f"\nConfig updated:")
            print(f"  PROTON_COUNTRY={country}")
            print(f"  PROTON_SERVER={server}")
        else:
            print(f"\nConfig updated: PROTON_COUNTRY={country}")

        print("Restart MOLE for changes to take effect: sudo systemctl restart mole")
        return True

    except PermissionError:
        print(f"\nError: Permission denied writing to {DEFAULT_CONFIG_FILE}")
        print("Run with sudo to update config, or add manually:")
        print(f"  PROTON_COUNTRY={country}")
        if server:
            print(f"  PROTON_SERVER={server}")
        return False
    except Exception as e:
        print(f"\nError updating config: {e}")
        return False


def _qbittorrent_passthrough_dependency(config: Config) -> str:
    """Return the executable required by the configured passthrough mode."""
    dependencies = {
        "socat": "socat",
        "nginx": "nginx",
    }
    try:
        return dependencies[config.qb_passthrough_mode]
    except KeyError as exc:
        raise ValueError(
            f"Unsupported QB_PASSTHROUGH_MODE: {config.qb_passthrough_mode}"
        ) from exc


def _qbittorrent_passthrough_executable(config: Config) -> Optional[str]:
    """Resolve a passthrough executable, including standard sbin paths."""
    dependency = _qbittorrent_passthrough_dependency(config)
    search_path = os.pathsep.join(filter(None, (
        os.environ.get("PATH"),
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    )))
    return shutil.which(dependency, path=search_path)


def _qbittorrent_passthrough_wrapper_content() -> str:
    """Render the runtime wrapper for both supported passthrough modes."""
    return '''#!/bin/bash
# qBittorrent passthrough wrapper - reads config at runtime
set -euo pipefail

CONFIG_FILE="${MOLE_CONFIG:-/etc/mole/config}"

if [[ -r "$CONFIG_FILE" ]]; then
    source "$CONFIG_FILE"
fi

QB_PORT_RUN="${QB_PORT:-8080}"
VETH_VPN_IP_RUN="${VETH_VPN_IP:-10.200.200.2}"
QB_PASSTHROUGH_BIND_RUN="${QB_PASSTHROUGH_BIND:-127.0.0.1}"
QB_PASSTHROUGH_MODE_RUN="${QB_PASSTHROUGH_MODE:-socat}"
QB_PASSTHROUGH_MODE_RUN="${QB_PASSTHROUGH_MODE_RUN,,}"
QB_PASSTHROUGH_ALLOWED_CIDRS_RUN="${QB_PASSTHROUGH_ALLOWED_CIDRS:-}"
QB_PASSTHROUGH_UPSTREAM_AUTH_FILE_RUN="${QB_PASSTHROUGH_UPSTREAM_AUTH_FILE:-}"

validate_ipv4() {
    local address="$1"
    local octet
    local -a octets

    [[ "$address" != *[!0-9.]* && -n "$address" ]] || return 1
    IFS=. read -r -a octets <<< "$address"
    [[ "${#octets[@]}" -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
        (( 10#$octet <= 255 )) || return 1
    done
}

validate_ipv4_cidr() {
    local cidr="$1"
    local address="${cidr%%/*}"
    local prefix

    [[ "$cidr" == */* ]] || return 1
    prefix="${cidr##*/}"
    validate_ipv4 "$address" || return 1
    [[ "$prefix" =~ ^[0-9]{1,2}$ ]] || return 1
    (( 10#$prefix <= 32 )) || return 1
}

if ! [[ "$QB_PORT_RUN" =~ ^[0-9]+$ ]] ||
   (( QB_PORT_RUN < 1 || QB_PORT_RUN > 65535 )); then
    echo "Invalid QB_PORT: $QB_PORT_RUN" >&2
    exit 2
fi

if ! validate_ipv4 "$VETH_VPN_IP_RUN"; then
    echo "Invalid VETH_VPN_IP: $VETH_VPN_IP_RUN" >&2
    exit 2
fi

if ! validate_ipv4 "$QB_PASSTHROUGH_BIND_RUN"; then
    echo "Invalid QB_PASSTHROUGH_BIND: $QB_PASSTHROUGH_BIND_RUN" >&2
    exit 2
fi

case "$QB_PASSTHROUGH_MODE_RUN" in
    socat)
        SOCAT_BIN="$(command -v socat || true)"
        if [[ -z "$SOCAT_BIN" && -x /usr/bin/socat ]]; then
            SOCAT_BIN=/usr/bin/socat
        fi
        if [[ -z "$SOCAT_BIN" ]]; then
            echo "socat is required for QB_PASSTHROUGH_MODE=socat" >&2
            exit 127
        fi

        KEEPALIVE="keepalive,keepidle=30,keepintvl=10,keepcnt=3"
        exec "$SOCAT_BIN" \
          "TCP-LISTEN:${QB_PORT_RUN},bind=${QB_PASSTHROUGH_BIND_RUN},fork,reuseaddr,${KEEPALIVE}" \
          "TCP:${VETH_VPN_IP_RUN}:${QB_PORT_RUN},${KEEPALIVE}"
        ;;
    nginx)
        NGINX_BIN="$(command -v nginx || true)"
        if [[ -z "$NGINX_BIN" && -x /usr/sbin/nginx ]]; then
            NGINX_BIN=/usr/sbin/nginx
        fi
        if [[ -z "$NGINX_BIN" ]]; then
            echo "nginx is required for QB_PASSTHROUGH_MODE=nginx" >&2
            exit 127
        fi

        RUNTIME_DIR="${RUNTIME_DIRECTORY:-/run/qbittorrent-passthrough}"
        NGINX_CONFIG="${RUNTIME_DIR}/nginx.conf"
        NGINX_ALLOW_DIRECTIVES=""
        NGINX_AUTH_DIRECTIVE=""
        umask 077
        mkdir -p "${RUNTIME_DIR}/client_temp" "${RUNTIME_DIR}/proxy_temp"

        if [[ -n "$QB_PASSTHROUGH_ALLOWED_CIDRS_RUN" ]]; then
            NORMALIZED_ALLOWED_CIDRS="${QB_PASSTHROUGH_ALLOWED_CIDRS_RUN//,/ }"
            read -r -a ALLOWED_CIDRS <<< "$NORMALIZED_ALLOWED_CIDRS"
            for cidr in "${ALLOWED_CIDRS[@]}"; do
                if ! validate_ipv4_cidr "$cidr"; then
                    echo "Invalid QB_PASSTHROUGH_ALLOWED_CIDRS entry: $cidr" >&2
                    exit 2
                fi
                NGINX_ALLOW_DIRECTIVES+="            allow ${cidr};"$'\n'
            done
            NGINX_ALLOW_DIRECTIVES+="            deny all;"$'\n'
        fi

        if [[ -n "$QB_PASSTHROUGH_UPSTREAM_AUTH_FILE_RUN" ]]; then
            if [[ ! -r "$QB_PASSTHROUGH_UPSTREAM_AUTH_FILE_RUN" ]]; then
                echo "QB_PASSTHROUGH_UPSTREAM_AUTH_FILE is not readable" >&2
                exit 2
            fi
            IFS= read -r UPSTREAM_AUTH < "$QB_PASSTHROUGH_UPSTREAM_AUTH_FILE_RUN" || true
            if [[ "$UPSTREAM_AUTH" != *:* || -z "${UPSTREAM_AUTH%%:*}" || -z "${UPSTREAM_AUTH#*:}" ]]; then
                echo "QB_PASSTHROUGH_UPSTREAM_AUTH_FILE must contain username:password" >&2
                exit 2
            fi
            UPSTREAM_AUTH_B64="$(printf '%s' "$UPSTREAM_AUTH" | base64 -w 0)"
            unset UPSTREAM_AUTH
            NGINX_AUTH_DIRECTIVE="            proxy_set_header Authorization \\"Basic ${UPSTREAM_AUTH_B64}\\";"
            unset UPSTREAM_AUTH_B64
        fi

        cat > "$NGINX_CONFIG" <<EOF
pid ${RUNTIME_DIR}/nginx.pid;
error_log stderr notice;
worker_processes 1;

events {
    worker_connections 256;
}

http {
    access_log off;
    client_body_temp_path ${RUNTIME_DIR}/client_temp;
    proxy_temp_path ${RUNTIME_DIR}/proxy_temp;
    keepalive_timeout 75s;

    server {
        listen ${QB_PASSTHROUGH_BIND_RUN}:${QB_PORT_RUN};
        client_max_body_size 64m;

        location / {
${NGINX_ALLOW_DIRECTIVES}${NGINX_AUTH_DIRECTIVE}
            proxy_pass http://${VETH_VPN_IP_RUN}:${QB_PORT_RUN};
            proxy_http_version 1.1;
            proxy_set_header Connection close;
            proxy_set_header Host ${VETH_VPN_IP_RUN}:${QB_PORT_RUN};
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_connect_timeout 5s;
            proxy_send_timeout 100s;
            proxy_read_timeout 100s;
        }
    }
}
EOF

        exec "$NGINX_BIN" -e stderr -c "$NGINX_CONFIG" -g 'daemon off;'
        ;;
    *)
        echo "Unsupported QB_PASSTHROUGH_MODE: $QB_PASSTHROUGH_MODE_RUN (use socat or nginx)" >&2
        exit 2
        ;;
esac
'''


def _qbittorrent_passthrough_service_content() -> str:
    """Render the systemd unit for the managed passthrough wrapper."""
    return """[Unit]
Description=qBittorrent passthrough (host to VPN namespace)
After=qbittorrent-mole.service
BindsTo=qbittorrent-mole.service

[Service]
Type=simple
User=qbit-pt
Group=qbit-pt
Environment=QB_PORT=8080
Environment=VETH_VPN_IP=10.200.200.2
Environment=QB_PASSTHROUGH_BIND=127.0.0.1
Environment=QB_PASSTHROUGH_MODE=socat
EnvironmentFile=/etc/mole/qbittorrent-passthrough.env
RuntimeDirectory=qbittorrent-passthrough
RuntimeDirectoryMode=0750
ExecStart=/usr/local/lib/mole/qbittorrent-passthrough.sh
Restart=on-failure
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=
ProtectProc=invisible
ProcSubset=pid

[Install]
WantedBy=multi-user.target
"""


def _qbittorrent_passthrough_environment_content(config: Config) -> str:
    """Render the non-secret settings consumed by the passthrough service."""
    settings = (
        ("QB_PORT", config.qb_port),
        ("VETH_VPN_IP", config.veth_vpn_ip),
        ("QB_PASSTHROUGH_BIND", config.qb_passthrough_bind),
        ("QB_PASSTHROUGH_MODE", config.qb_passthrough_mode),
        (
            "QB_PASSTHROUGH_ALLOWED_CIDRS",
            config.qb_passthrough_allowed_cidrs,
        ),
        (
            "QB_PASSTHROUGH_UPSTREAM_AUTH_FILE",
            config.qb_passthrough_upstream_auth_file,
        ),
    )
    return "".join(
        f"{key}={shlex.quote(str(value))}\n" for key, value in settings
    )


def _ensure_qbittorrent_passthrough_account(verbose: bool = True) -> bool:
    """Create the persistent account used to read passthrough credentials."""
    def lookup(database: str) -> Optional[str]:
        result = subprocess.run(
            ["getent", database, "qbit-pt"],
            capture_output=True,
            check=False,
            text=True,
        )
        if result.returncode != 0:
            return None
        return result.stdout.strip()

    def fail(reason: str) -> bool:
        if verbose:
            print(f"  Error: incompatible qbit-pt service account: {reason}")
        return False

    try:
        group_record = lookup("group")
        if group_record is None:
            subprocess.run(
                ["groupadd", "--system", "qbit-pt"],
                check=True,
            )
            group_record = lookup("group")
            if group_record is None:
                return fail("group was not found after groupadd")

        group_fields = group_record.split(":")
        if len(group_fields) != 4 or group_fields[0] != "qbit-pt":
            return fail("group record is malformed")
        try:
            group_id = int(group_fields[2])
        except ValueError:
            return fail("group ID is not numeric")
        group_members = set(filter(None, group_fields[3].split(",")))
        if group_members - {"qbit-pt"}:
            return fail("group contains other users")

        user_record = lookup("passwd")
        if user_record is None:
            subprocess.run(
                [
                    "useradd",
                    "--system",
                    "--gid",
                    "qbit-pt",
                    "--home-dir",
                    "/nonexistent",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    "qbit-pt",
                ],
                check=True,
            )
            user_record = lookup("passwd")
            if user_record is None:
                return fail("user was not found after useradd")

        user_fields = user_record.split(":")
        if len(user_fields) != 7 or user_fields[0] != "qbit-pt":
            return fail("passwd record is malformed")
        try:
            user_id = int(user_fields[2])
            primary_group_id = int(user_fields[3])
        except ValueError:
            return fail("user or primary group ID is not numeric")
        if user_id <= 0:
            return fail("user ID must be non-root")
        if primary_group_id != group_id:
            return fail("user primary group does not match qbit-pt")
        if user_fields[6] not in {
            "/usr/sbin/nologin",
            "/sbin/nologin",
            "/bin/false",
        }:
            return fail("user has an interactive login shell")

        all_users = subprocess.run(
            ["getent", "passwd"],
            capture_output=True,
            check=False,
            text=True,
        )
        if all_users.returncode != 0:
            return fail("could not enumerate passwd records")
        for record in all_users.stdout.splitlines():
            fields = record.split(":")
            if len(fields) != 7:
                continue
            try:
                record_group_id = int(fields[3])
            except ValueError:
                continue
            if record_group_id == group_id and fields[0] != "qbit-pt":
                return fail("another user has qbit-pt as its primary group")
    except (OSError, subprocess.CalledProcessError) as exc:
        if verbose:
            print(f"  Error: could not create qbit-pt service account: {exc}")
        return False

    return True


def _qbittorrent_service_content(config: Config) -> str:
    resolver = config.qb_dns_resolv_conf
    binding = (
        f'BindReadOnlyPaths={resolver}:/etc/resolv.conf\n'
        f'Environment=MOLE_QBIT_SERVICE_RESOLVER={resolver}\n'
        f'Environment=MOLE_QBIT_SERVICE_NETNS={config.netns}\n'
        if resolver else 'Environment=MOLE_QBIT_SERVICE_RESOLVER=\n'
    )
    return f"""[Unit]
Description=qBittorrent-nox in MOLE VPN namespace
After=network.target mole.service
Wants=mole.service

[Service]
Type=simple
{binding}ExecStart=/usr/local/lib/mole/qbittorrent-wrapper.sh
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""


def _qbittorrent_setup_services(enable_passthrough: bool = False, verbose: bool = True) -> bool:
    """Setup qBittorrent wrapper scripts and systemd service files.

    Wrappers read config at runtime. Changes to the optional service-level
    resolver binding require regenerating the service with this command.
    """
    config = Config()
    try:
        qb_service_content = _qbittorrent_service_content(config)
    except ValueError as exc:
        if verbose:
            print(f"  Error: {exc}")
        return False
    lib_dir = Path("/usr/local/lib/mole")
    lib_dir.mkdir(parents=True, exist_ok=True)

    # Create main qBittorrent wrapper script
    # This reads config at runtime so changes take effect on restart
    qb_wrapper = lib_dir / "qbittorrent-wrapper.sh"
    qb_wrapper_content = '''#!/bin/bash
# qBittorrent wrapper - reads config at runtime
set -e

CONFIG_FILE="${MOLE_CONFIG:-/etc/mole/config}"

if [[ -f "$CONFIG_FILE" ]]; then
    source "$CONFIG_FILE"
fi

NETNS="${MOLE_QBIT_SERVICE_NETNS:-${NETNS_NAME:-vpn}}"
QB_USER_RUN="${QB_USER:-nobody}"
QB_PORT_RUN="${QB_PORT:-8080}"

# Wait for VPN interface to be up (max 30 seconds)
for i in {1..30}; do
    if ip netns exec "$NETNS" ip link show mole >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Run qBittorrent in the VPN namespace
RESOLVER="${MOLE_QBIT_SERVICE_RESOLVER-${MOLE_QB_DNS_RESOLV_CONF:-${QB_DNS_RESOLV_CONF:-}}}"
if [[ ${MOLE_QBIT_SERVICE_RESOLVER+x} && -z "$MOLE_QBIT_SERVICE_RESOLVER" && -n "${MOLE_QB_DNS_RESOLV_CONF:-${QB_DNS_RESOLV_CONF:-}}" ]]; then
    echo "qBittorrent resolver binding missing or stale; rerun mole qbittorrent setup and restart the service" >&2
    exit 1
fi
if [[ -n "$RESOLVER" ]]; then
    if [[ "$RESOLVER" == auto ]]; then
        RESOLVER="/etc/netns/${NETNS}/resolv.conf"
    fi
    if ! [[ /etc/resolv.conf -ef "$RESOLVER" ]]; then
        echo "qBittorrent resolver binding missing or stale; rerun mole qbittorrent setup and restart the service" >&2
        exit 1
    fi
    # Preserve systemd's selected resolver instead of overlaying netns files.
    exec /usr/bin/nsenter --net="/run/netns/${NETNS}" sudo -u "$QB_USER_RUN" /usr/bin/qbittorrent-nox --webui-port="$QB_PORT_RUN"
fi
exec /usr/bin/ip netns exec "$NETNS" sudo -u "$QB_USER_RUN" /usr/bin/qbittorrent-nox --webui-port="$QB_PORT_RUN"
'''
    qb_wrapper.write_text(qb_wrapper_content)
    qb_wrapper.chmod(0o755)
    if verbose:
        print(f"  Created: {qb_wrapper}")

    # Create passthrough wrapper script
    pt_wrapper = lib_dir / "qbittorrent-passthrough.sh"
    pt_wrapper_content = _qbittorrent_passthrough_wrapper_content()
    pt_wrapper.write_text(pt_wrapper_content)
    pt_wrapper.chmod(0o755)
    if verbose:
        print(f"  Created: {pt_wrapper}")

    # Bind selected DNS independently of the host's mutable resolver settings.
    qb_service = Path("/etc/systemd/system/qbittorrent-mole.service")
    qb_service.write_text(qb_service_content)
    if verbose:
        print(f"  Created: {qb_service}")

    # Create passthrough service if requested
    if enable_passthrough:
        try:
            dependency = _qbittorrent_passthrough_dependency(config)
        except ValueError as exc:
            if verbose:
                print(f"  Error: {exc}")
            return False

        if _qbittorrent_passthrough_executable(config) is None:
            if verbose:
                print(
                    f"  Error: {dependency} is not installed "
                    f"(required for QB_PASSTHROUGH_MODE={config.qb_passthrough_mode})"
                )
            return False
        else:
            if not _ensure_qbittorrent_passthrough_account(verbose=verbose):
                return False
            environment_file = Path(
                "/etc/mole/qbittorrent-passthrough.env"
            )
            environment_file.parent.mkdir(parents=True, exist_ok=True)
            environment_file.write_text(
                _qbittorrent_passthrough_environment_content(config)
            )
            environment_file.chmod(0o640)
            shutil.chown(environment_file, user="root", group="qbit-pt")
            pt_service = Path("/etc/systemd/system/qbittorrent-passthrough.service")
            pt_service_content = _qbittorrent_passthrough_service_content()
            pt_service.write_text(pt_service_content)
            if verbose:
                print(f"  Created: {pt_service}")

    subprocess.run(["systemctl", "daemon-reload"], check=False)
    return True


# ═══════════════════════════════════════════════════════════════════════════
# CLI Commands
# ═══════════════════════════════════════════════════════════════════════════

def cmd_init(args):
    """Initialize MOLE directory structure and config"""
    import getpass

    print(f"MOLE v{__version__} - Setup Wizard")
    print("=" * 50)

    config_dir = Path(DEFAULT_CONFIG_DIR)
    state_dir = Path(DEFAULT_STATE_DIR)
    providers_dir = config_dir / "providers"
    config_file = Path(DEFAULT_CONFIG_FILE)

    if os.geteuid() != 0:
        print("Error: init must be run as root (sudo mole init)")
        return 1

    # Create directories
    print(f"\nCreating directories...")
    for d, mode in [(config_dir, 0o755), (state_dir, 0o700), (providers_dir, 0o755)]:
        if not d.exists():
            d.mkdir(parents=True, mode=mode)
            print(f"  Created: {d}")
        else:
            d.chmod(mode)
            print(f"  Exists:  {d}")

    # Write PIA CA cert (needed even if using ProtonVPN, for potential switch)
    pia_cert_path = providers_dir / "pia-ca.crt"
    pia_cert_path.write_text(PIA_CA_CERT)
    print(f"  Created: {pia_cert_path}")

    # Check if config exists
    if config_file.exists() and not args.force:
        print(f"\nConfig file already exists: {config_file}")
        response = input("Run interactive setup anyway? [y/N]: ").strip().lower()
        if response not in ('y', 'yes'):
            print("\nSetup skipped. Use --force to overwrite config.")
            print(f"Or edit manually: {config_file}")
            return 0

    # VPN Provider Selection
    print(f"\n{'=' * 50}")
    print("VPN Provider Selection")
    print(f"{'=' * 50}")
    print("\nSupported VPN providers:")
    print("  1. PIA (Private Internet Access)")
    print("  2. ProtonVPN")
    provider_choice = input("\nSelect provider [1]: ").strip()
    vpn_provider = "proton" if provider_choice == '2' else "pia"

    # Provider-specific setup
    vpn_user = ""
    vpn_pass = ""
    best_region = None
    proton_country = ""
    proton_tier = 2
    proton_netshield = 0

    if vpn_provider == "proton":
        mode = input('Proton setup: 1. Provisioned profiles (recommended), 2. Legacy account API [1]: ').strip()
        if mode != '2':
            from .profile_commands import init_provisioned
            return init_provisioned(config_dir, state_dir, config_file)
        # Check for proton-client dependency
        print("\nChecking dependencies...")
        try:
            import proton
            print("  proton-client: installed")
        except ImportError:
            print("  proton-client: NOT INSTALLED")
            print("\nProtonVPN requires the proton-client package.")
            print("Install with: pip3 install proton-client")
            print("\nThen re-run: sudo mole init")
            return 1

        # ProtonVPN setup
        print(f"\n{'=' * 50}")
        print("ProtonVPN Setup")
        print(f"{'=' * 50}")

        print("\nEnter your ProtonVPN credentials:")
        print("(Use your Proton account email and password)")
        vpn_user = input("  Email: ").strip()
        if not vpn_user:
            print("Error: Email is required")
            return 1

        vpn_pass = getpass.getpass("  Password: ")
        if not vpn_pass:
            print("Error: Password is required")
            return 1

        # ProtonVPN tier
        print("\nProtonVPN account tier:")
        print("  0 = Free")
        print("  1 = Basic")
        print("  2 = Plus/Visionary (required for port forwarding)")
        tier_input = input("Select tier [2]: ").strip()
        if tier_input in ('0', '1', '2'):
            proton_tier = int(tier_input)

        # Country selection
        print("\nPreferred country (2-letter code, e.g., US, NL, CH):")
        print("(Leave empty for automatic selection)")
        print("(Comma-separated for fallback: NL,DE,CH)")
        proton_country = input("  Country []: ").strip().upper()

        # NetShield
        if proton_tier >= 2:
            print("\nNetShield DNS filtering (Plus feature):")
            print("  0 = Off")
            print("  1 = Block malware")
            print("  2 = Block malware + ads + trackers")
            ns_input = input("Select [0]: ").strip()
            if ns_input in ('0', '1', '2'):
                proton_netshield = int(ns_input)

    else:
        # PIA setup
        print(f"\n{'=' * 50}")
        print("PIA (Private Internet Access) Setup")
        print(f"{'=' * 50}")

        print("\nEnter your PIA credentials:")
        vpn_user = input("  Username: ").strip()
        if not vpn_user:
            print("Error: Username is required")
            return 1

        vpn_pass = getpass.getpass("  Password: ")
        if not vpn_pass:
            print("Error: Password is required")
            return 1

    # Port forwarding
    print("\nPort forwarding allows incoming connections (needed for torrents).")
    if vpn_provider == "proton" and proton_tier < 2:
        print("Note: Port forwarding requires ProtonVPN Plus plan.")
        port_forward = False
    else:
        pf_response = input("Enable port forwarding? [Y/n]: ").strip().lower()
        port_forward = pf_response not in ('n', 'no')

    # Check natpmpc for ProtonVPN port forwarding
    if vpn_provider == "proton" and port_forward:
        result = subprocess.run(["which", "natpmpc"], capture_output=True)
        if result.returncode != 0:
            print("\nWarning: natpmpc is not installed.")
            print("Port forwarding requires natpmpc: apt install natpmpc")
            print("Continuing without port forwarding verification...")

    # Torrent client
    torrent_client = "none"
    qb_port = 8080
    qb_user = os.environ.get('SUDO_USER', 'root')
    if port_forward:
        print("\nTorrent client integration (auto-updates listening port):")
        print("  1. qBittorrent")
        print("  2. None")
        tc_response = input("Select [1]: ").strip()
        if tc_response != '2':
            torrent_client = "qbittorrent"
            qb_port_str = input("  qBittorrent Web UI port [8080]: ").strip()
            qb_port = 8080
            if qb_port_str.isdigit():
                port_val = int(qb_port_str)
                if 1 <= port_val <= 65535:
                    qb_port = port_val
                else:
                    print(f"    Invalid port {port_val}, using default 8080")
            elif qb_port_str:
                print(f"    Invalid port '{qb_port_str}', using default 8080")
            qb_user_input = input(f"  Run qBittorrent as user [{qb_user}]: ").strip()
            if qb_user_input:
                qb_user = qb_user_input

    # Detect network interface
    print("\nDetecting network interface...")
    host_interface = "eth0"
    try:
        result = run_cmd(["ip", "route", "show", "default"], check=False)
        if result.returncode == 0 and "dev" in result.stdout:
            parts = result.stdout.split()
            if "dev" in parts:
                idx = parts.index("dev") + 1
                if idx < len(parts):
                    host_interface = parts[idx]
    except Exception:
        pass
    print(f"  Detected: {host_interface}")

    # Auto-detect best region (PIA only)
    if vpn_provider == "pia":
        print(f"\n{'=' * 50}")
        print("Finding best region...")
        print(f"{'=' * 50}")

        try:
            regions = _fetch_pia_regions()
            pf_regions = [r for r in regions if r.get("port_forward")] if port_forward else regions

            if pf_regions:
                print(f"Testing {len(pf_regions)} regions...")

                def ping_region(r):
                    servers = r.get("servers", [])
                    if servers:
                        latency = _ping_server(servers[0]["ip"])
                        return (r, latency)
                    return (r, None)

                results = []
                with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
                    futures = [executor.submit(ping_region, r) for r in pf_regions]
                    for future in concurrent.futures.as_completed(futures):
                        region, latency = future.result()
                        if latency is not None:
                            results.append((region, latency))

                if results:
                    results.sort(key=lambda x: x[1])
                    best_region = results[0][0]['id']
                    best_name = results[0][0]['name']
                    best_latency = results[0][1]
                    print(f"\nBest region: {best_name} ({best_region}) - {best_latency:.1f} ms")

                    if len(results) > 1:
                        print("\nTop 5 regions:")
                        for i, (r, lat) in enumerate(results[:5], 1):
                            marker = " <-- selected" if i == 1 else ""
                            print(f"  {i}. {r['name']:<30} {lat:.1f} ms{marker}")
        except Exception as e:
            print(f"Warning: Could not auto-detect region: {e}")

        if not best_region:
            print("\nCould not auto-detect region. Using default: ca_toronto")
            best_region = "ca_toronto"

    # DNS over TLS
    print(f"\n{'=' * 50}")
    print("DNS over TLS (encrypted DNS with optional ad-blocking)")
    print(f"{'=' * 50}")
    dot_enabled = False
    dot_upstream = "cloudflare"
    dot_block_ads = False
    dot_block_malware = False
    dot_custom_server = ""
    dot_custom_sni = ""

    dot_response = input("\nEnable DNS over TLS? [y/N]: ").strip().lower()
    if dot_response in ('y', 'yes'):
        dot_enabled = True
        print("\nSelect DNS provider:")
        print("  1. Cloudflare (1.1.1.1) - Fast, privacy-focused")
        print("  2. Cloudflare Family - Blocks malware & adult content")
        print("  3. Quad9 (9.9.9.9) - Blocks malware")
        print("  4. Google (8.8.8.8)")
        print("  5. Custom (enter your own DoT server)")
        dns_choice = input("Select [1]: ").strip()
        if dns_choice == '2':
            dot_upstream = "cloudflare-family"
        elif dns_choice == '3':
            dot_upstream = "quad9"
        elif dns_choice == '4':
            dot_upstream = "google"
        elif dns_choice == '5':
            dot_upstream = "custom"
            dot_custom_server = input("  Enter DoT server (ip:port, e.g. 9.9.9.9:853): ").strip()
            if not dot_custom_server:
                print("  No server entered, using Cloudflare")
                dot_upstream = "cloudflare"
            else:
                print("  Optional: cert SNI hostname if --custom-server is a literal IP")
                print("  (leave blank to use the connect target as the SNI)")
                dot_custom_sni = input("  SNI hostname [none]: ").strip()

        print("\nAd & tracker blocking (uses auto-updating blocklists):")
        block_response = input("Block ads and trackers? [Y/n]: ").strip().lower()
        if block_response not in ('n', 'no'):
            dot_block_ads = True

        malware_response = input("Block malware domains? [Y/n]: ").strip().lower()
        if malware_response not in ('n', 'no'):
            dot_block_malware = True

    # HTTP Proxy
    print(f"\n{'=' * 50}")
    print("HTTP Proxy (route other apps through VPN)")
    print(f"{'=' * 50}")
    proxy_enabled = False
    proxy_user = ""
    proxy_pass = ""

    proxy_response = input("\nEnable HTTP proxy? [y/N]: ").strip().lower()
    if proxy_response in ('y', 'yes'):
        proxy_enabled = True
        print("\nProxy authentication (required):")
        proxy_user = input("  Proxy username [mole]: ").strip() or "mole"
        proxy_pass = getpass.getpass("  Proxy password: ")
        if not proxy_pass:
            import secrets
            proxy_pass = secrets.token_urlsafe(16)
            print(f"  Generated password: {proxy_pass}")

    # HTTP API
    print(f"\n{'=' * 50}")
    print("HTTP Control API (query/control VPN via REST API)")
    print(f"{'=' * 50}")
    api_enabled = False
    api_key = ""

    api_response = input("\nEnable HTTP API? [y/N]: ").strip().lower()
    if api_response in ('y', 'yes'):
        api_enabled = True
        import secrets
        api_key = secrets.token_urlsafe(32)
        print(f"\nGenerated API key: {api_key}")
        print("(Save this - you'll need it to access the API)")

    # Write config
    print(f"\n{'=' * 50}")
    print("Writing configuration...")
    print(f"{'=' * 50}")

    config_content = f"""# MOLE Configuration
# Generated by setup wizard

# VPN Provider
VPN_PROVIDER={vpn_provider}
"""

    if vpn_provider == "proton":
        config_content += f"""
# ProtonVPN Credentials
PROTON_USER={vpn_user}
PROTON_PASS={vpn_pass}

# Account tier (0=free, 1=basic, 2=plus)
PROTON_TIER={proton_tier}
"""
        if proton_country:
            config_content += f"""
# Country (or comma-separated fallback list)
PROTON_COUNTRY={proton_country}
"""
        if proton_netshield > 0:
            config_content += f"""
# NetShield (0=off, 1=malware, 2=malware+ads+trackers)
PROTON_NETSHIELD={proton_netshield}
"""
        if port_forward:
            config_content += """
# Keep port forwarding alive (ProtonVPN NAT-PMP requires ~45s refresh)
KEEPALIVE_INTERVAL=45
"""
    else:
        config_content += f"""
# PIA Credentials
PIA_USER={vpn_user}
PIA_PASS={vpn_pass}

# Region (auto-detected, or comma-separated fallback list)
PIA_REGION={best_region}

# Dedicated IP (optional - uncomment if you have a PIA Dedicated IP)
# PIA_DIP_TOKEN=dip_xxxxxxxxxxxxxxxx

# Max latency threshold for server selection (optional, in ms)
# PIA_MAX_LATENCY=100
"""

    config_content += f"""
# Network Namespace
NETNS_NAME=vpn
VETH_HOST_IP=10.200.200.1
VETH_VPN_IP=10.200.200.2

# Host network interface
HOST_INTERFACE={host_interface}

# Port Forwarding
PORT_FORWARD={'true' if port_forward else 'false'}

# Torrent Client
TORRENT_CLIENT={torrent_client}
"""

    if torrent_client == "qbittorrent":
        config_content += f"""QB_PORT={qb_port}
QB_USER={qb_user}
QB_PASSTHROUGH_MODE=socat
"""

    if dot_enabled:
        config_content += f"""
# DNS over TLS
DOT_ENABLED=true
DOT_UPSTREAM={dot_upstream}
"""
        if dot_upstream == "custom" and dot_custom_server:
            config_content += f"DOT_CUSTOM_SERVER={dot_custom_server}\n"
            if dot_custom_sni:
                config_content += f"DOT_CUSTOM_SNI={dot_custom_sni}\n"
        config_content += f"""DOT_BLOCK_ADS={'true' if dot_block_ads else 'false'}
DOT_BLOCK_MALWARE={'true' if dot_block_malware else 'false'}
DOT_CACHING=true
DOT_UPDATE_PERIOD=24h
"""
    else:
        config_content += """
# DNS over TLS (disabled)
DOT_ENABLED=false
"""

    if proxy_enabled:
        config_content += f"""
# HTTP Proxy
PROXY_ENABLED=true
PROXY_PORT=8888
PROXY_BIND=10.200.200.1
PROXY_USER={proxy_user}
PROXY_PASS={proxy_pass}
"""
    else:
        config_content += """
# HTTP Proxy (disabled)
PROXY_ENABLED=false
"""

    if api_enabled:
        config_content += f"""
# HTTP Control API
HTTP_API_ENABLED=true
HTTP_API_PORT=8080
HTTP_API_BIND=127.0.0.1
HTTP_API_KEY={api_key}
"""
    else:
        config_content += """
# HTTP Control API (disabled)
HTTP_API_ENABLED=false
"""

    config_file.write_text(config_content)
    config_file.chmod(0o600)
    print(f"  Created: {config_file}")

    # Summary
    print(f"\n{'=' * 50}")
    print("Setup Complete!")
    print(f"{'=' * 50}")
    print(f"\nConfiguration:")
    if vpn_provider == "proton":
        print(f"  Provider:        ProtonVPN")
        print(f"  Tier:            {['Free', 'Basic', 'Plus'][proton_tier]}")
        if proton_country:
            print(f"  Country:         {proton_country}")
        if proton_netshield > 0:
            print(f"  NetShield:       Level {proton_netshield}")
    else:
        print(f"  Provider:        PIA")
        print(f"  Region:          {best_region}")
    print(f"  Port Forwarding: {'Yes' if port_forward else 'No'}")
    if torrent_client == "qbittorrent":
        print(f"  Torrent Client:  qBittorrent (port {qb_port})")
    else:
        print(f"  Torrent Client:  {torrent_client}")
    print(f"  Interface:       {host_interface}")
    if dot_enabled:
        print(f"  DNS over TLS:    Yes ({dot_upstream})")
    else:
        print(f"  DNS over TLS:    No")
    print(f"  HTTP Proxy:      {'Yes (port 8888)' if proxy_enabled else 'No'}")
    print(f"  HTTP API:        {'Yes (port 8080)' if api_enabled else 'No'}")

    # Start service
    print(f"\n{'=' * 50}")
    print("Starting MOLE Service")
    print(f"{'=' * 50}")

    print("\nStarting MOLE...")
    subprocess.run(["systemctl", "start", "mole"], check=False)

    print("Waiting for VPN connection", end="", flush=True)
    vpn_connected = False
    for i in range(30):
        time.sleep(1)
        print(".", end="", flush=True)
        result = run_in_netns(["ip", "link", "show", "mole"], "vpn", check=False)
        if result.returncode == 0 and "state UP" in result.stdout:
            vpn_connected = True
            break
    print()

    if vpn_connected:
        print("VPN connected!")
        result = run_in_netns(["curl", "-s", "-m", "5", "https://ipinfo.io/ip"], "vpn", check=False)
        if result.returncode == 0 and result.stdout.strip():
            print(f"Public IP: {result.stdout.strip()}")
    else:
        print("VPN is still connecting...")
        print("Check status with: sudo mole status")

    # qBittorrent setup
    if torrent_client == "qbittorrent" and vpn_connected:
        print(f"\n{'=' * 50}")
        print("qBittorrent Setup")
        print(f"{'=' * 50}")

        qb_response = input("\nSetup qBittorrent in VPN namespace? [Y/n]: ").strip().lower()
        if qb_response in ('', 'y', 'yes'):
            result = subprocess.run(["which", "qbittorrent-nox"], capture_output=True)
            if result.returncode != 0:
                print("\nqbittorrent-nox is not installed.")
                print("Install it with: sudo apt install qbittorrent-nox")
            else:
                config = Config()
                enable_passthrough = False

                passthrough_response = input(f"Also make it accessible at http://localhost:{qb_port}? [Y/n]: ").strip().lower()
                if passthrough_response in ('', 'y', 'yes'):
                    dependency = _qbittorrent_passthrough_dependency(config)
                    if _qbittorrent_passthrough_executable(config) is None:
                        print(
                            f"\n  {dependency} is not installed "
                            f"(needed for {config.qb_passthrough_mode} passthrough)"
                        )
                        print(f"  Install with: sudo apt install {dependency}")
                    else:
                        enable_passthrough = True

                print("\nSetting up qBittorrent service...")
                if not _qbittorrent_setup_services(enable_passthrough=enable_passthrough, verbose=False):
                    print("  qBittorrent service setup failed; no services started")
                    return 1

                subprocess.run(["systemctl", "enable", "qbittorrent-mole"], check=False)
                subprocess.run(["systemctl", "start", "qbittorrent-mole"], check=False)
                print("  Service enabled and started!")

                if enable_passthrough:
                    subprocess.run(["systemctl", "enable", "qbittorrent-passthrough"], check=False)
                    subprocess.run(["systemctl", "start", "qbittorrent-passthrough"], check=False)
                    print(f"\nqBittorrent Web UI: http://localhost:{qb_port}")
                else:
                    print(f"\nqBittorrent Web UI: http://{config.veth_vpn_ip}:{qb_port}")
                print("Default login: admin / adminadmin")

    # Final instructions
    print(f"\n{'=' * 50}")
    print("Setup Complete!")
    print(f"{'=' * 50}")
    print("\nUseful commands:")
    print("  sudo mole status      - Check VPN status")
    print("  sudo mole logs -f     - Follow logs")
    print("  mole autoselect       - Find faster region")

    return 0


def _named_wireguard_present(instance, netns):
    from .instance_network import _namespace_identity

    # The public name is listed by ip, but nsenter uses the private handoff.
    namespace = Path('/run/netns') / netns
    published = _namespace_identity(namespace)
    if published is None or published != _namespace_identity(instance.handoff):
        raise ValueError
    result = run_in_netns(["ip", "-j", "-d", "link", "show"], netns, check=False)
    if (result.returncode or _namespace_identity(instance.handoff) != published or
            _namespace_identity(namespace) != published):
        raise ValueError
    links = json.loads(result.stdout)
    if not isinstance(links, list):
        raise ValueError
    by_name = {link['ifname']: link for link in links}
    if ('lo' not in by_name or len(by_name) != len(links) or
            not all(isinstance(name, str) and name for name in by_name)):
        raise ValueError
    if 'mole' not in by_name:
        return False
    if by_name['mole']['linkinfo']['info_kind'] != 'wireguard':
        raise ValueError
    flags = by_name['mole']['flags']
    if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
        raise ValueError
    return 'UP' in flags


def cmd_status(args):
    """Show current MOLE status"""
    config_path = getattr(args, 'config', DEFAULT_CONFIG_FILE)
    alternate = str(config_path) != str(DEFAULT_CONFIG_FILE)
    named = False

    print(f"MOLE v{__version__} - Status")
    print("=" * 40)

    if os.geteuid() != 0:
        print("\nNote: Run with sudo for full status" + ("" if alternate else " (sudo mole status)"))
        print("      Some information may be unavailable.\n")

    try:
        from .instance import Instance
        config = Config(config_path)
        instance = getattr(config, 'instance', None)
        named = isinstance(instance, Instance)
        provisioned = (
            config.vpn_provider.lower() in ('proton', 'protonvpn')
            and config.proton_connection_mode == 'provisioned'
        )
        # A standalone status query doesn't need a provider SDK or the CA
        # used for startup. Don't silently inspect defaults for an empty file.
        if alternate and not named:
            provider = config.vpn_provider.lower()
            if (provider not in ('pia', 'proton', 'protonvpn')
                    or (provider == 'pia' and not (config.get('VPN_PROVIDER') or config.get('PIA_USER')))
                    or not Path(config_path).exists()):
                raise ValueError("Invalid status configuration")
        elif named and not validate_config(config_path)[0]:
            raise ValueError("Invalid status configuration")
        if named or provisioned or alternate:
            state_dir, netns = Path(config.state_dir), config.netns
            if named and (netns == "vpn" or state_dir == Path(DEFAULT_STATE_DIR)):
                raise ValueError("Named status requires isolated targets")
        else:
            state_dir, netns = Path(DEFAULT_STATE_DIR), "vpn"
        service = 'mole@' + instance.name + '.service' if named else 'mole'
    except (ValueError, OSError, subprocess.TimeoutExpired):
        if alternate or named:
            print('Configuration unavailable; verify the selected configuration.')
            return 1
        print('Profile state unavailable; verify configuration and private-file access.')
        service, state_dir, netns = 'mole', Path(DEFAULT_STATE_DIR), "vpn"
        provisioned = False

    if provisioned:
        try:
            from datetime import datetime, timezone
            from .profile_commands import inspect_config
            from .utils import read_runtime_readiness
            metadata = inspect_config(config)
            activation = metadata['activation_status']
            readiness = (read_runtime_readiness(state_dir, strict=True) if named
                         else read_runtime_readiness(state_dir))
            if not isinstance(readiness, dict):
                raise ValueError("Invalid runtime readiness")
            profile_id = readiness.get('profile_id') or metadata.get('active_profile_id')
            row = next((r for r in metadata['profiles'] if r['id'] == profile_id), {})
            expiry = readiness.get('credential_expires_at') or row.get('expires_at')
            try:
                expires_text = datetime.fromtimestamp(expiry, timezone.utc).isoformat()
            except (TypeError, ValueError, OverflowError):
                expires_text = 'unknown'
            print('Connection mode: provisioned')
            print('Profile: ' + (profile_id or 'unconfigured'))
            print('Credential: ' + (readiness.get('credential_status') or 'not_proven') + '; expiry UTC ' + expires_text)
            print('Activation: ' + activation)
            if not named:
                print('Workload ready: ' + ('yes' if readiness.get('workload_ready') is True else 'no'))
        except (ValueError, OSError, KeyError, TypeError):
            print('Profile state unavailable; verify configuration and private-file access.')
            if named or alternate:
                return 1

    active = False
    try:
        result = subprocess.run(
            ["systemctl", "is-active", service],
            capture_output=True, text=True, timeout=5
        )
        service_status = result.stdout.strip()
        if named:
            active = service_status in ('active', 'reloading', 'refreshing')
            inactive = service_status in ('inactive', 'failed', 'activating', 'deactivating', 'maintenance')
            if not ((result.returncode == 0 and active) or (result.returncode == 3 and inactive)):
                service_status = ""
    except (OSError, subprocess.TimeoutExpired):
        service_status = ""
    service_label = f" ({service})" if named else ""
    print(f"\nService: {service_status or 'unavailable'}{service_label}")
    if named and not service_status:
        return 1

    try:
        result = run_cmd(["ip", "netns", "list"], check=False)
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is None or (named and result.returncode != 0):
        print(f"Namespace '{netns}': unavailable")
        return 1
    ns_exists = any(line.split()[0] == netns for line in result.stdout.splitlines() if line.strip())
    if not ns_exists:
        print(f"Namespace '{netns}': missing")
        if named:
            print('Workload ready: no')
        return 0

    if named:
        try:
            wg_up = _named_wireguard_present(instance, netns)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            print(f"Namespace '{netns}': unavailable (cannot verify handoff or interfaces)")
            return 1
    print(f"Namespace '{netns}': exists")
    if not named:
        result = run_in_netns(["ip", "link", "show", "mole"], netns, check=False)
        wg_up = result.returncode == 0
    if not named and "Operation not permitted" in result.stderr:
        print(f"WireGuard interface: (requires sudo)")
        wg_up = False
    else:
        print(f"WireGuard interface: {'up' if wg_up else 'down'}")

    running = wg_up and (not named or active)
    if running:
        result = run_in_netns(["wg", "show", "mole"], netns, check=False)
        if named and result.returncode:
            print("WireGuard state unavailable")
            return 1
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if 'endpoint:' in line:
                    print(f"  Endpoint: {line.split('endpoint:')[1].strip()}")
                if 'latest handshake:' in line:
                    print(f"  Last handshake: {line.split('latest handshake:')[1].strip()}")
                if 'transfer:' in line:
                    print(f"  Transfer: {line.split('transfer:')[1].strip()}")

    print(f"\nState:")
    for name in (("hostname", "server_ip") if named else ("hostname", "server_ip", "port")):
        state_file = state_dir / name
        try:
            if state_file.exists():
                print(f"  {name}: {state_file.read_text().strip()}")
        except (OSError, UnicodeError):
            print(f"  {name}: unavailable")
            return 1
    if running:
        result = run_in_netns(["curl", "-s", "-m", "5", "https://ipinfo.io/ip"], netns, check=False)
        if result.returncode == 0:
            print(f"  public_ip: {result.stdout.strip()}")

        result = run_in_netns([
            "iptables", "-L", "OUTPUT", "-n"
        ], netns, check=False)
        if "DROP" in result.stdout:
            print(f"  Kill switch: enabled")
        else:
            print(f"  Kill switch: disabled")

    if named:
        # The probes above can outlast a lease. Never combine evidence
        # from another generation or profile with the state already shown.
        try:
            current = read_runtime_readiness(state_dir, strict=True) if running else {}
            if not isinstance(current, dict):
                raise ValueError
            if any(current.get(k) != readiness.get(k)
                   for k in ('generation', 'profile_id', 'profile_revision')):
                current = {}
            lease_port = current['port'] if current.get('forwarding_ready') is True else None
        except (ValueError, OSError, KeyError, TypeError):
            print('Runtime state unavailable; retry status.')
            return 1
        print(f"  port: {lease_port if lease_port is not None else 'no current lease'}")
        print('Workload ready: ' + ('yes' if current.get('workload_ready') is True else 'no'))
    return 0


def cmd_ip(args):
    """Show current public IP through VPN"""
    netns = "vpn"

    result = run_cmd(["ip", "netns", "list"], check=False)
    if netns not in result.stdout:
        print("VPN namespace not running")
        return 1

    result = run_in_netns(["curl", "-s", "-m", "5", "https://ipinfo.io/ip"], netns, check=False)
    if result.returncode == 0 and result.stdout.strip():
        print(result.stdout.strip())
        return 0
    else:
        print("Failed to get public IP (VPN may be down)")
        return 1


def cmd_regions(args):
    """List available VPN regions"""
    provider = getattr(args, 'provider', None)
    config = None
    if not provider or provider.lower() != 'pia':
        try:
            config = Config(getattr(args, 'config', DEFAULT_CONFIG_FILE))
            config.proton_connection_mode
        except (ValueError, OSError):
            print('Configuration unavailable; use --config with a readable configuration.')
            return 1
    if config is not None and config.vpn_provider.lower() in ('proton', 'protonvpn') and config.proton_connection_mode == 'provisioned':
        from .profile_commands import inspect_config
        try:
            print(json.dumps(inspect_config(config)))
            return 0
        except (ValueError, OSError):
            print('profile_invalid')
            return 1

    # Auto-detect provider from config if not specified
    if not provider:
        try:
            config = config or Config()
            provider = config.vpn_provider.lower()
        except Exception:
            provider = 'pia'
    else:
        provider = provider.lower()

    if provider not in ('pia', 'proton'):
        print(f"Error: Provider '{provider}' is not supported")
        print("Supported providers: pia, proton")
        return 1

    pf_only = getattr(args, 'port_forward', False)
    show_servers = getattr(args, 'servers', False)
    tier = getattr(args, 'tier', 2)

    try:
        if provider == 'proton':
            return _cmd_regions_proton(pf_only, show_servers, tier)
        else:
            return _cmd_regions_pia(pf_only, show_servers)
    except Exception as e:
        print(f"Error fetching regions: {e}")
        return 1


def _cmd_regions_pia(pf_only: bool, show_servers: bool) -> int:
    """List PIA regions"""
    print(f"MOLE v{__version__} - Available PIA Regions")
    print("=" * 60)

    regions = _fetch_pia_regions()
    if pf_only:
        regions = [r for r in regions if r.get("port_forward")]
    regions.sort(key=lambda x: x["name"])

    if show_servers:
        total_servers = 0
        for r in regions:
            pf = "Yes" if r.get("port_forward") else "No"
            servers = r.get("servers", [])
            total_servers += len(servers)
            print(f"\n{r['id']} ({r['name']}) - Port Forward: {pf}")
            print(f"  Servers ({len(servers)}):")
            for s in servers:
                print(f"    - {s['cn']} ({s['ip']})")
        print(f"\n{'=' * 60}")
        print(f"Total: {len(regions)} regions, {total_servers} servers")
    else:
        print(f"\n{'Region ID':<25} {'Name':<30} {'Port Forward'}")
        print("-" * 60)
        for r in regions:
            pf = "Yes" if r.get("port_forward") else "No"
            print(f"{r['id']:<25} {r['name']:<30} {pf}")
        print(f"\nTotal: {len(regions)} regions")

    return 0


def _cmd_regions_proton(pf_only: bool, show_servers: bool, tier: int) -> int:
    """List ProtonVPN countries/servers"""
    print(f"MOLE v{__version__} - Available ProtonVPN Countries")
    print("=" * 60)
    print(f"(Showing servers for tier {tier}: {['Free', 'Basic', 'Plus'][tier]})")

    servers = _fetch_proton_servers(tier)

    if pf_only:
        servers = [s for s in servers if s["has_p2p"]]
        print("(Filtered to P2P servers - required for port forwarding)")

    countries = _get_proton_countries(servers)
    sorted_countries = sorted(countries.values(), key=lambda x: x["name"])

    if show_servers:
        total_servers = 0
        for country in sorted_countries:
            p2p = "Yes" if country["has_p2p"] else "No"
            country_servers = sorted(country["servers"], key=lambda x: x["load"])
            total_servers += len(country_servers)
            print(f"\n{country['code']} ({country['name']}) - P2P: {p2p}")
            print(f"  Servers ({len(country_servers)}):")
            for s in country_servers[:10]:  # Show top 10 by load
                p2p_flag = " [P2P]" if s["has_p2p"] else ""
                city = f" ({s['city']})" if s["city"] else ""
                print(f"    - {s['name']:<15} {s['load']:>3}% load{city}{p2p_flag}")
            if len(country_servers) > 10:
                print(f"    ... and {len(country_servers) - 10} more servers")
        print(f"\n{'=' * 60}")
        print(f"Total: {len(sorted_countries)} countries, {total_servers} servers")
    else:
        print(f"\n{'Country':<8} {'Name':<30} {'Servers':<10} {'P2P'}")
        print("-" * 60)
        for country in sorted_countries:
            p2p = "Yes" if country["has_p2p"] else "No"
            print(f"{country['code']:<8} {country['name']:<30} {len(country['servers']):<10} {p2p}")
        print(f"\nTotal: {len(sorted_countries)} countries, {len(servers)} servers")

    return 0


def cmd_restart(args):
    """Force VPN reconnection"""
    print(f"MOLE v{__version__} - Restart")

    if os.geteuid() != 0:
        print("Error: restart must be run as root (sudo mole restart)")
        return 1

    result = subprocess.run(
        ["systemctl", "is-active", "mole"],
        capture_output=True, text=True
    )

    if result.stdout.strip() != "active":
        print("Error: MOLE service is not running")
        print("Start with: sudo systemctl start mole")
        return 1

    # Handle --new-server flag
    if getattr(args, 'new_server', False):
        print("Requesting new server...")
        state_dir = Path(DEFAULT_STATE_DIR)
        (state_dir / "new-server").touch()

    print("Restarting MOLE service...")
    result = subprocess.run(
        ["systemctl", "restart", "mole"],
        capture_output=True, text=True
    )

    if result.returncode == 0:
        if getattr(args, 'new_server', False):
            print("Restart initiated with new server. Check status with: sudo mole status")
        else:
            print("Restart initiated. Check status with: sudo mole status")
    else:
        print(f"Restart failed: {result.stderr}")
        return 1

    return 0


def cmd_start(args):
    """Start the MOLE service"""
    if os.geteuid() != 0:
        print("Error: start requires root (sudo mole start)")
        return 1

    result = subprocess.run(
        ["systemctl", "is-active", "mole"],
        capture_output=True, text=True
    )

    if result.stdout.strip() == "active":
        print("MOLE service is already running")
        print("Use 'sudo mole restart' to reconnect")
        return 0

    print("Starting MOLE service...")
    result = subprocess.run(
        ["systemctl", "start", "mole"],
        capture_output=True, text=True
    )

    if result.returncode == 0:
        print("MOLE service started")
        print("Check status with: sudo mole status")
    else:
        print(f"Start failed: {result.stderr}")
        return 1

    return 0


def cmd_stop(args):
    """Stop the MOLE service"""
    if os.geteuid() != 0:
        print("Error: stop requires root (sudo mole stop)")
        return 1

    result = subprocess.run(
        ["systemctl", "is-active", "mole"],
        capture_output=True, text=True
    )

    if result.stdout.strip() != "active":
        print("MOLE service is not running")
        return 0

    print("Stopping MOLE service...")
    result = subprocess.run(
        ["systemctl", "stop", "mole"],
        capture_output=True, text=True
    )

    if result.returncode == 0:
        print("MOLE service stopped")
    else:
        print(f"Stop failed: {result.stderr}")
        return 1

    return 0


def cmd_logs(args):
    """Show MOLE logs"""
    cmd = ["journalctl", "-u", "mole"]

    if args.follow:
        cmd.append("-f")
    if args.lines:
        cmd.extend(["-n", str(args.lines)])

    os.execvp("journalctl", cmd)


def cmd_validate(args):
    """Validate configuration file"""
    print(f"MOLE v{__version__} - Config Validation")
    print("=" * 40)

    config_path = args.config if hasattr(args, 'config') and args.config else DEFAULT_CONFIG_FILE
    print(f"\nChecking: {config_path}")

    is_valid, issues = validate_config(config_path)

    if not issues:
        print("\nConfiguration is valid!")
        return 0

    print(f"\nFound {len(issues)} issue(s):\n")
    for issue in issues:
        if issue.startswith("Warning:"):
            print(f"  [WARN] {issue[9:]}")
        else:
            print(f"  [ERROR] {issue}")

    if is_valid:
        print("\nConfiguration is valid (with warnings)")
        return 0
    else:
        print("\nConfiguration has errors - please fix before running")
        return 1


def cmd_dns(args):
    """Test DNS over TLS functionality"""
    config = Config(args.config if hasattr(args, 'config') and args.config else DEFAULT_CONFIG_FILE)

    print(f"MOLE v{__version__} - DNS over TLS Test")
    print("=" * 50)

    if not config.dot_enabled:
        print("\nDNS over TLS is not enabled in config")
        print("  Add DOT_ENABLED=true to your config file")
        return 1

    dot_bind = config.dot_bind
    dot_port = config.dot_port

    print(f"\nDOT Server: {dot_bind}:{dot_port}")
    print(f"Upstream: {config.dot_upstream}")
    print(f"Block ads: {config.dot_block_ads}")
    print(f"Block malware: {config.dot_block_malware}")

    test_domains = [
        ("google.com", "Normal resolution"),
        ("cloudflare.com", "Normal resolution"),
    ]

    if config.dot_block_ads:
        test_domains.append(("doubleclick.net", "Should be BLOCKED (ads)"))

    print("\n" + "-" * 50)
    print("DNS Resolution Tests")
    print("-" * 50)

    use_namespace = args.namespace if hasattr(args, 'namespace') and args.namespace else False

    for domain, description in test_domains:
        print(f"\n{domain}")
        print(f"  Expected: {description}")

        dig_cmd = ["dig", "+short", "+time=5", "+tries=2", f"@{dot_bind}", domain]

        try:
            if use_namespace:
                result = run_in_netns(dig_cmd, config.netns, check=False)
            else:
                result = subprocess.run(dig_cmd, capture_output=True, text=True, timeout=10)

            if result.returncode == 0:
                output = result.stdout.strip()
                if output:
                    ips = output.split('\n')[:2]
                    print(f"  Result: Resolved -> {', '.join(ips)}")
                else:
                    print(f"  Result: BLOCKED (NXDOMAIN)")
            else:
                print(f"  Result: Query failed (server may not be running)")

        except subprocess.TimeoutExpired:
            print(f"  Result: Timeout (server may not be running)")
        except Exception as e:
            print(f"  Result: Error: {e}")

    return 0


def cmd_apikey(args):
    """Generate or show API key"""
    import secrets

    action = args.action if hasattr(args, 'action') and args.action else 'generate'
    config_path = args.config if hasattr(args, 'config') and args.config else DEFAULT_CONFIG_FILE

    if action == 'generate':
        existing_key = None
        try:
            config = Config(config_path)
            existing_key = config.http_api_key
        except Exception:
            pass

        if existing_key:
            print(f"An API key already exists in config.")
            response = input("\nGenerate a new key and replace it? [y/N]: ").strip().lower()
            if response not in ('y', 'yes'):
                print("Aborted.")
                return 0

        api_key = secrets.token_urlsafe(32)

        print(f"MOLE v{__version__} - API Key Generator")
        print("=" * 50)
        print(f"\nGenerated API Key:\n")
        print(f"  {api_key}")

        response = input(f"\nAdd this key to {config_path}? [Y/n]: ").strip().lower()
        if response in ('', 'y', 'yes'):
            try:
                with open(config_path, 'r') as f:
                    config_content = f.read()

                if re.search(r'^HTTP_API_KEY=', config_content, re.MULTILINE):
                    config_content = re.sub(
                        r'^HTTP_API_KEY=.*$',
                        f'HTTP_API_KEY={api_key}',
                        config_content,
                        flags=re.MULTILINE
                    )
                else:
                    if not config_content.endswith('\n'):
                        config_content += '\n'
                    config_content += f'\n# HTTP API Authentication\nHTTP_API_KEY={api_key}\n'

                with open(config_path, 'w') as f:
                    f.write(config_content)

                print(f"\nAPI key added to {config_path}")
                print("Restart MOLE for the new key to take effect: sudo systemctl restart mole")
            except PermissionError:
                print(f"\nError: Permission denied writing to {config_path}")
                print(f"\n  HTTP_API_KEY={api_key}")
            except Exception as e:
                print(f"\nError updating config: {e}")
        else:
            print(f"\nAdd this to your config file ({config_path}):\n")
            print(f"  HTTP_API_KEY={api_key}")

        print(f"\nUsage examples:\n")
        print(f"  curl -H 'X-API-Key: {api_key}' http://127.0.0.1:8080/v1/status")

    elif action == 'show':
        try:
            config = Config(config_path)
        except PermissionError:
            print(f"Error: Permission denied reading {config_path}")
            return 1

        api_key = config.http_api_key

        print(f"MOLE v{__version__} - API Key Status")
        print("=" * 50)

        if api_key:
            print(f"\nAPI Key configured: Yes")
            print(f"\nCurrent key:\n")
            print(f"  {api_key}")
        else:
            print(f"\nAPI Key configured: No")
            print(f"\nRun 'mole api-key generate' to create one")

    return 0


def cmd_autoselect(args):
    """Auto-select the best region/server based on latency"""
    try:
        configured = Config(getattr(args, 'config', DEFAULT_CONFIG_FILE))
        configured.proton_connection_mode
    except (ValueError, OSError):
        print('Configuration unavailable; no selection or configuration change performed.')
        return 1
    if configured.vpn_provider.lower() in ('proton', 'protonvpn') and configured.proton_connection_mode == 'provisioned':
        print('Provisioned mode does not use account discovery; use mole profiles activate.')
        return 1
    if getattr(args, 'config', DEFAULT_CONFIG_FILE) != DEFAULT_CONFIG_FILE:
        print('Account-backed autoselect only supports the default configuration; no change performed.')
        return 1
    test_servers = getattr(args, 'servers', False)
    region_filter = getattr(args, 'region', None)
    tier = getattr(args, 'tier', 2)

    # Auto-detect provider from config
    provider = None
    try:
        config = Config()
        provider = config.vpn_provider.lower()
    except Exception:
        provider = 'pia'

    if test_servers:
        print(f"MOLE v{__version__} - Auto-Select Server ({provider.upper()})")
    else:
        print(f"MOLE v{__version__} - Auto-Select {'Country' if provider == 'proton' else 'Region'} ({provider.upper()})")
    print("=" * 50)

    try:
        if provider == 'proton':
            return _cmd_autoselect_proton(test_servers, region_filter, tier)
        else:
            return _cmd_autoselect_pia(test_servers, region_filter)
    except Exception as e:
        print(f"Error: {e}")
        return 1


def _cmd_autoselect_pia(test_servers: bool, region_filter: str) -> int:
    """Auto-select best PIA region/server"""
    print("\nFetching regions with port forwarding support...")

    regions = _fetch_pia_regions()
    pf_regions = [r for r in regions if r.get("port_forward")]

    if region_filter:
        pf_regions = [r for r in pf_regions if r["id"] == region_filter]
        if not pf_regions:
            print(f"Error: Region '{region_filter}' not found or has no port forwarding")
            return 1
        print(f"Testing servers in region: {region_filter}")
    else:
        print(f"Found {len(pf_regions)} regions with port forwarding")

    if not pf_regions:
        print("Error: No regions with port forwarding found")
        return 1

    if test_servers:
        all_servers = []
        for region in pf_regions:
            for server in region.get("servers", []):
                all_servers.append({
                    "region_id": region["id"],
                    "region_name": region["name"],
                    "hostname": server["cn"],
                    "ip": server["ip"]
                })

        print(f"\nTesting {len(all_servers)} servers (this may take a few minutes)...")

        results = []

        def test_server(srv):
            latency = _ping_server(srv["ip"])
            return (srv, latency)

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(test_server, s): s for s in all_servers}
            for future in concurrent.futures.as_completed(futures):
                srv, latency = future.result()
                if latency is not None:
                    results.append((srv, latency))
                    print(f"  {srv['hostname']:<25} {latency:.1f} ms  ({srv['region_name']})")

        if not results:
            print("\nError: Could not reach any servers")
            return 1

        results.sort(key=lambda x: x[1])

        print(f"\n{'=' * 50}")
        print("Top 10 fastest servers:")
        print(f"{'=' * 50}")
        for i, (srv, latency) in enumerate(results[:10], 1):
            print(f"  {i}. {srv['hostname']:<25} {latency:.1f} ms  ({srv['region_id']})")

        best = results[0][0]
        best_latency = results[0][1]
        print(f"\nRecommended server: {best['hostname']} ({best_latency:.1f} ms)")

        response = input(f"\nApply this server to {DEFAULT_CONFIG_FILE}? [Y/n]: ").strip().lower()
        if response in ('', 'y', 'yes'):
            _apply_region_to_config(best['region_id'], best['hostname'])
        else:
            print(f"\nTo use this server, set in {DEFAULT_CONFIG_FILE}:")
            print(f"  PIA_REGION={best['region_id']}")
            print(f"  PIA_SERVER={best['hostname']}")

    else:
        print("\nTesting latency to each region (this may take a minute)...")

        results = []

        def test_region(region):
            servers = region.get("servers", [])
            if servers:
                latency = _ping_server(servers[0].get("ip"))
                return (region, latency)
            return (region, None)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(test_region, r): r for r in pf_regions}
            for future in concurrent.futures.as_completed(futures):
                region, latency = future.result()
                if latency is not None:
                    results.append((region, latency))
                    print(f"  {region['name']:<30} {latency:.1f} ms")

        if not results:
            print("\nError: Could not reach any servers")
            return 1

        results.sort(key=lambda x: x[1])

        print(f"\n{'=' * 50}")
        print("Top 5 fastest regions:")
        print(f"{'=' * 50}")
        for i, (region, latency) in enumerate(results[:5], 1):
            print(f"  {i}. {region['name']:<30} {latency:.1f} ms  (ID: {region['id']})")

        best = results[0][0]
        best_latency = results[0][1]
        print(f"\nRecommended region: {best['id']} ({best_latency:.1f} ms)")

        response = input(f"\nApply this region to {DEFAULT_CONFIG_FILE}? [Y/n]: ").strip().lower()
        if response in ('', 'y', 'yes'):
            _apply_region_to_config(best['id'])
        else:
            print(f"\nTo use this region, set in {DEFAULT_CONFIG_FILE}:")
            print(f"  PIA_REGION={best['id']}")

    return 0


def _cmd_autoselect_proton(test_servers: bool, country_filter: str, tier: int) -> int:
    """Auto-select best ProtonVPN country/server"""
    print("\nFetching servers with P2P support (required for port forwarding)...")
    print(f"(Tier {tier}: {['Free', 'Basic', 'Plus'][tier]})")

    servers = _fetch_proton_servers(tier)
    p2p_servers = [s for s in servers if s["has_p2p"]]

    if country_filter:
        country_filter = country_filter.upper()
        p2p_servers = [s for s in p2p_servers if s["country"] == country_filter]
        if not p2p_servers:
            print(f"Error: Country '{country_filter}' not found or has no P2P servers")
            return 1
        print(f"Testing servers in country: {country_filter}")
    else:
        print(f"Found {len(p2p_servers)} P2P servers")

    if not p2p_servers:
        print("Error: No P2P servers found (may require Plus plan)")
        return 1

    if test_servers:
        print(f"\nTesting {len(p2p_servers)} servers (this may take a few minutes)...")

        results = []

        def test_server(srv):
            latency = _ping_server(srv["entry_ip"])
            return (srv, latency)

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(test_server, s): s for s in p2p_servers}
            for future in concurrent.futures.as_completed(futures):
                srv, latency = future.result()
                if latency is not None:
                    results.append((srv, latency))
                    print(f"  {srv['name']:<15} {latency:.1f} ms  ({srv['country']}, {srv['load']}% load)")

        if not results:
            print("\nError: Could not reach any servers")
            return 1

        results.sort(key=lambda x: x[1])

        print(f"\n{'=' * 50}")
        print("Top 10 fastest servers:")
        print(f"{'=' * 50}")
        for i, (srv, latency) in enumerate(results[:10], 1):
            print(f"  {i}. {srv['name']:<15} {latency:.1f} ms  ({srv['country']}, {srv['load']}% load)")

        best = results[0][0]
        best_latency = results[0][1]
        print(f"\nRecommended server: {best['name']} ({best_latency:.1f} ms)")

        response = input(f"\nApply this server to {DEFAULT_CONFIG_FILE}? [Y/n]: ").strip().lower()
        if response in ('', 'y', 'yes'):
            _apply_proton_config(best['country'], best['name'])
        else:
            print(f"\nTo use this server, set in {DEFAULT_CONFIG_FILE}:")
            print(f"  PROTON_COUNTRY={best['country']}")
            print(f"  PROTON_SERVER={best['name']}")

    else:
        # Group by country and test one server per country
        countries = _get_proton_countries(p2p_servers)
        print(f"\nTesting latency to {len(countries)} countries (this may take a minute)...")

        results = []

        def test_country(country_data):
            # Pick server with lowest load for testing
            sorted_servers = sorted(country_data["servers"], key=lambda x: x["load"])
            if sorted_servers:
                latency = _ping_server(sorted_servers[0]["entry_ip"])
                return (country_data, latency)
            return (country_data, None)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(test_country, c): c for c in countries.values()}
            for future in concurrent.futures.as_completed(futures):
                country, latency = future.result()
                if latency is not None:
                    results.append((country, latency))
                    print(f"  {country['name']:<30} {latency:.1f} ms")

        if not results:
            print("\nError: Could not reach any servers")
            return 1

        results.sort(key=lambda x: x[1])

        print(f"\n{'=' * 50}")
        print("Top 5 fastest countries:")
        print(f"{'=' * 50}")
        for i, (country, latency) in enumerate(results[:5], 1):
            print(f"  {i}. {country['name']:<30} {latency:.1f} ms  ({country['code']})")

        best = results[0][0]
        best_latency = results[0][1]
        print(f"\nRecommended country: {best['code']} ({best_latency:.1f} ms)")

        response = input(f"\nApply this country to {DEFAULT_CONFIG_FILE}? [Y/n]: ").strip().lower()
        if response in ('', 'y', 'yes'):
            _apply_proton_config(best['code'])
        else:
            print(f"\nTo use this country, set in {DEFAULT_CONFIG_FILE}:")
            print(f"  PROTON_COUNTRY={best['code']}")

    return 0


def cmd_speedtest(args):
    """Test VPN connection speed"""
    netns = "vpn"

    print(f"MOLE v{__version__} - Speed Test")
    print("=" * 40)

    result = run_cmd(["ip", "netns", "list"], check=False)
    if netns not in result.stdout:
        print("Error: VPN namespace not running")
        return 1

    result = run_in_netns(["ip", "link", "show", "mole"], netns, check=False)
    if result.returncode != 0:
        print("Error: VPN interface not up")
        return 1

    print("\nTesting download speed...")

    test_urls = [
        ("Cloudflare", "https://speed.cloudflare.com/__down?bytes=104857600"),
        ("Google", "https://storage.googleapis.com/youtube-downloads/speedtest/100MB.bin"),
    ]

    for name, url in test_urls:
        print(f"\n  Testing {name}...")
        try:
            start_time = time.time()
            result = run_in_netns([
                "curl", "-s", "-o", "/dev/null",
                "-w", "%{size_download}",
                "-m", "30",
                url
            ], netns, check=False)

            elapsed = time.time() - start_time

            if result.returncode == 0 and result.stdout.strip():
                bytes_downloaded = int(result.stdout.strip())
                if bytes_downloaded > 0 and elapsed > 0:
                    speed_mbps = (bytes_downloaded * 8) / (elapsed * 1000000)
                    speed_mbs = bytes_downloaded / (elapsed * 1000000)
                    print(f"    Downloaded: {bytes_downloaded / 1000000:.1f} MB in {elapsed:.1f}s")
                    print(f"    Speed: {speed_mbps:.1f} Mbps ({speed_mbs:.1f} MB/s)")
                    break
        except Exception as e:
            print(f"    Error: {e}")

    print("\nTesting latency...")
    state_dir = Path(DEFAULT_STATE_DIR)
    server_ip_file = state_dir / "server_ip"
    if server_ip_file.exists():
        server_ip = server_ip_file.read_text().strip()
        result = run_in_netns([
            "ping", "-c", "5", "-q", server_ip
        ], netns, check=False)
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if 'rtt' in line or 'round-trip' in line:
                    parts = line.split('=')
                    if len(parts) >= 2:
                        times = parts[1].strip().split('/')
                        if len(times) >= 2:
                            print(f"  VPN Server latency: {times[1]} ms (avg)")

    return 0


def cmd_stats(args):
    """Show bandwidth statistics"""
    netns = "vpn"
    state_dir = Path(DEFAULT_STATE_DIR)
    stats_file = state_dir / "bandwidth_stats.json"

    print(f"MOLE v{__version__} - Bandwidth Statistics")
    print("=" * 40)

    result = run_in_netns(["wg", "show", "mole", "transfer"], netns, check=False)

    current_rx = 0
    current_tx = 0

    if result.returncode == 0 and result.stdout.strip():
        parts = result.stdout.strip().split()
        if len(parts) >= 3:
            current_rx = int(parts[1])
            current_tx = int(parts[2])

    stats = {"sessions": [], "total_rx": 0, "total_tx": 0}
    if stats_file.exists():
        try:
            stats = json.loads(stats_file.read_text())
        except Exception:
            pass

    def format_bytes(b):
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if abs(b) < 1024.0:
                return f"{b:.2f} {unit}"
            b /= 1024.0
        return f"{b:.2f} PB"

    print(f"\nCurrent session:")
    print(f"  Downloaded: {format_bytes(current_rx)}")
    print(f"  Uploaded:   {format_bytes(current_tx)}")

    total_rx = stats.get("total_rx", 0) + current_rx
    total_tx = stats.get("total_tx", 0) + current_tx

    print(f"\nAll time totals:")
    print(f"  Downloaded: {format_bytes(total_rx)}")
    print(f"  Uploaded:   {format_bytes(total_tx)}")
    print(f"  Total:      {format_bytes(total_rx + total_tx)}")

    if args.save:
        new_session = {
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "rx": current_rx,
            "tx": current_tx
        }
        stats["sessions"].append(new_session)
        stats["total_rx"] = stats.get("total_rx", 0) + current_rx
        stats["total_tx"] = stats.get("total_tx", 0) + current_tx
        stats["sessions"] = stats["sessions"][-100:]

        secure_write_file(stats_file, json.dumps(stats, indent=2))
        print(f"\nStats saved to {stats_file}")

    return 0


def cmd_qbittorrent(args):
    """Manage qBittorrent in the VPN namespace"""
    action = getattr(args, 'action', 'status')

    if action == 'setup':
        return _qbittorrent_setup(args)
    elif action == 'start':
        return _qbittorrent_control('start')
    elif action == 'stop':
        return _qbittorrent_control('stop')
    elif action == 'status':
        return _qbittorrent_status()
    elif action == 'enable':
        return _qbittorrent_control('enable')
    elif action == 'disable':
        return _qbittorrent_control('disable')
    elif action == 'passthrough':
        return _qbittorrent_passthrough(args)
    elif action == 'port':
        return _qbittorrent_port(args)
    else:
        print(f"Unknown action: {action}")
        return 1


def _qbittorrent_setup(args):
    """Setup qBittorrent to run in VPN namespace"""
    print(f"MOLE v{__version__} - qBittorrent Setup")
    print("=" * 50)

    if os.geteuid() != 0:
        print("Error: setup must be run as root (sudo mole qbittorrent setup)")
        return 1

    result = run_cmd(["which", "qbittorrent-nox"], check=False)
    if result.returncode != 0:
        print("Error: qbittorrent-nox is not installed")
        print("Install with: sudo apt install qbittorrent-nox")
        return 1

    config = Config()

    user = getattr(args, 'user', None) or config.qb_user
    if not user:
        import pwd
        for p in pwd.getpwall():
            if 1000 <= p.pw_uid < 65000 and p.pw_shell not in ('/bin/false', '/usr/sbin/nologin'):
                user = p.pw_name
                break

    port = getattr(args, 'port', None) or config.qb_port or 8080

    print(f"\nConfiguration:")
    print(f"  User: {user}")
    print(f"  Namespace: {config.netns}")
    print(f"  Web UI Port: {port}")

    config_file = Path(DEFAULT_CONFIG_FILE)
    if config_file.exists():
        content = config_file.read_text()
        updated = False

        if 'QB_PORT=' in content:
            new_content = re.sub(r'QB_PORT=\d*', f'QB_PORT={port}', content)
        else:
            new_content = content.rstrip() + f'\nQB_PORT={port}\n'
        if new_content != content:
            content = new_content
            updated = True

        if 'QB_USER=' in content:
            new_content = re.sub(r'QB_USER=.*', f'QB_USER={user}', content)
        else:
            new_content = content.rstrip() + f'\nQB_USER={user}\n'
        if new_content != content:
            content = new_content
            updated = True

        if updated:
            config_file.write_text(content)

    print("\nCreating wrapper scripts and service files...")
    if not _qbittorrent_setup_services(enable_passthrough=False, verbose=True):
        return 1

    print("\nService created successfully!")
    print(f"\nAccess Web UI at: http://{config.veth_vpn_ip}:{port}")

    response = input("\nEnable and start qbittorrent-mole now? [Y/n]: ").strip().lower()
    if response not in ('n', 'no'):
        subprocess.run(["systemctl", "enable", "qbittorrent-mole"], check=False)
        result = subprocess.run(["systemctl", "is-active", "mole"], capture_output=True, text=True)
        if result.stdout.strip() == "active":
            subprocess.run(["systemctl", "start", "qbittorrent-mole"], check=False)
            print("qBittorrent started in VPN namespace!")

    return 0


def _qbittorrent_control(action):
    """Start/stop/enable/disable qbittorrent-mole service"""
    if os.geteuid() != 0:
        print(f"Error: {action} must be run as root")
        return 1

    service = "qbittorrent-mole"

    result = subprocess.run(["systemctl", "cat", service], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Error: {service} service not found")
        print("Run 'sudo mole qbittorrent setup' first")
        return 1

    subprocess.run(["systemctl", action, service], capture_output=True, text=True)
    print(f"Service {action}ed successfully")

    return 0


def _qbittorrent_status():
    """Show qbittorrent-mole service status"""
    service = "qbittorrent-mole"

    print(f"MOLE v{__version__} - qBittorrent Status")
    print("=" * 50)

    result = subprocess.run(["systemctl", "cat", service], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"\nService '{service}' not configured")
        print("Run 'sudo mole qbittorrent setup' to create it")
        return 0

    result = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True)
    status = result.stdout.strip()
    print(f"\nService: {status}")

    result = subprocess.run(["systemctl", "is-enabled", service], capture_output=True, text=True)
    enabled = result.stdout.strip()
    print(f"Enabled: {enabled}")

    if status == "active":
        config = Config()
        qb_port = config.qb_port or 8080

        print(f"\nWeb UI: http://{config.veth_vpn_ip}:{qb_port}")

        pt_result = subprocess.run(
            ["systemctl", "is-active", "qbittorrent-passthrough"],
            capture_output=True, text=True
        )
        if pt_result.stdout.strip() == "active":
            print(
                f"        http://{config.qb_passthrough_bind}:{qb_port} "
                f"(passthrough active, mode: {config.qb_passthrough_mode})"
            )

    return 0


def _qbittorrent_passthrough(args):
    """Reconcile and enable the configured qBittorrent passthrough."""
    print(f"MOLE v{__version__} - qBittorrent Passthrough")
    print("=" * 50)

    if os.geteuid() != 0:
        print("Error: passthrough must be run as root")
        return 1

    config = Config()
    try:
        dependency = _qbittorrent_passthrough_dependency(config)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1

    if _qbittorrent_passthrough_executable(config) is None:
        print(
            f"Error: {dependency} is not installed "
            f"(required for QB_PASSTHROUGH_MODE={config.qb_passthrough_mode})"
        )
        print(f"Install with: sudo apt install {dependency}")
        return 1

    was_active = subprocess.run(
        ["systemctl", "is-active", "qbittorrent-passthrough"],
        capture_output=True,
        text=True,
    ).stdout.strip() == "active"

    print(
        f"Reconciling {config.qb_passthrough_mode} passthrough at "
        f"{config.qb_passthrough_bind}:{config.qb_port}..."
    )
    if not _qbittorrent_setup_services(enable_passthrough=True, verbose=True):
        return 1

    subprocess.run(["systemctl", "enable", "qbittorrent-passthrough"], check=False)
    action = "restart" if was_active else "start"
    result = subprocess.run(
        ["systemctl", action, "qbittorrent-passthrough"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(f"Error: failed to {action} qbittorrent-passthrough")
        if result.stderr.strip():
            print(result.stderr.strip())
        return 1

    print(f"\nPassthrough enabled (mode: {config.qb_passthrough_mode})")
    print(f"qBittorrent Web UI: http://{config.qb_passthrough_bind}:{config.qb_port}")

    return 0


def _qbittorrent_port(args):
    """Change qBittorrent Web UI port"""

    if os.geteuid() != 0:
        print("Error: port must be run as root")
        return 1

    new_port = getattr(args, 'port', None)
    if not new_port:
        print("Error: Please specify a port number")
        return 1

    print(f"MOLE v{__version__} - Change qBittorrent Port")
    print("=" * 50)
    print(f"\nChanging port to {new_port}...")

    config_file = Path(DEFAULT_CONFIG_FILE)
    if config_file.exists():
        content = config_file.read_text()

        if 'QB_PORT=' in content:
            new_content = re.sub(r'QB_PORT=\d+', f'QB_PORT={new_port}', content)
        else:
            new_content = re.sub(
                r'(QB_API_URL=http://[^:]+:)\d+',
                f'\\g<1>{new_port}',
                content
            )

        if new_content != content:
            config_file.write_text(new_content)
            print(f"  Updated: {config_file}")

    # Wrapper scripts read config at runtime, so just restart services
    print("\nRestarting services...")
    for service in ["qbittorrent-mole", "qbittorrent-passthrough"]:
        result = subprocess.run(
            ["systemctl", "is-active", service],
            capture_output=True, text=True
        )
        if result.stdout.strip() == "active":
            subprocess.run(["systemctl", "restart", service], check=False)
            print(f"  Restarted: {service}")

    config = Config()
    print(f"\nqBittorrent port changed to {new_port}")
    print(f"Web UI: http://{config.veth_vpn_ip}:{new_port}")

    return 0


def cmd_run(args):
    """Run the VPN manager"""
    from .mole import Mole

    config_path = getattr(args, 'config', DEFAULT_CONFIG_FILE)

    # Validate before bringing anything up. Errors (e.g. HTTP_API_KEY missing
    # under HTTP_API_REQUIRE_AUTH=auto with non-loopback bind) abort startup
    # so we don't establish a VPN tunnel only to fail at API spawn.
    is_valid, issues = validate_config(config_path)
    if not is_valid:
        sys.stderr.write(f"MOLE: refusing to start, configuration has errors:\n")
        for issue in issues:
            if issue.startswith("Warning:"):
                continue
            sys.stderr.write(f"  [ERROR] {issue}\n")
        sys.stderr.write(
            "  Run 'mole validate' to see the full report, or fix the listed "
            "issues and try again.\n"
        )
        return 1
    # Surface non-fatal warnings on the console so they're not silently lost.
    for issue in issues:
        if issue.startswith("Warning:"):
            sys.stderr.write(f"MOLE: [WARN] {issue[len('Warning: '):]}\n")

    mole = Mole(config_path)
    asyncio.run(mole.run())
    return 0


# ═══════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description=f"MOLE v{__version__} - Managed Obfuscated Link Environment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  init        Initialize directory structure and config
  status      Show current VPN status
  ip          Show current public IP through VPN
  regions     List available VPN regions/countries
  autoselect  Find fastest region/country with port forwarding
  speedtest   Test VPN connection speed
  stats       Show bandwidth statistics
  validate    Validate configuration file
  qbittorrent Manage qBittorrent in VPN namespace
  start       Start the VPN service
  restart     Force VPN reconnection
  stop        Stop the VPN service
  logs        Show service logs
  run         Run the VPN manager (used by systemd)

Examples:
  sudo mole init               # First-time setup
  mole validate                # Check config for errors
  sudo mole start              # Start VPN service
  sudo mole status             # Check VPN status
  mole ip                      # Show VPN public IP
  mole autoselect              # Find fastest region/country
  sudo mole qbittorrent setup  # Setup qBittorrent in VPN namespace
"""
    )

    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"MOLE v{__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    from .profile_commands import cmd_profiles
    profiles = subparsers.add_parser('profiles', help='Manage private provisioned profiles')
    profile_actions = profiles.add_subparsers(dest='profile_action', required=True)
    for action in ('import', 'inspect', 'activate'):
        command = profile_actions.add_parser(action)
        command.add_argument('--config', default=DEFAULT_CONFIG_FILE)
        if action == 'import':
            command.add_argument('--manifest', required=True)
            command.add_argument('--from-proton', action='store_true',
                                 help='Look up expiries during import into a user-owned store. For root-owned '
                                      'stores run profiles proton-expiry as a non-root user, then import manually.')
        else:
            command.add_argument('--bundle', required=(action == 'activate'))
        if action == 'inspect':
            command.add_argument('--json', action='store_true')
    proton_expiry = profile_actions.add_parser('proton-expiry', help='Read expiry without importing profiles')
    proton_expiry.add_argument('--wireguard', action='append', required=True, metavar='PRIVATE_FILE')
    proton_expiry.add_argument('--client-version', default=DEFAULT_PROTON_CLIENT_VERSION)

    # init command
    init_parser = subparsers.add_parser("init", help="Initialize MOLE")
    init_parser.add_argument("-f", "--force", action="store_true", help="Overwrite existing files")

    # status command
    status_parser = subparsers.add_parser("status", help="Show VPN status")
    status_parser.add_argument('--config', default=DEFAULT_CONFIG_FILE)

    # ip command
    subparsers.add_parser("ip", help="Show current public IP")

    # dns command
    dns_parser = subparsers.add_parser("dns", help="Test DNS over TLS functionality")
    dns_parser.add_argument("-c", "--config", default=DEFAULT_CONFIG_FILE, help="Path to configuration file")
    dns_parser.add_argument("-n", "--namespace", action="store_true", help="Run tests from inside VPN namespace")

    # api-key command
    apikey_parser = subparsers.add_parser("api-key", help="Generate or show API key")
    apikey_parser.add_argument("action", nargs="?", choices=["generate", "show"], default="generate")
    apikey_parser.add_argument("-c", "--config", default=DEFAULT_CONFIG_FILE)

    # regions command
    regions_parser = subparsers.add_parser("regions", help="List VPN regions/countries")
    regions_parser.add_argument('--config', default=DEFAULT_CONFIG_FILE)
    regions_parser.add_argument("provider", nargs="?", default=None,
                                help="Provider (pia or proton). Auto-detects from config if not specified")
    regions_parser.add_argument("--pf", "--port-forward", dest="port_forward", action="store_true",
                                help="Only show regions/countries with port forwarding (P2P for ProtonVPN)")
    regions_parser.add_argument("-s", "--servers", action="store_true",
                                help="Show individual servers per region/country")
    regions_parser.add_argument("-t", "--tier", type=int, default=2, choices=[0, 1, 2],
                                help="ProtonVPN only: tier filter (0=free, 1=basic, 2=plus)")

    # autoselect command
    autoselect_parser = subparsers.add_parser("autoselect", help="Find fastest region/country")
    autoselect_parser.add_argument('--config', default=DEFAULT_CONFIG_FILE)
    autoselect_parser.add_argument("-s", "--servers", action="store_true",
                                   help="Test individual servers instead of regions/countries")
    autoselect_parser.add_argument("-r", "--region", type=str, default=None,
                                   help="Filter to specific region (PIA) or country code (ProtonVPN)")
    autoselect_parser.add_argument("-t", "--tier", type=int, default=2, choices=[0, 1, 2],
                                   help="ProtonVPN only: tier filter (0=free, 1=basic, 2=plus)")

    # speedtest command
    subparsers.add_parser("speedtest", help="Test VPN speed")

    # stats command
    stats_parser = subparsers.add_parser("stats", help="Show bandwidth statistics")
    stats_parser.add_argument("--save", action="store_true")

    # validate command
    validate_parser = subparsers.add_parser("validate", help="Validate config file")
    validate_parser.add_argument("-c", "--config", default=DEFAULT_CONFIG_FILE)

    # qbittorrent command
    qb_parser = subparsers.add_parser("qbittorrent", help="Manage qBittorrent in VPN namespace")
    qb_parser.add_argument("action", nargs="?", default="status",
                          choices=["setup", "start", "stop", "status", "enable", "disable", "passthrough", "port"])
    qb_parser.add_argument("--user", "-u", help="User to run qBittorrent as")
    qb_parser.add_argument("--port", "-p", type=int, default=None,
                          help="Web UI port (default: from config or 8080)")

    # start command
    subparsers.add_parser("start", help="Start the VPN service")

    # restart command
    restart_parser = subparsers.add_parser("restart", help="Force VPN reconnection")
    restart_parser.add_argument("--new-server", "-n", action="store_true",
                                help="Connect to a different server instead of the last used one")

    # stop command
    subparsers.add_parser("stop", help="Stop the VPN service")

    # logs command
    logs_parser = subparsers.add_parser("logs", help="Show service logs")
    logs_parser.add_argument("-f", "--follow", action="store_true")
    logs_parser.add_argument("-n", "--lines", type=int, default=50)

    # run command
    run_parser = subparsers.add_parser("run", help="Run VPN manager")
    run_parser.add_argument("-c", "--config", default=DEFAULT_CONFIG_FILE)

    args = parser.parse_args()

    # Setup logging
    global log
    log = setup_logging(quiet=(args.command in ["status", "ip", "dns", "api-key", "regions", "stats"]))

    # Route to command
    commands = {
        'profiles': cmd_profiles,
        "init": cmd_init,
        "status": cmd_status,
        "ip": cmd_ip,
        "dns": cmd_dns,
        "api-key": cmd_apikey,
        "regions": cmd_regions,
        "autoselect": cmd_autoselect,
        "speedtest": cmd_speedtest,
        "stats": cmd_stats,
        "validate": cmd_validate,
        "qbittorrent": cmd_qbittorrent,
        "start": cmd_start,
        "restart": cmd_restart,
        "stop": cmd_stop,
        "logs": cmd_logs,
        "run": cmd_run,
    }

    if args.command in commands:
        return commands[args.command](args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
