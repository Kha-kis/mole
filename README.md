# MOLE - Managed Obfuscated Link Environment

A VPN tunnel manager with automatic port forwarding and torrent client integration.

MOLE runs your VPN connection in an isolated network namespace, automatically handles token renewal, port forwarding keepalive, and updates your torrent client's listening port.

## Features

- **Network Namespace Isolation** - VPN traffic is isolated from host network
- **Kill Switch** - Blocks all traffic if VPN connection drops
- **DNS over TLS** - Encrypted DNS with caching, filtering, and auto-updating blocklists
- **HTTP Proxy** - Authenticated proxy to route traffic through VPN
- **HTTP Control API** - REST API to query/control VPN state
- **Automatic Token Renewal** - Refreshes VPN credentials before expiration
- **Port Forwarding** - Automatically requests and maintains forwarded ports
- **Torrent Client Integration** - Updates qBittorrent's listening port via API
- **Health Monitoring** - Watchdog detects and recovers from connection failures
- **Systemd Integration** - Runs as a proper system service
- **Server Stickiness** - Remembers and prefers last working server
- **Multi-Region Fallback** - Comma-separated region/country list for failover
- **Latency-Based Selection** - Choose servers based on ping time
- **Speed Testing** - Test VPN connection speed
- **Bandwidth Statistics** - Track upload/download usage over time

## Supported Providers

### PIA (Private Internet Access)
- Port forwarding with 60-day persistence
- Dedicated IP support
- Latency-based server selection
- Multi-region fallback
- IPv6 leak prevention

### ProtonVPN
- WireGuard protocol
- Port forwarding via NAT-PMP (Plus plan required)
- NetShield DNS filtering (malware, ads, trackers)
- Multi-country fallback
- Latency-based server selection
- Server stickiness (remembers last server)
- Certificate persistence (1-year validity)

## Supported Torrent Clients

- **qBittorrent** - Via Web API

## Requirements

### Required
- Linux with network namespace support
- WireGuard (`wireguard-tools`)
- Python 3.8+
- curl
- Root access (for network namespace management)

### For ProtonVPN
- `natpmpc` for port forwarding (`apt install natpmpc`)
- `proton-client` only in legacy account-API mode. Provisioned mode requires
  nftables, cgroup v2 and an independent exit validator instead.

## Installation

```bash
git clone https://github.com/Kha-kis/mole.git
cd mole
sudo ./install.sh
```

The installer will:
- Check and install required dependencies (wireguard-tools, curl, etc.)
- Install the `mole` command to `/usr/local/bin/`
- Install the systemd service
- Run interactive setup wizard

PIA and legacy account-API setup can select a server and start the service.
Provisioned setup leaves the service stopped for you to configure its validator,
namespace DNS and profiles.

## Upgrading

For an in-place upgrade on a configured host, use `--upgrade`:

```bash
git pull
sudo ./install.sh --upgrade
sudo systemctl restart mole
```

`--upgrade` mirrors `mole_pkg/` into `/usr/local/lib/mole/` (deletions
in the repo are propagated via `rsync --delete` so old modules don't
linger), reinstalls the systemd unit, and **stops short of starting
the service** so you can review the change before cutting over. It
skips dependency installation and the interactive `mole init` wizard.

After restart, allow up to ~3 minutes for the watchdog VPN-renewal
cycle if the first reconnect attempt races with `wg-quick`.

## Uninstallation

```bash
sudo ./uninstall.sh
```

The uninstaller will:
- Stop and disable `qbittorrent-mole` service (if installed)
- Stop and disable `mole` service
- Remove the binary and service files
- Optionally remove configuration and state files

**Note:** The network namespace and veth interfaces are preserved. To remove manually:
```bash
sudo ip link del veth-host
sudo ip netns del vpn
```

## Configuration

The setup wizard (`mole init`) will guide you through configuration. You can also edit `/etc/mole/config` directly.

### PIA Configuration

```ini
VPN_PROVIDER=pia

# PIA Credentials
PIA_USER=your_username
PIA_PASS=your_password

# Region (or comma-separated fallback list, tried in order)
PIA_REGION=ca_toronto,ca_montreal,us_chicago

# Specific server (optional, overrides auto-selection)
# PIA_SERVER=toronto420

# Dedicated IP token (optional)
# PIA_DIP_TOKEN=dip_xxxxxxxxxxxxxxxx

# Max latency threshold (optional, in ms)
# PIA_MAX_LATENCY=100

# Port Forwarding
PORT_FORWARD=true
```

### ProtonVPN Configuration

```ini
VPN_PROVIDER=proton

# ProtonVPN Credentials (your Proton account)
PROTON_USER=your_email@example.com
PROTON_PASS=your_password

# Account tier (0=free, 1=basic, 2=plus/visionary)
PROTON_TIER=2

# Country (or comma-separated fallback list, tried in order)
# Use 2-letter codes: US, NL, CH, DE, etc.
PROTON_COUNTRY=NL,DE,CH

# Specific server (optional)
# PROTON_SERVER=NL#458

# Max latency threshold (optional, in ms)
# PROTON_MAX_LATENCY=100

# NetShield DNS filtering (Plus plan only)
# 0=off, 1=block malware, 2=block malware+ads+trackers
PROTON_NETSHIELD=2

# Prefer reconnecting to last used server (default: true)
PROTON_PREFER_LAST_SERVER=true

# Port Forwarding (requires Plus plan)
PORT_FORWARD=true

# Optional. Default for VPN_PROVIDER=proton is 45 (NAT-PMP TTL ~60s);
# default for PIA is 900 (long-lived signed-payload model). Set
# explicitly only to override the provider-aware default.
# KEEPALIVE_INTERVAL=45
```

### Common Settings

```ini
# Network Namespace
NETNS_NAME=vpn
VETH_HOST_IP=10.200.200.1
VETH_VPN_IP=10.200.200.2

# Host network interface (for NAT)
HOST_INTERFACE=eth0

# Torrent Client (qbittorrent or none)
TORRENT_CLIENT=qbittorrent
QB_PORT=8080
QB_USER=youruser
# Optional: pin qBittorrent to an existing namespace resolver file.
# 'auto' means /etc/netns/<NETNS_NAME>/resolv.conf; absolute paths also work.
# QB_DNS_RESOLV_CONF=auto
# File-backed Basic auth for MOLE's qBittorrent API updates
# QB_API_AUTH_FILE=/etc/mole/qbittorrent-upstream.auth

# qBittorrent WebUI request timeout in seconds (default: 15)
# Raise this if you have many torrents (10k+) and see repeated
# "qBittorrent connection-status timed out" warnings — qBit's WebUI
# is single-threaded and occasionally pauses under heavy state load.
# QB_API_TIMEOUT=15

# Whether to write `DNS = ...` into the generated WireGuard config.
# Default: false. With the standard netns layout, /etc/resolv.conf is
# bind-mounted from /etc/netns/<NS>/resolv.conf, which makes wg-quick's
# resolvconf hook fail (`mv: cannot move ...`). The interface comes up,
# resolvconf fails, wg-quick tears it back down, and mole's watchdog
# spends the next ~3 minutes recovering — repeated daily on renewal.
# Set to true ONLY when running mole without netns isolation.
# WG_DNS_IN_CONF=false
```

## Usage

For multiple opt-in native Proton/qBittorrent pairs on one Linux host, use
the [named service templates](examples/systemd/README.md). The ordinary
`mole.service` commands below still target the unnamed deployment.
Use `mole status --config /etc/mole/instances/alpha/config` for a named
pair. A queued profile or an active service alone does not establish
workload readiness.

### Start the service

```bash
sudo systemctl start mole
```

### Check status

```bash
sudo mole status
```

### View logs

```bash
sudo mole logs -f
```

### Force new server selection

```bash
# For ProtonVPN - forces selection of a new server on next restart
sudo touch /var/lib/mole/new-server
sudo systemctl restart mole
```

### Commands

```
mole --version       Show version
mole validate        Validate configuration file
mole ip              Show current public IP through VPN
mole dns             Test DNS over TLS functionality
sudo mole dns -n     Test DNS from inside VPN namespace
mole api-key generate  Generate a new API key
sudo mole api-key show Show current API key status
mole regions [provider] [--pf] [--servers]  List VPN regions/countries
mole autoselect [-s] [-r REGION]  Find fastest region/country
mole speedtest       Test VPN connection speed
mole stats [--save]  Show bandwidth statistics
sudo mole init       Initialize directory structure (or reconfigure)
sudo mole status     Show VPN connection status
sudo mole qbittorrent setup    Setup qBittorrent in VPN namespace
sudo mole qbittorrent start    Start qBittorrent service
sudo mole qbittorrent stop     Stop qBittorrent service
mole qbittorrent status        Check qBittorrent status
sudo mole start      Start the VPN service
sudo mole restart    Force VPN reconnection
sudo mole stop       Stop the VPN service
sudo mole logs       Show service logs (use -f to follow)
sudo mole run        Run the VPN manager (used by systemd)
```

## Provider-Specific Features

### PIA Features

#### Dedicated IP
If you have a PIA Dedicated IP, configure it with your DIP token:
```ini
PIA_DIP_TOKEN=dip_xxxxxxxxxxxxxxxx
```

#### Port Forwarding Persistence
MOLE automatically persists your forwarded port for up to 60 days. The port signature is saved and reused across restarts.

### ProtonVPN Features

#### Verified Recovery

A connection is ready only after a recent handshake with the intended peer and
successful HTTPS transport through WireGuard. `VPN_READY_TIMEOUT` defaults to
30 seconds. `VPN_READY_PROBES` takes two distinct public HTTPS URLs; either may
succeed. HTTP denial still proves transport. Endpoint ping is not required.

Automatic server failover is off by default. To enable it, set
`PROTON_FAILOVER_ENABLED=true` and `PROTON_FAILOVER_SERVERS` to an ordered,
comma-separated list of approved Proton names. A `PROTON_SERVER` pin must belong
to that list and starts the ordering. Saved-server and new-server requests cannot
escape it. Without failover, an unavailable explicit pin fails closed rather
than silently selecting a different server.

Recovery tries at most three distinct physical endpoints per cycle, skips failed
addresses for at least 900 seconds, and backs off from 30 to 300 seconds after
exhaustion. Overlapping renewal requests share one owner. Logical names can move
between providers/ASNs; approve tracker authorization separately.

NAT-PMP commands are asynchronous, limited to 10 seconds each and cleaned up on
cancellation. Only matching UDP/TCP mappings are adopted. Short leases shorten
the refresh interval. After three forwarding failures, one coordinated recovery
may reconnect the same endpoint and then try approved alternatives. A verified
VPN with unavailable forwarding remains private but degraded; failure of every
tunnel remains blocked. No automatic tracker authorization changes are made.

The API retains its existing fields and adds `tunnel_ready`, `forwarding_ready`,
`client_ready`, `hook_ready`, `generation` and `last_error`. `connected` now means
current verified tunnel evidence, not merely an existing interface. Saved ports
are historical unless `forwarding_ready` is true. Runtime evidence is bound to
the current process/boot and expires. Prometheus exposes separate readiness gauges.

The default legacy Proton client identity is 6.2.0. `PROTON_CLIENT_VERSION` accepts an
explicit numeric major.minor.patch override, applied equally to new and loaded
sessions. A structured compatibility rejection stops password-login fallback.
Do not guess versions or disable TLS verification to work around rejection.

Proton SDK work runs in owned helper processes: authentication has a 120-second
budget and API jobs 45 seconds. Jobs serialize saved-session updates through
private staging files; only a successful, current-generation result is adopted.
Timeout and cancellation stop the owned process group before retiring staging.
Credentials travel through private pipes, not command arguments or diagnostic logs.

Namespace initialization has a 120-second outer budget and installs blocking
policies before enabling its external link. Ordinary runtime network/service
commands have 10 seconds, WireGuard and hooks 30 seconds, and asynchronous latency
probes three seconds each (at most ten concurrent). Preparing an alternative
does not relabel the installed tunnel or stop its monitoring and lease renewal.

Current validation is synthetic. Live tunnel, DNS, port forwarding, client and
tracker acceptance remain deployment gates. PIA's provider API internals were
not rewritten by this Proton-focused change. Python 3.8 syntax is checked, not
an actual Python 3.8 interpreter run. Kernel-level process creation/reaping may
delay cancellation cleanup beyond the configured operation budget.

#### Server Stickiness
By default, MOLE remembers the last working server and reconnects to it:
```ini
PROTON_PREFER_LAST_SERVER=true  # default
```

To force a new server selection:
```bash
sudo touch /var/lib/mole/new-server
sudo systemctl restart mole
```

#### NetShield DNS Filtering
ProtonVPN Plus users can enable NetShield for DNS-based filtering:
```ini
PROTON_NETSHIELD=0  # Off
PROTON_NETSHIELD=1  # Block malware
PROTON_NETSHIELD=2  # Block malware + ads + trackers
```

#### Certificate Persistence
In legacy account-API mode, Mole reuses a saved certificate while its recorded
provider expiry remains valid. Do not infer a fixed lifetime from a key or file
age. The legacy record is `/var/lib/mole/proton_certificate.json`; account API
availability may still affect reconnection. Provisioned mode instead uses the
explicit import/expiry workflow below and never renews credentials silently.

### Provisioned Proton Profiles (Recommended)

Use `PROTON_CONNECTION_MODE=provisioned` for new Proton setups. Existing configs
with no mode retain account-API behavior and receive a migration warning; PIA
behavior is unchanged. This is one provider path inside the same daemon, not
a second VPN or qBittorrent service.

The retained API adapter defaults to core identity 6.2.0; an explicit
`PROTON_CLIENT_VERSION` override still wins. This compatibility setting is not
a dependency of profile mode.

Routine startup/recovery uses only approved imported profiles. It does not need
the optional Proton SDK, account credentials, an app-version identity, catalogue
access or certificate registration. Account-assisted renewal is not implemented:
obtain replacement credentials from the provider and import them deliberately.

Prerequisites include nftables/cgroup-v2 enforcement, a trusted exit validator
advertising `provisioned_profiles_v1`, an explicitly delegated probe cgroup, and
private profile metadata. V1 supports one IPv4 peer per profile, an IPv4 /32
address, IPv4 default routing and a literal endpoint on UDP 51820. It rejects
unsupported fields/hooks instead of executing them; provider DNS/MTU metadata
cannot override Mole policy. See the [profile contract](specs/002-proton-provisioned-wireguard/contracts/profiles.md)
and [data model](specs/002-proton-provisioned-wireguard/data-model.md).

For the default systemd unit, you can delegate probes with a service drop-in:

```ini
[Service]
Delegate=yes
ExecStartPre=/usr/bin/mkdir -p -m 0700 /sys/fs/cgroup/system.slice/mole.service/probes
```

Set `PROTON_VALIDATION_CGROUP_ROOT` to that exact directory and configure your
own root-owned validator. The probe directory must be an immediate child of the
dedicated Mole service cgroup. Run qBittorrent and other workloads in separate
units; they must not inherit the Mole service cgroup or its control permissions.

Create a private `/etc/netns/<NETNS_NAME>/resolv.conf` on the host with one to
three IPv4 `nameserver` entries reachable through the tunnel. For example, use
`nameserver 10.2.0.1` for Proton's tunnel resolver, or `nameserver 127.0.0.1`
with Mole's local DoT listener. A local DoT service needs literal IPv4 upstream
addresses for activation; TLS still verifies the configured server name.
When using the local listener, stage nonempty cached lists for each enabled
filter under `STATE_DIR/blocklists/` before activation. The trial does not
download lists or silently turn configured filtering off. Use
port 53 for clients that read standard `resolv.conf` without a port override.
Missing or unusable resolver configuration prevents queuing or running the
trial. Neither the validator's policy nor profiles belong in a release archive.

```text
mole profiles import --manifest /private/import/manifest.json
mole profiles inspect --bundle REVISION --json
mole profiles activate --bundle REVISION
```

For manually downloaded Proton WireGuard files, look up the expiry without
importing or activating anything:

```text
mole profiles proton-expiry --wireguard /private/import/first.conf --wireguard /private/import/second.conf
```

For a profile store owned by your non-root user, stage a bundle in one step with
`mole profiles import --from-proton --manifest /private/import/manifest.json`.
With `--from-proton`, omit `expires_at` and `expiry_evidence` from each manifest
entry. The rest of the manifest and profile requirements are unchanged.

Both commands use a separate interactive Proton sign-in, Proton's current
`proton-core` package with its pinned aiohttp transport, Python's
`cryptography` package, and libsodium. Get Proton's client libraries from
its official package repository. Run the lookup as an unprivileged user so
the SDK keeps its temporary account data out of system directories. For a
root-owned profile store, first run the lookup as the non-root user. Copy only
the matching `expires_at` and `expiry_evidence` into each private manifest entry.
Then run the normal import as root without `--from-proton`.
Keep the input files and lookup receipt private. A matched record includes
`credential_public_key_sha256`, the SHA-256 fingerprint of the decoded client
public key. The live test tools require a fresh, matching receipt for staged
checks. This fingerprint is not an extra field in the import manifest.
Mole reads Proton's certificate list and matches the exact client
key locally. It does not send the WireGuard private key to Proton, save the
account session, or change the certificates. Missing, expired, or conflicting
records prevent import. Manual import remains available, and the service never
signs into Proton to refresh expiry dates or renew credentials.
If the SDK cannot reach Proton over its pinned HTTPS transport, the command
stops before prompting for credentials. Use the dashboard and manual import
instead of disabling certificate verification.

On initial setup, queue activation, reload systemd, then start `mole.service` to
process the request. Import only stages private files. Activate queues a
bounded trial; it does not mean the profile passed. The trial permits only
isolated validation and configured DNS and NAT-PMP checks through the tunnel.
Workload traffic, including forwarded packets and the local DNS and proxy relays
from other workloads, stays blocked while Mole checks transport, authorization,
DNS, any required mapping and client sync, and any configured hook. Hooks must
work without ordinary tunnel traffic during the trial. After all required
checks pass and the new selection is persisted, Mole opens the workload gate
without extending the trial's firewall grant.

Use inspect/status to check the result. A failed or interrupted activation
revalidates the prior profile under the same restriction or stays blocked.
After a failed rollback, fix the cause and explicitly queue activation again.
Expired
credentials never qualify workload access, even if the encrypted interface
remains present. Warnings occur at 30/14/7/1 days; unknown expiry is rejected.
Monotonic credential bounds persist across process restarts. After a host reboot,
import and runtime require a positive local UTC synchronization check before reanchoring.
On first startup with a new boot identity the daemon waits behind quarantine
for up to `PROTON_BOOT_CLOCK_WAIT_SECONDS` (default 35, range 0-45). The
ordinary provider sync check still runs, even if the wait expires or is disabled.
It does not adjust the system clock or extend an activation deadline.
V1 does not accept editing an existing credential's
expiry in either direction: import a new provider-issued credential for a changed
lifetime. `mole status --config PATH` shows profile and activation state even if
the namespace or HTTP API is unavailable.

New `mole init` recommends profile mode when Proton is selected and leaves
services stopped until profiles and prerequisites are ready. Fresh installs do
not install the account SDK unless `install.sh --legacy-proton-api` is explicit.
`install.sh --upgrade` still skips dependencies and init, preserves configuration
and leaves restart to the operator. Never rerun init to silently migrate a live
config; preserve a private rollback copy and follow the validation guide.

#### Port Change Notifications
When using NAT-PMP port forwarding, MOLE warns you if your port changes:
```
[WARNING] Port changed: 51322 -> 63526 (update your applications)
```

## Directory Structure

```
/etc/mole/
  config              Configuration file
  providers/
    pia-ca.crt        PIA CA certificate

/var/lib/mole/        Runtime state files
  server_name         Last used server (for stickiness)
  proton_session.json ProtonVPN session data
  proton_certificate.json  ProtonVPN certificate
  pf-response.json    PIA port forward signature
  port                Current forwarded port

/etc/wireguard/
  mole.conf           WireGuard configuration (auto-generated)
```

## qBittorrent Integration

MOLE can automatically set up qBittorrent to run inside the VPN namespace.

### Quick Setup

```bash
# 1. Start MOLE
sudo systemctl start mole

# 2. Setup qBittorrent service
sudo mole qbittorrent setup

# This will:
# - Detect any existing qBittorrent service and offer to disable it
# - Create a new systemd service that runs qBittorrent in the VPN namespace
# - Optionally start and enable the service
```

### Pinning qBittorrent DNS

Network and mount namespaces are separate. A newly launched `ip netns exec`
lookup can work while an older qBittorrent process still sees a different
resolver file. To make the generated service's DNS source explicit, set:

```ini
QB_DNS_RESOLV_CONF=auto
```

`auto` selects `/etc/netns/<NETNS_NAME>/resolv.conf` (default namespace: `vpn`).
An absolute resolver-file path is also accepted. Prepare that file before
starting qBittorrent. If Mole's local DoT listener is enabled on loopback, the
file should contain `nameserver 127.0.0.1`; otherwise select a resolver reachable
through your VPN. This option pins the file; it does not enable DoT, create a
resolver, change upstream providers, or make household DNS reachable from the VPN.
With a selected binding, the wrapper enters only the network namespace using
`nsenter` (from `util-linux`) so `ip netns exec` cannot overlay a different
resolver. It also refuses to launch if the effective binding does not match
the selected file. Without this setting, legacy namespace entry is unchanged.
The unit carries the resolved DNS source and namespace explicitly, including
values selected through `MOLE_QB_DNS_RESOLV_CONF` or `MOLE_NETNS_NAME` environment
overrides at setup time. The wrapper uses that compiled selection rather than
trying to reinterpret it independently. Regenerate the service to change it.

Run `sudo mole qbittorrent setup` to regenerate the service, then restart
`qbittorrent-mole` during a suitable interruption window. Repeat those steps
after changing the binding or namespace name. The service uses
`BindReadOnlyPaths` and will fail to start if the selected source is missing,
rather than silently using host DNS. Empty/unset retains the prior behavior.
Use an absolute path without whitespace, colons, percent signs, quotes,
backslashes or control characters; these are rejected to avoid systemd parsing
or specifier expansion. Never point the source back at the host's mutable
`/etc/resolv.conf` if VPN DNS isolation is the goal.

### Managing qBittorrent

```bash
sudo mole qbittorrent start    # Start qBittorrent
sudo mole qbittorrent stop     # Stop qBittorrent
sudo mole qbittorrent status   # Check status
sudo mole qbittorrent enable   # Enable on boot
sudo mole qbittorrent disable  # Disable on boot
```

### Host and Container Access

By default, qBittorrent is accessible at `http://10.200.200.2:8080`. To also access it at `http://localhost:8080`:

```bash
sudo mole qbittorrent passthrough
```

The passthrough defaults to the backward-compatible raw TCP relay:

```bash
QB_PASSTHROUGH_MODE=socat
QB_PASSTHROUGH_BIND=127.0.0.1
```

For Sonarr, Radarr, Lidarr, or other clients that pool HTTP connections, use the HTTP-aware Nginx mode. qBittorrent has a short Web API keep-alive timeout; Nginx keeps the downstream client connection valid while closing each upstream qBittorrent connection cleanly.

```bash
# /etc/mole/config
QB_PASSTHROUGH_MODE=nginx
QB_PASSTHROUGH_BIND=172.24.0.1  # Example Docker bridge gateway

sudo apt install nginx
sudo mole qbittorrent passthrough
```

For a production bridge listener, restrict sources and authenticate every
upstream request. The strongest layout uses a dedicated Docker network that
contains only qBittorrent API clients. Upstream Basic authentication requires
[qBittorrent 5.2.0 or newer](https://github.com/qbittorrent/qBittorrent/blob/master/WebAPI_Changelog.md#2150)
(WebAPI 2.15.0 or newer). Run the current installer or
`sudo ./install.sh --upgrade` first so the persistent `qbit-pt` service account
exists:

```bash
# /etc/mole/config
QB_PASSTHROUGH_MODE=nginx
QB_PASSTHROUGH_BIND=172.26.0.1
QB_PASSTHROUGH_ALLOWED_CIDRS=172.26.0.0/24
QB_PASSTHROUGH_UPSTREAM_AUTH_FILE=/etc/mole/qbittorrent-upstream.auth
QB_API_AUTH_FILE=/etc/mole/qbittorrent-upstream.auth

# One username:password line; do not commit this file.
sudo install -o root -g qbit-pt -m 0640 /dev/null /etc/mole/qbittorrent-upstream.auth
sudoedit /etc/mole/qbittorrent-upstream.auth

sudo mole qbittorrent passthrough
```

The allowlist ends with `deny all`. The credential is encoded only in the
private runtime Nginx configuration and is never written to the repository or
service environment. `QB_API_AUTH_FILE` also authenticates MOLE's direct API
calls that maintain qBittorrent's interface and forwarded port. Once clients
use this proxy, disable qBittorrent's local and subnet authentication bypasses.
Set qBittorrent's allowed host/domain to the configured `VETH_VPN_IP`; the
proxy sends that address and `QB_PORT` in the upstream `Host` header. Remove
legacy DNAT or redirect rules that expose the qBittorrent namespace directly,
because those paths bypass the proxy's source allowlist and authentication.
TLS is optional for a host-local Docker bridge; authentication and network
membership remain mandatory.

The command reconciles the managed wrapper and unit, then restarts only `qbittorrent-passthrough.service`. It does not restart MOLE, WireGuard, or qBittorrent. MOLE runs an isolated Nginx process and does not modify the host's normal Nginx site configuration.

To roll back, first configure every API client to send qBittorrent credentials,
then set `QB_PASSTHROUGH_MODE=socat` and rerun
`sudo mole qbittorrent passthrough`. Socat is a raw TCP relay and cannot inject
the upstream Basic Authorization header. The listener address and port remain
unchanged. Restoring a qBittorrent subnet authentication bypass also restores
access, but weakens the security boundary and is not recommended.

## Running Other Applications Through VPN

To run any application through the VPN namespace:

```bash
sudo ip netns exec vpn <command>
```

## Security Features

### Kill Switch

The kill switch uses iptables rules inside the network namespace to prevent IP leaks if the VPN connection drops.

**What gets blocked:**
- All internet traffic if the VPN tunnel goes down
- Any attempt to route traffic outside the VPN

**What remains allowed:**
- VPN tunnel traffic (mole interface)
- Host communication via veth (10.200.200.x)
- Loopback traffic

### IPv6 Leak Prevention

IPv6 is automatically disabled inside the VPN namespace to prevent leaks.

### DNS Leak Protection

DNS queries from applications in the namespace are forced through the VPN tunnel. When DNS over TLS is enabled, queries are encrypted end-to-end.

### Network Isolation

The VPN runs in a separate network namespace, completely isolated from your host's network stack.

## DNS over TLS

MOLE can run a DNS over TLS server that encrypts your DNS queries and optionally blocks ads, malware, and tracking domains.

The resolver pools persistent TLS connections to each upstream so individual queries don't pay a TCP+TLS handshake. Concurrent identical queries are collapsed via singleflight — only one upstream call goes out, all callers receive the same response. With a comma-separated `DOT_UPSTREAM` list, queries failover to the next upstream after `DOT_QUERY_RETRIES` attempts on the current one.

### Configuration

```ini
DOT_ENABLED=true

# Upstream(s) — built-in: cloudflare, cloudflare-family, quad9, google, custom
# Comma-separated for failover (tried in order, per query)
DOT_UPSTREAM=cloudflare
# DOT_UPSTREAM=cloudflare,quad9     # failover example

# Custom upstream (only when DOT_UPSTREAM includes 'custom')
# DOT_CUSTOM_SERVER=10.0.0.1:853    # connect target (ip:port or hostname:port)
# DOT_CUSTOM_SNI=dns.example.com    # optional: SNI for cert validation
#
# Use DOT_CUSTOM_SNI when DOT_CUSTOM_SERVER is a literal IP — connect by IP
# (no DNS lookup at startup) but still validate the upstream's certificate
# against the named hostname. This is required when mole's own resolver is
# the only resolver available in the namespace, since looking up the upstream
# hostname would otherwise create a bootstrap-circular dependency.

# Connection pool (per upstream)
DOT_POOL_SIZE=2                     # persistent TLS connections kept open
DOT_QUERY_TIMEOUT=2.0               # per-attempt upstream query timeout (s)
DOT_QUERY_RETRIES=2                 # retries per upstream before failover
DOT_RETRY_BACKOFF_MS=200            # backoff between retries (ms)

# Filtering
DOT_BLOCK_ADS=true
DOT_BLOCK_MALWARE=true

# Caching
DOT_CACHING=true
DOT_UPDATE_PERIOD=24h
```

Real-time pool state, per-upstream counters, and latency percentiles are exposed at `GET /v1/dns` (see HTTP Control API section below).

## HTTP Proxy

MOLE can run an authenticated HTTP proxy that routes traffic through the VPN.

### Configuration

```ini
PROXY_ENABLED=true
PROXY_PORT=8888
PROXY_USER=mole
PROXY_PASS=your_secure_password
```

### Usage

```bash
curl -x http://mole:password@10.200.200.1:8888 https://ifconfig.me
```

## HTTP Control API

MOLE can expose a REST API for querying and controlling VPN state.

### Configuration

```ini
HTTP_API_ENABLED=true
HTTP_API_PORT=8080
HTTP_API_BIND=127.0.0.1
HTTP_API_KEY=your_api_key_here

# Auth policy. Tri-state: true | false | auto (default auto).
#   auto:  require HTTP_API_KEY whenever the API is bound to a non-loopback
#          address. Loopback-only binds without a key are allowed.
#   true:  always require a key, even on loopback.
#   false: never require a key (legacy unauthenticated mode — foot-gun if
#          you bind non-loopback; logs a warning in that case).
# When the policy resolves to "required" and HTTP_API_KEY is empty, mole
# refuses to start (`mole run` exits non-zero) rather than silently spawn an
# unauthenticated API server. Generate a key with `sudo mole api-key generate`.
# HTTP_API_REQUIRE_AUTH=auto
```

> **Migration note:** prior versions warned but still served. From this
> release onward, the default policy refuses to start when bound non-loopback
> without a key. If you have a deployment that intentionally exposes the API
> without authentication, set `HTTP_API_REQUIRE_AUTH=false` to opt out (a
> warning is still logged).

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/v1/status` | VPN connection status |
| GET | `/v1/port` | Current forwarded port |
| GET | `/v1/ip` | Public IP address |
| GET | `/v1/server` | Current server info |
| GET | `/v1/health` | Health check status |
| GET | `/v1/dns` | DoT resolver state: cache, blocklist, per-upstream pool stats, counters, latency percentiles |
| GET | `/v1/renewals/recent` | Last 20 full-renewal events (timestamp, outcome, server, country, endpoint_ip, port, duration). Powers Grafana table panels via the Infinity datasource. |
| GET | `/metrics` | Prometheus exposition format — same data as `/v1/dns` + `/v1/status`, re-shaped for time-series scraping |
| PUT | `/v1/vpn/restart` | Trigger reconnection |

### Prometheus metrics

`GET /metrics` returns Prometheus text exposition format. The endpoint goes
through the same auth path as the rest of the API, so set `HTTP_API_KEY`
and configure your Prometheus scrape with bearer-token auth.

Sample output excerpt:

```
# HELP mole_vpn_connected 1 if the WireGuard tunnel is currently up, 0 otherwise.
# TYPE mole_vpn_connected gauge
mole_vpn_connected 1

# HELP mole_dns_queries_total Total DNS queries received by the resolver.
# TYPE mole_dns_queries_total counter
mole_dns_queries_total 40

# HELP mole_dns_upstream_query_latency_p50_seconds Per-upstream DoT query latency P50 over the rolling window (seconds).
# TYPE mole_dns_upstream_query_latency_p50_seconds gauge
mole_dns_upstream_query_latency_p50_seconds{upstream="cloudflare"} 0.0548
```

Top-level metrics include `mole_vpn_connected`, `mole_vpn_forwarded_port`,
`mole_dns_queries_total`, `mole_dns_cache_hits_total`,
`mole_dns_cache_misses_total`, `mole_dns_blocked_total`,
`mole_dns_resolve_errors_total`, `mole_dns_in_flight_peak`,
`mole_dns_cache_entries`, `mole_dns_blocked_domains`,
`mole_dns_blocklist_last_update_seconds`,
`mole_dns_blocklist_update_last_duration_seconds`,
`mole_dns_blocklist_update_failures_total`,
plus `mole_build_info{version}`.

Per-upstream DNS metrics carry an `upstream` label and include
`queries_total`, `errors_total`, `retries_total`, `failovers_total`,
`open_connections`, `pool_size`, `query_latency_p{50,95,99}_seconds`,
and `query_latency_samples`.

VPN-tunnel observability:

- `mole_vpn_handshake_age_seconds` (gauge) — seconds since the last
  WireGuard handshake. A "connected" tunnel with a stale handshake is a
  real silent-failure mode. Alert on `> 300`.
- `mole_vpn_endpoint_info{server, country, endpoint_ip}` (gauge=1) —
  current endpoint identity as labels. Joinable in PromQL with
  `mole_vpn_connected` for "is this server, in this country, up?"
- `mole_vpn_renewals_total{result="success|failure"}` (counter) — every
  full renewal attempt logged here. The configured renewal cadence
  (`RENEWAL_INTERVAL`, default 7 days) appears as a stair-step on success;
  rising failure ratio is alertable.
- `mole_vpn_renewal_last_duration_seconds` (gauge) — wall-clock duration
  of the most recent renewal.
- `mole_vpn_renewal_last_success_timestamp_seconds` (gauge) — Unix ts of
  the most recent successful renewal. Alert on
  `time() - this > 2 * RENEWAL_INTERVAL` (so a single missed renewal
  doesn't fire, but a stuck-down state does).
- `mole_vpn_port_forward_age_seconds` (gauge) — seconds since the last
  successful NAT-PMP keepalive. Catches silent-stale port forwards.
- `mole_vpn_port_forward_renewals_total{country, result}` (counter) —
  port-forward keepalive attempts, labelled by VPN country and outcome.
  Lets you see whether NAT-PMP failures cluster on a region (`sum by
  (country)(rate(...failure...[15m]))`) or distribute randomly across
  the fleet. On ProtonVPN, failures are typically transient per-server
  and don't cluster — this label exposes that empirically. Existing
  unlabelled queries continue to work; `rate(...)` just returns
  multi-series.
- `mole_vpn_receive_bytes_total` / `mole_vpn_transmit_bytes_total`
  (counter) — kernel byte counters for the `mole` WireGuard interface.
  Useful for throughput dashboards (`rate(...) * 8` for bits/sec) and
  for detecting the "tunnel up but no traffic" failure mode (rate ≈ 0
  while `mole_vpn_connected == 1`). The interface is recreated on each
  renewal, which resets these to zero; Prometheus's `rate()` and
  `increase()` automatically handle the reset.

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: 'mole'
    metrics_path: /metrics
    scheme: http
    static_configs:
      - targets: ['mole.internal:8080']
    authorization:
      type: Bearer
      credentials: 'YOUR_HTTP_API_KEY'
```

A ready-to-use Grafana dashboard and Prometheus alert rules ship in
[`examples/`](examples/) — drop them into your provisioning paths to get
a 24-panel dashboard plus 10 alert rules covering tunnel health,
throughput, NAT-PMP region breakdown, DNS performance, errors, and
blocklist freshness.

### Renewal-detail table (optional)

The bundled example dashboard stays Prometheus-only so it works on any
Grafana install. If you also want a "last 20 renewals" table (sourced
from `/v1/renewals/recent` — a per-event log that Prometheus doesn't
model well), install the
[Infinity datasource plugin](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/)
and configure a datasource pointing at mole's API with the `X-API-Key`
header. Then add a table panel querying `http://<mole>:8080/v1/renewals/recent`
with `root_selector = events`. The endpoint returns:

```json
{
  "count": 1,
  "events": [
    {
      "ts": 1779198481,
      "duration_seconds": 11.277,
      "outcome": "success",
      "server": "node-nl-47.protonvpn.net",
      "country": "NL",
      "endpoint_ip": "138.199.7.129",
      "port": 43886
    }
  ]
}
```

### `/v1/dns` response shape

```json
{
  "enabled": true,
  "upstream": "cloudflare",
  "upstreams": [
    {
      "name": "cloudflare",
      "host": "1.1.1.1",
      "port": 853,
      "pool_size": 2,
      "open_connections": 2,
      "primary": true,
      "query_p50_ms": 12.4,
      "query_p95_ms": 28.1,
      "query_p99_ms": 45.7,
      "query_samples": 1024,
      "counters": {
        "queries": 5234,
        "errors": 3,
        "retries": 1,
        "failovers_out": 0
      }
    }
  ],
  "caching": true,
  "cache_entries": 412,
  "cache_size_bytes": 38291,
  "blocked_domains": 97057,
  "in_flight": 0,
  "counters": {
    "queries_total": 8421,
    "cache_hits": 3187,
    "cache_misses": 5234,
    "in_flight_peak": 14,
    "singleflight_collapses": 1842,
    "blocked": 0,
    "upstream_queries": 5234,
    "upstream_errors": 3,
    "retries": 1,
    "failovers": 0,
    "resolve_errors": 0
  },
  "last_blocklist_update": 1776740747,
  "block_ads": true,
  "block_malware": true,
  "block_tracking": false
}
```

| Field | Meaning |
|---|---|
| `upstreams[]` | One entry per configured DoT target. The first is the primary; others are failover targets tried in order. |
| `upstreams[].open_connections` | TLS connections currently open to this upstream. Oscillates `0..pool_size` with traffic — idle connections are closed by remote and reopened lazily. |
| `upstreams[].query_p{50,95,99}_ms` | Latency percentiles (nearest-rank, no interpolation) over the rolling 1024-sample window of *successful* upstream queries against this target. Failures excluded so timeouts don't drag percentiles toward `DOT_QUERY_TIMEOUT`. |
| `upstreams[].query_samples` | Number of samples backing the percentiles above. |
| `upstreams[].counters.queries` | Attempts (success + fail) against this upstream. |
| `upstreams[].counters.errors` | Failed attempts against this upstream. |
| `upstreams[].counters.retries` | Same-upstream retries on this target (only when `DOT_QUERY_RETRIES > 0`). |
| `upstreams[].counters.failovers_out` | Times we gave up on THIS upstream and moved to the next in the list. Always 0 for the last upstream. |
| `in_flight` | Resolves currently in flight (waiting on upstream or singleflight leader). |
| `cache_entries` | Number of cached responses. |
| `cache_size_bytes` | Total bytes of cached response data. |
| `counters.queries_total` | Every incoming query to the resolver. |
| `counters.cache_hits` | Resolves served from cache. |
| `counters.cache_misses` | Resolves that didn't find a cache entry (includes singleflight followers). |
| `counters.singleflight_collapses` | Concurrent identical queries that piggy-backed on an in-flight upstream call instead of issuing their own. Sustained-high value on a single client = real workload dedup; near-zero with high `cache_misses` = mostly distinct names. |
| `counters.upstream_queries` | Total upstream attempts. Equals the sum of `upstreams[].counters.queries`. |
| `counters.upstream_errors` | Total upstream failures. Equals the sum of `upstreams[].counters.errors`. |
| `counters.retries` | Total same-upstream retries across all targets. |
| `counters.failovers` | Total cross-upstream failovers across all targets. |
| `counters.resolve_errors` | Resolves that returned no answer to the client (every upstream failed). This is the client-visible failure count. |
| `last_blocklist_update` | Unix epoch seconds of the last successful blocklist refresh, or `null` if none yet. |

## Troubleshooting

### ProtonVPN rate limiting
If you see "Rate limited, will retry with backoff", MOLE will automatically retry with exponential backoff (5s, 10s, 20s).

### PIA rate limiting
PIA has stricter rate limits. MOLE will retry with longer delays (30s, 60s, 120s). If persistent, wait 15+ minutes before trying again.

### Port forwarding not working
- **PIA**: Ensure your region supports port forwarding (`mole regions pia --pf`)
- **ProtonVPN**: Requires Plus plan and `natpmpc` installed

### VPN not connecting
1. Check logs: `sudo mole logs -f`
2. Validate config: `mole validate`
3. Try a different server/region

## Validated Proton Recovery

The opt-in `PROTON_RECOVERY_MODE=validated` extends approved-list failover with
all eligible physical endpoints, scoped discovery caching, and an expiring
namespace traffic gate. The default remains `legacy`; PIA behavior is unchanged.
Validate the provider profile, firewall behavior and dependent applications in
your own deployment before switching modes. Passing synthetic tests does not
establish live reachability or port-forwarding entitlement.

Validated mode requires Linux nftables with socket cgroup-v2 matching, `nsenter`,
WireGuard, a privately delegated cgroup-v2 directory, and a root-owned external
exit-policy executable. Mole does not install packages, grant delegation, supply
hosting-network approvals or change tracker authorization automatically. Missing
prerequisites fail closed. The validator and every parent directory must be
root-owned and not writable by other users.

Workload traffic stays closed until a private helper observes the actual exit
and the external policy authorizes it. A separate kernel deadline fence and
grant limit permission to 90 seconds; new observation starts every 30 seconds.
Controller death cannot make permission indefinite. Existing sockets and root or
unprivileged workloads receive no identity exemption. IPv6 remains denied.
Trusted host administrators are outside this isolation boundary.

### Verified exit changes

The external validator decides whether a new exit IP is acceptable. An
upgrade never converts a fixed-IP policy into an approved-network policy.
Keep the fixed pin if an address change must require manual review.

The two fixed HTTPS observers are `api.ipify.org` (JSON) and
`checkip.amazonaws.com` (plain IPv4). Update egress allowlists if needed.
The default `PROTON_EXIT_OBSERVATIONS=1` keeps the existing validator
messages and tolerates a single transient failure. Conflicting successful
answers and TLS validation errors are always rejected. Set the value to
`2` to require distinct destinations and matching answers from **both**.
The validator must then advertise `exit_observations_v1`; older validators
cannot silently fall back. Observer outages can interrupt traffic in this mode.

An [optional, separately installed reference validator](examples/validators/README.md)
supports a rotating public address on one explicitly approved provisioned
profile. It makes a fresh RIPEstat routing query each round and requires a
single approved origin ASN. Mole checks the installed client public key as
well as the peer and endpoint. This does not authorize other peers or update
trackers. See the [wire contract](specs/004-verified-exit-recovery/contracts/validation.md).
For all deployments, verify `workload_ready`, DNS, forwarded port and client
readiness separately; a running service is not a successful authorization.

### Discovery and status

Discovery fallback is limited to typed transient control-plane failures and
previously verified account/session/certificate scope. Both catalogue and
entitlement age must fit `PROTON_DISCOVERY_MAX_AGE` (default/max 86400 seconds;
zero disables fallback). Known rejection, incomplete bindings, invalid data and
unsafe storage cannot use old approval. Private pending/rejection markers survive
restart until successful online revalidation; there is no rejection expiry.

Status adds `authorization_ready`, `gate_open`, `dns_ready`, `discovery_source`,
`cache_age_seconds`, `next_retry_in_seconds`, `recovery_reason` and
`workload_ready`. Legacy authorization/gate fields are null. `connected` still
means verified transport, not application or tracker acceptance. Tracker checks
remain independently owned; a successful hook is not registration evidence.
DNS-only repair preserves filtering and does not restart qBittorrent or rotate
the VPN merely because the resolver failed.

See [the validation contract](specs/001-proton-pool-recovery/contracts/validation.md)
and [isolated acceptance guide](specs/001-proton-pool-recovery/quickstart.md).
Do not roll back by deleting a guard under an active unverified tunnel: verify
CLOSED, disconnect the candidate, restore reviewed code/configuration, then
verify the previous path before retiring task-owned rules.

## License

MIT License

## Contributing

Contributions welcome! Please open an issue or pull request.
