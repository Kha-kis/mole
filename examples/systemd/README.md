# Named Mole and qBittorrent pairs

These opt-in templates are for Linux/systemd, provisioned Proton WireGuard,
and qBittorrent 5.2 or newer with Basic authentication. They do not replace or
enable the existing `mole.service` and `qbittorrent-mole.service`. Do not run
the legacy `mole init`, `mole restart`, or `mole qbittorrent setup` commands
to manage a named pair; those commands still address the unnamed deployment.

## Provision a name

1. Choose a 1-12 character lowercase name (letters, digits, internal hyphens)
   and an unused `/30` from `10.0.0.0/8` or `172.16.0.0/12`. Check host routes,
   local/VPN subnets and container network ranges. Do not use the unnamed
   instance's `10.200.200.0/24`. IPv4 forwarding must already be enabled;
   named Mole never changes that host-wide setting.
2. Prepare a root-private `/etc/mole/instances/<name>/config` and install a
   root-owned mode 0644 or 0444 resolver file at
   `/etc/netns/mole-i-<name>/resolv.conf`. Use DNS
   reachable inside that tunnel, or `127.0.0.1` if Mole's DoT listener is
   enabled on local port 53. Install
   [`nsswitch-qbittorrent.conf`](nsswitch-qbittorrent.conf) as root-owned mode
   0644 at `/etc/mole/nsswitch-qbittorrent.conf`. The client uses `files dns`
   and cannot reach host resolver services via `/run`. Both files must be
   readable by the client user. Restart the named pair after atomically
   replacing either file: an existing bind mount still sees the old file.
3. Create a dedicated system account named `mole-qb-<name>`. Give that account
   only the download paths needed by this instance. The template confines
   settings, resume data and Web UI to its `/var/lib/mole-qbit-<name>` profile
   and named network namespace. Prepare the Web UI credentials in the private
   qBittorrent profile and the matching `username:password` line in a
   root-owned mode-0600 `qbittorrent.auth` next to Mole's `config`. Review the
   qBittorrent legal notice before starting the client; configure acceptance
   through qBittorrent's supported first-run procedure.
4. Give each pair its own WireGuard client key, qBittorrent profile and
   private profile store. Prepare a manifest and trusted exit validator as
   described in [Provisioned Proton profiles](../../README.md#provisioned-proton-profiles-recommended).
   Run the following as root for a new pair named `alpha`. Substitute the
   same name everywhere and replace `REVISION` with the import result.
   Check the inspection output before requesting activation. Omitting
   `--config` would target the unnamed service.

```sh
install -d -o root -g root -m 0700 /var/lib/mole-instances/alpha
install -d -o root -g root -m 0700 /var/lib/mole-instances/alpha/profiles
mole validate --config /etc/mole/instances/alpha/config
mole profiles import --config /etc/mole/instances/alpha/config --manifest /private/import/manifest.json
mole profiles inspect --config /etc/mole/instances/alpha/config --bundle REVISION --json
mole profiles activate --config /etc/mole/instances/alpha/config --bundle REVISION
```

5. Install [the client launcher](mole-qbittorrent.py) as root-owned mode
   0644 at `/usr/local/libexec/mole-qbittorrent.py`. It runs as the
   unprivileged client user and checks the actual namespace against a read-only
   receipt containing just the namespace device and inode numbers. A mismatch
   stops startup (exit 78); check the selected pair's network ownership before
   restarting it. Do not replace the launcher with a direct qBittorrent command.
6. After reviewing the templates, install only `mole@.service` and
   `qbittorrent-mole@.service`, reload systemd, and explicitly start the
   requested instance. Starting `mole@alpha.service` starts its paired client
   only after the namespace is attached to the firewall. That startup event
   is not VPN authorization; the existing profile gate still controls egress.

Example minimum named config (subnet and uplink are examples, not defaults):

```ini
VPN_PROVIDER=proton
PROTON_CONNECTION_MODE=provisioned
PROTON_EXIT_VALIDATOR=/usr/local/libexec/mole-exit-validator
VETH_SUBNET=10.231.4.0/30
HOST_INTERFACE=eth0
```

Mole derives the namespace, management addresses, profile and WireGuard paths,
qBittorrent credentials path and probe cgroup from the name. Do not copy
these paths from the unnamed configuration. The same Web UI port `8080` is
used on the separate namespace addresses; no host passthrough listener is
created. Check that host port redirects do not intercept the management
addresses. Privileged custom hooks, the control API and the HTTP proxy are not
enabled for named pairs in this first version.

## Operate and Verify

```sh
systemctl start mole@alpha.service
systemctl status mole@alpha.service qbittorrent-mole@alpha.service
mole status --config /etc/mole/instances/alpha/config
systemctl restart mole@alpha.service
systemctl stop mole@alpha.service
```

Stopping a pair retains its fenced network objects and state for restart.
Leave the subnet reserved while those objects are present. Changed or
partially created topology is not silently repaired or adopted; inspect
the namespace, host link, and boot-local ownership record before any
operator-directed cleanup. Do not use the unnamed teardown to remove them.
Client identity reservations survive a daemon crash. During activation,
the old key remains reserved until the rollback journal is cleared. If teardown fails,
resolve the error and retry with the same named pair. Do not edit the
ownership files or force another pair to reuse the key.

Provisioned services running v0.9.0 share the boot-local reservation ledger
even when the unnamed tunnel is between connections. Older services and
other VPN software cannot participate in these reservations. Mole checks
active WireGuard clients in the host and published network namespaces,
but cannot infer the key of a stopped or reconnecting older service.
Always issue a separate client key for each pair, including the unnamed one.

Verify each named pair's expected peer, DNS from its qBittorrent namespace,
external TCP/UDP forwarding if in use, and real transfers. When adding a
second pair, stop and restart it under monitoring and confirm the original
pair's processes, namespace, forwarding, and transfers stay healthy. The
automated acceptance test uses no provider profiles or live WAN traffic.
