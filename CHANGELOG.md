# Changelog

All notable changes to MOLE will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.1] - 2026-12-29

### Fixed
- The optional provisioned exit validator now requests an as-of-now
  routing result when an authorized cached response cannot cover the
  firewall lifetime. Reject changes in prefix or origin and older snapshots
  on that retry. The retry count and validation deadline are unchanged.

## [0.10.0] - 2026-12-29

### Added
- Optional dual HTTPS exit observations with explicit validator capability
  negotiation. Existing configurations keep single-success tolerance.
- An opt-in provisioned profile validator for an explicitly bound peer
  and approved routing origins, with no automatic approvals or offline cache.

### Fixed
- Replace the rate-limited secondary observer with AWS Check IP. Operators
  using an egress allowlist should review the new fixed hostname.
- Wait behind quarantine for clock synchronization on a new boot before
  starting provisioned recovery. Retain the mandatory clock check.
- Report fixed diagnostic codes for incomplete observation, policy binding
  and routing lookup failures without recording addresses or responses.
- Verify the installed provisioned WireGuard client identity on each round.
  Reject incomplete or ambiguous observer responses.
- Stage root-owned Python sources on install and upgrade instead of copying
  checkout permissions or bytecode into the service.

## [0.9.0] - 2026-12-27

### Added
- Opt-in named systemd pairs for provisioned Proton and qBittorrent. Each
  name has its own network namespace, DNS, client profile and state. The
  existing unnamed services are not migrated or enabled by the templates.
- Optional interactive Proton expiry lookup and import. Standalone lookup
  receipts bind the expiry to the source credential's public-key fingerprint.
- Disconnected acceptance tests for paired service restarts, activation
  rollback, lease rotation, expiry and recovery. The release gate tests the
  actual Git archive against an unmodified baseline.

### Fixed
- Reserve active named client identities across trials, verify teardown
  before reuse and stop a failed first activation. Reject a named resolver
  the client cannot use and keep status queries scoped to the selected pair.
- Allow qBittorrent connection checks with Python 3.8 strings.
- Hold the verified network namespace through shutdown and verify it before
  every named client start. Coordinate key reservations across provisioned
  services during renewal and wait for concurrent firewall updates.
- Recheck profile authorization after reservation. Suppress stale readiness
  and expired port information when inspecting named services.
- Retry a dropped tracker DNS reply within the existing test timeout, report
  peer handshake failures by stage, and handle duplicate UDP acknowledgements.

## [0.8.0] - 2026-12-16

### Added
- Opt-in provisioned Proton WireGuard, with private import, expiry tracking,
  local profile failover, and no Proton account API dependency at runtime.
- Profile activation verifies required DNS, NAT-PMP, client and hook checks
  while ordinary workload traffic is blocked. Promotion reuses the existing
  expiring firewall grant and follows durable selection. Rollback takes the
  same restricted path or stays closed.

### Fixed
- Require trusted clock synchronization before the first or post-reboot
  profile credential anchor. Do not let an unavailable implicit preference
  override eligible alternatives in the configured allowlist.
- Check provisioned namespace resolver prerequisites before activation and
  use a bounded retry for transient validation DNS failures.

## [0.7.0] - 2026-12-16

### Added
- Opt-in validated Proton recovery with all-physical approved discovery, scoped
  offline fallback and durable credential-rejection barriers.
- Namespace-only nftables quarantine with private probe cgroups and independent
  expiring fence/grant predicates; deployment acceptance remains separate.
- Additive authorization, gate, DNS, retry and workload readiness reporting.

### Changed
- Validated-mode DNS-only repair uses required cached filtering before binding
  and does not restart the torrent client. Legacy remains the default.

### Fixed
- Retry a timed-out pair of NAT-PMP requests only within the existing lease,
  without accepting a different port on that retry.
- Retry a DNS health probe before repairing an exited resolver, without
  restarting a live resolver on upstream timeouts.
- Probe alternate DNS resolvers on their own port when the local listener uses
  a nonstandard port.
- Use the configured WireGuard file when reconnecting.
- Pass the supervised HTTP API key outside the worker's command-line arguments.

## [0.6.0] - 2026-11-23

### Fixed
- Default Proton identity 4.19.1 with validated override and compatibility-rejection handling.
- Bound asynchronous NAT-PMP commands, process cleanup, protocol agreement and monotonic lease validity.
- Require intended-peer handshake and tunnel-bound HTTPS evidence before reporting connected.
- Serialize renewal requests; add explicit approved-server failover, physical cooldowns and bounded recovery.
- Preserve a verified private tunnel during forwarding degradation; expose separate readiness fields and metrics.
- Route the legacy run command through the shared runtime and configuration validation.
- Isolate Proton SDK calls in stoppable helpers with serialized, generation-checked session adoption.
- Bound namespace bootstrap, WireGuard, endpoint-policy, hook and client-service commands; make latency probes asynchronous.
- Preserve installed-tunnel monitoring and forwarding leases while preparing an alternative server.
- Continue installed-peer lease maintenance after a failed HTTPS health probe without claiming transport readiness.

### Validation Boundary
- Synthetic regression coverage and Spec Kit assessment/fix/test records are included.
- Live rollout remains separate; PIA's provider API internals are outside this Proton-focused repair.

## [0.5.1] - 2026-11-11

### Fixed
- Update Proton client identification for current API compatibility.
- Decode saved Proton sessions before loading and refresh their client identity
  without replacing saved authentication data.

### Security
- Enforce fail-closed namespace egress and keep INPUT/OUTPUT policies closed
  while rebuilding kill-switch rules.
- Use the shared strict firewall and VPN-endpoint reconciliation in both
  entrypoints.
- Add regression coverage for Proton session loading and firewall policy.

Restart MOLE after upgrading to load the fixes. Torrent-client data and
configuration do not require migration.

## [0.5.0] - 2026-10-26

### Added
- **`QB_DNS_RESOLV_CONF`**: Optional required, read-only resolver binding for the generated qBittorrent unit. Select `auto` for the configured namespace's resolver file or an absolute path; unset preserves previous behavior. Regenerate and restart the qBittorrent service after changes.
- **`QB_PASSTHROUGH_MODE`**: Select `socat` (backward-compatible default) or an isolated, HTTP-aware `nginx` relay for qBittorrent Web API access. Nginx mode prevents Arr clients from reusing connections beyond qBittorrent's upstream HTTP keep-alive lifetime.
- **`QB_PASSTHROUGH_BIND`**: Configurable bind address for the qBittorrent passthrough listener (default: `127.0.0.1`). Set to your Docker bridge gateway (e.g. `172.24.0.1`) to allow containers on that bridge to connect directly.
- **`QB_PASSTHROUGH_ALLOWED_CIDRS`**: Optional IPv4 source allowlist for Nginx mode, followed by a default deny rule.
- **`QB_PASSTHROUGH_UPSTREAM_AUTH_FILE`**: Optional `username:password` file used by Nginx to authenticate upstream requests to qBittorrent 5.2.0 or newer.
- **`QB_API_AUTH_FILE`**: Optional credential file for MOLE's direct qBittorrent API calls; defaults to the passthrough credential when omitted.
- **TCP keepalive on socat passthrough**: Both sides of the raw TCP relay set `keepalive,keepidle=30,keepintvl=10,keepcnt=3` to detect dead peers. TCP keepalive does not resolve qBittorrent's shorter HTTP connection lifetime; use `QB_PASSTHROUGH_MODE=nginx` for that case.

### Changed
- Proton NAT-PMP renewals validate both TCP and UDP results, adopt changed ports, and use the shorter returned lease. Failed initial mappings and qBittorrent synchronization are retried without requiring a VPN reconnect.
- qBittorrent HTTP requests run off the event loop while forwarding synchronization and watchdog writes are serialized. The executor path retains Python 3.8 compatibility.
- Slow qBittorrent synchronization is supervised separately from lease renewal. Cancellation drains in-flight writes, restores temporary port toggles, and completes background cleanup before tunnel teardown.
- Synchronization reconciles any port/address change that occurs while HTTP is in flight. Lease metrics track the provider's renewal result independently of client-update latency; completed client jobs are observed separately instead of causing false lease-failure alerts.
- Keepalive starts before initial client synchronization so startup retries do not postpone the first lease refresh.
- qBittorrent setup reports service-generation failures instead of announcing success or starting a stale service.
- The installer and qBittorrent passthrough setup create a persistent, non-login `qbit-pt` service account so the proxy can read a root-owned credential file without exposing it in the unit environment.
- The passthrough unit uses `UMask=0077`, applies a restrictive systemd sandbox, and reads runtime settings in its wrapper instead of exporting the full MOLE configuration into the proxy process.

### Security
- Generated qBittorrent units pass their effective resolver and namespace to the wrapper, preserving environment-selected DNS bindings instead of silently falling back to legacy namespace DNS.
- Nginx passthrough mode can combine a dedicated Docker network, source CIDR allowlisting, and upstream qBittorrent Basic authentication so qBittorrent's broad local/subnet authentication bypasses can remain disabled.

## [0.4.0] - 2026-01-16

### Added
- **ProtonVPN Support**: Full WireGuard-based ProtonVPN provider with NAT-PMP port forwarding
- **Multi-Region Fallback**: Comma-separated region/country list for automatic failover
- **Latency-Based Server Selection**: `autoselect` command tests server latency with concurrent pings
- **Server Stickiness**: Remembers and prefers last working server (configurable)
- **NetShield Integration**: ProtonVPN DNS filtering for malware, ads, and trackers
- **Speed Testing**: `speedtest` command to test VPN connection throughput
- **Bandwidth Statistics**: `stats` command to track upload/download usage over time
- **HTTP Control API**: REST API for querying and controlling VPN state
- **HTTP Proxy**: Authenticated proxy to route traffic through VPN namespace
- **DNS over TLS**: Encrypted DNS with caching and auto-updating blocklists
- **qBittorrent Integration**: Automatic setup and management in VPN namespace
- **Localhost Passthrough**: `qbittorrent passthrough` for localhost access to Web UI
- **API Key Management**: `api-key generate` and `api-key show` commands
- **Start Command**: Added `mole start` for consistency with stop/restart

### Changed
- Replaced `apply` command with runtime config wrapper scripts
- qBittorrent services now read config at runtime (no regeneration needed)
- Improved help text for provider-specific CLI options
- `--port` argument no longer overrides config file setting

### Fixed
- qBittorrent status now reads port from config instead of parsing service files
- ProtonVPN API authentication using persistent session
- Rate limiting with exponential backoff for both providers
- Port forwarding persistence across restarts (60-day for PIA, session-based for ProtonVPN)
- Health check now works correctly for both PIA and ProtonVPN
- Invalid port numbers now properly validated (1-65535 range)
- Config integer parsing now handles invalid values gracefully
- Race condition in restart trigger file handling

### Security
- Network namespace isolation for all VPN traffic
- Kill switch blocks traffic if VPN connection drops
- IPv6 disabled in namespace to prevent leaks
- DNS queries forced through VPN tunnel
- SSRF protection in HTTP proxy (blocks internal IP ranges)
- Config files and WireGuard config written with 0600 permissions
- Credentials masked in logs
- Proxy password passed via environment variable (not visible in process list)

## [0.3.0] - 2026-01-01

### Added
- Initial PIA (Private Internet Access) provider support
- WireGuard-based VPN connections
- Automatic token renewal
- Port forwarding with 60-day persistence
- Dedicated IP support for PIA
- Basic CLI with init, status, restart, stop, logs commands
- Systemd service integration
- Configuration validation

### Security
- Basic kill switch implementation
- Network namespace isolation

## [0.2.0] - 2025-12-15

### Added
- Network namespace creation and management
- veth pair setup for host-namespace communication
- WireGuard configuration generation
- Basic configuration file support

## [0.1.0] - 2025-12-01

### Added
- Initial project structure
- Basic VPN connection management concept
- README with project goals
