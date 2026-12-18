# Provisioned Proton Contracts

## Configuration

`VPN_PROVIDER=proton` or `protonvpn` remains the provider selector.
`PROTON_CONNECTION_MODE=provisioned|api`; absent means `api` for compatibility.
Unknown values are errors. `PROTON_PROFILE_DIR` is an absolute trusted directory,
defaulting to `profiles` under `STATE_DIR`.

Provisioned mode requires no PROTON_USER, PROTON_PASS, PROTON_CLIENT_VERSION,
account session, discovery cache or installed Proton SDK. Ignore those legacy
values without reading associated secret files. Require validated gate support,
trusted exit validator and delegated cgroup root; do not downgrade on failure.
Existing DNS, proxy, torrent and forwarding settings retain their meaning.

Failover remains explicitly enabled by PROTON_FAILOVER_ENABLED. Disabled means
the selected/preferred provisioned record only. Enabled means only approved
server names present in both the explicit allowlist and the imported bundle;
the pin, if set, must be a member. Preserve maximum 1-3 attempts per cycle,
cooldown 900-86400 seconds, configured bounded cycle 120-600 seconds and existing
backoff. Empty eligible intersections are errors, not country fallback.

## CLI

Both `python3 -m mole_pkg` and repository `./mole` expose:

```text
mole profiles import --manifest PATH [--config PATH]
mole profiles inspect [--bundle REVISION] [--json] [--config PATH]
mole profiles activate --bundle REVISION [--config PATH]
```

Import reads the bounded manifest/profile contract from `data-model.md`, stages
an immutable bundle and prints only its opaque revision and counts/expiry
summary. It performs no account, tunnel, firewall, credential-renewal or restart
operation. Invalid input returns 1 with a fixed error code and no active changes.

Input manifest fields are `schema=1`, `preferred_id` and `profiles` with the
operator-supplied record metadata from the data model. Each `file` is a relative
leaf beside the manifest. The importer assigns revision/creation time and
computes sha256/credential_public_key; input cannot override those derived
fields. Recheck declared endpoint/key against the parsed file before staging.

Inspect is read-only, prints sanitized summary fields, and never reveals private
keys, raw profile contents, session data or user-provided evidence labels.

Activate checks the namespace's IPv4 resolver prerequisites and current-store
CAS, then queues a private request for the daemon;
exit 0 means queued, not connected. The watcher consumes it within its existing
two-second poll. A stopped daemon processes the request on its next start.
Conflicting pending requests or stale revisions return 1, not implicit overwrite.
Use `mole status --config PATH`/existing authenticated status API to observe accepted, rolled
back or blocked outcome. No new unauthenticated HTTP mutation endpoint is added.

Static import/inspect never require the daemon to stop. Activation trials have
one owner and the configured cycle deadline, reserving up to 90 seconds (at
most half the total budget) for rollback. While the trial is in progress, the
daemon service cgroup has only the required checks through the candidate
tunnel; other workloads cannot use those permissions. The selection and result
are persisted while the trial journal is still present, after which promotion can
reuse the current firewall grant without extending its deadline. Restoration
also waits for readiness under a restricted grant; restoration failure leaves
the gate closed. No automatic qBittorrent restart or speed-limit change is part
of this feature; existing explicit torrent restart policy is preserved.

## Python Interfaces

New `mole_pkg/profiles.py`:

- `parse_profile(text: str) -> WireGuardProfile`
- `load_bundle(directory: Path, revision: str, now_wall: float) -> ProfileBundle`
- `ProfileStore(root: Path, owner_uid: int)`
- `ProfileStore.stage(manifest_path: Path, now_wall: float) -> str`
- `ProfileStore.inspect(revision: Optional[str], now_wall: float) -> Dict[str, Any]`
- `ProfileStore.request_activation(revision: str, expected_generation: int) -> str`
- `ProfileStore.read_activation() -> Optional[ActivationRequest]`
- `ProfileStore.persist_activation(request: ActivationRequest, profile_id: str) -> None`
- `ProfileStore.restore_activation(request: ActivationRequest) -> None`
- `ProfileStore.finish_activation(request: ActivationRequest, accepted: bool,
  profile_id: Optional[str], reason: str, *, blocked: bool = False,
  retain_journal: bool = False) -> None`
- `ProfileStore.clear_activation_journal(request: ActivationRequest) -> None`
- `canonical_profile_candidate(record: Dict[str, Any]) -> Dict[str, Any]`
- `credential_deadline(expires_at: float, now_wall: float, now_mono: float,
  previous_deadline: Optional[float]) -> float`

New shared `providers/proton_transport.py`:
`ProtonTransportProvider(VPNProvider)` owns the existing NAT-PMP lease methods,
selected-candidate identity, success/failure accounting and ordering helpers.
Its constructor does not load account data. Keep existing legacy provider
method names and signatures available; PIA does not inherit this class.

New `providers/proton_profiles.py`:
`ProvisionedProtonProvider(ProtonTransportProvider)` implements existing abstract
methods using only approved local profiles. `authenticate()` is a compatibility
method delegating to local `prepare_recovery()`, not an account request.
`get_server`, `register_wireguard`, `restore_server`, `authorization_current`
never call the API provider. WireGuard rendering uses only normalized fields;
private key goes to a private config file, never argv or logs.

New provider construction and all status-only commands are network-free.
Bounded public-key derivation belongs to explicit import, not every health tick.

Existing `ProtonProvider` retains its public import path and API behavior;
its NAT-PMP implementations delegate to the shared transport without changing
the old callable contract. Local profile mode must work when importing the
optional `proton` SDK is prohibited by the test environment.

Orchestrator additions:
`Mole._activate_profile_bundle(request: ActivationRequest) -> bool` owns trial
and rollback under the renewal lock/generation boundary;
`Mole._enforce_profile_validity() -> bool` revokes expired/invalid grants before
requesting recovery. Existing periodic probes and lease/client supervision
continue independently. No new global thread or unsupervised child is added.

## Status And Error Compatibility

Profile attempts use `canonical_profile_candidate`, not account-catalogue
normalization. Their mapping contains `source=provisioned`, the common
name/hostname/country/entry_ip/port/public_key transport fields, and profile
revision/ID/digest/credential identity/expiry. It has no invented tier/load or
fresh entitlement. Legacy attempts keep their existing mapping and serialization.

Extend the validator describe response with optional `capabilities` containing
`provisioned_profiles_v1`. Profile mode requires this before a live trial; API
mode retains its current describe contract. Add
`ExitValidator.describe_profiles(config_digest: str, deadline: float) -> str`
to return a checked policy revision only when the capability exists. Generic
validator docs/tests define the new mapping; the private deployed validator
needs separately checked compatibility before live rollout.

Add the sanitized fields in `data-model.md` to current readiness/state/API/CLI
output without removing old fields. Report `discovery_source=provisioned` only
for profile mode and update all readers' allowlists together. Missing expiry,
invalid clock or stale bundle identity cannot qualify workload readiness.
Profile readiness also requires fresh DNS evidence from the current connection
generation. Console status does not require an existing namespace or HTTP API.

Use finite error/reason identifiers, including profile_invalid, profile_expired,
profile_clock_invalid, profile_activation_failed and profile_store_conflict.
Never embed ConfigParser exceptions, filesystem input contents, subprocess
stderr or credential-bearing metadata in public errors.
