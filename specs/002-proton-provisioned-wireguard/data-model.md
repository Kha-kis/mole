# Profile Data Model

All records below are private service-owned files, not public repository inputs.
Use Python 3.8-compatible dataclasses and standard-library JSON/config parsers.

## WireGuardProfile

Immutable parsed record: private key (`repr=False`), interface IPv4 /32,
peer public key, endpoint IPv4, endpoint port 51820, IPv4 default AllowedIPs.
Optional provider DNS and MTU are validated metadata; neither overrides Mole
policy. Keepalive in the rendered transport is 25 seconds. No arbitrary fields
survive parsing. Errors use fixed codes, never input lines or values.

Allowed fields are Interface PrivateKey/Address/DNS/MTU and Peer
PublicKey/Endpoint/AllowedIPs/PersistentKeepalive. Section and field names are
case-sensitive; no DEFAULT section or continuation/multiline values. Optional
DNS is 1-8 literal IP addresses, MTU is an integer 576-9000 and keepalive is an
integer 0-65535. Validate these optional values but discard them for rendering:
Mole owns DNS/MTU policy and renders keepalive 25. No key or field may repeat.

## ProfileRecord

- `id`: unique ASCII `[a-z0-9][a-z0-9_-]{0,63}`.
- `server_name`: existing Proton approved-name grammar.
- `hostname`, `country`: validated descriptive metadata; hostname is not resolved.
- `file`: `<id>.conf`, relative leaf only; no traversal or symlinks.
- `sha256`: SHA-256 of the exact copied file, private integrity reference.
- `endpoint_ip`, `endpoint_port`, `peer_public_key`: exact approved identity.
- `credential_public_key`: independently derived from the private key using
  bounded `wg pubkey`, never the private key or its text hash in status output.
- `expires_at`: positive finite UTC epoch seconds; booleans rejected.
- `expiry_evidence`: kind `provider_record` or `operator_attested`, observed UTC
  time and non-secret reference label; mandatory, not proof of online validity.
- `p2p`, `natpmp`: actual boolean capability declarations. With forwarding
  enabled both must be true; a declaration never substitutes for a live lease.

## ProfileBundle

Schema 1, random opaque `revision`, `created_at`, ordered 1-32 profile records,
`preferred_id`. Preferred ID must exist. Duplicate IDs and conflicting
endpoint/key records reject the entire bundle. Repeated physical endpoints
never gain extra recovery attempts. Bundle input/manifest is at most 64 KiB;
each profile is at most 64 KiB. Aggregate content is bounded by 32 profiles.

Disk layout under configured `PROTON_PROFILE_DIR`:

```text
bundles/<revision>/manifest.json
bundles/<revision>/<id>.conf
current.json
activation.json
activation-result.json
clock.json
.lock
```

Directories 0700; secret-bearing files 0600; private store owned by runtime UID
(root in the system installation). Reject symlinks/nonregular files, unexpected
owners and writable-by-others paths. Import accepts an explicitly selected
private source owned by root or the invoking operator; read via verified file
descriptors, copy into the trusted store, then revalidate. No source permissions
are silently repaired. Never execute input commands.

## ProfileStore State

`current.json`: schema, accepted bundle revision and active profile ID, plus a
monotonically increasing local publication generation. No private key values.
Source manifests/profiles are immutable after publication and checked on reads.

`activation.json`: schema, transaction nonce, expected current revision/generation,
candidate revision, previous accepted identity, phase and bounded trial budget.
Only one request may be pending. Phases: requested -> trial -> committed or
rolled_back/blocked. Store lock protects writes/CAS only, never awaited I/O.

No current pointer at first boot is acceptable only with a valid staged request;
traffic remains blocked until that first trial passes. Restart during a trial
never assumes success or resumes an old grant: revalidate the recorded previous
profile, or remain blocked if absent/expired/revoked. Operator must explicitly
retry the candidate after an interrupted trial.

`clock.json`: `wall`, per-credential `expiries`, `boot_id`, `observed_mono` and
per-credential monotonic `deadlines`, kept private with atomic writes. Backward
clock anomalies block admission. Restart in the same boot preserves the earlier
deadline even if wall time lags elapsed monotonic time. A changed boot requires
a bounded positive operating-system UTC synchronization check before reanchoring;
unavailable/negative status leaves runtime blocked, not using an account fallback.
Explicit import anchors wall/monotonic time before credential derivation/copy.
Authorization reads atomic records without taking the static-import writer lock.
A same-key issuance expiry is immutable in either direction. Actual renewed
issuance needs separately checked enrollment or a new provider-issued credential,
not a metadata timestamp edit; no such renewal importer is implemented in V1.

## Attempt And Health

Keep existing `VPNState`, `Attempt`, `ValidationRound`, lease and client fields.
Bind attempt scope to bundle revision, profile-file digest, credential public
identity and configured approval digest. A replacement with the same endpoint
but a different credential invalidates old evidence. Local profile validity
does not inherit the account-discovery cache's 24-hour age rule.

Use a separately validated profile candidate mapping, not invented legacy
tier/load values to satisfy the account-catalogue parser. The validator's
explicit profile capability is required before sending that new mapping.
Keep legacy attempt serialization unchanged when profile metadata is absent.

Add sanitized status fields: `connection_mode`, `profile_id`, `profile_revision`,
`credential_expires_at`, `credential_status`, `activation_status`.
Credential states: valid, expiring, expired, clock_invalid, invalid. New fixed
recovery reasons: profile_invalid, profile_expired, profile_clock_invalid,
profile_activation_failed. Missing/unknown fields fail closed. Keep existing
public response fields and separate tunnel/DNS/lease/client/hook evidence.
DNS evidence includes `dns_generation`; a new connection clears it, late probes
cannot publish into a newer generation, and activation requires a fresh
same-generation result. Console status exposes mode/profile/expiry/activation
even when the namespace or HTTP API is unavailable.

Expire the workload grant no later than the credential validity deadline,
even if the controller stops refreshing. On expiry close/revoke the gate before
approved failover. Each active refresh verifies the bundle/credential binding.
Warnings occur once per crossed 30/14/7/1-day threshold per credential, not every
watchdog tick; restart may repeat a warning but cannot grant more validity.
