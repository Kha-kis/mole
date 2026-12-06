# Planning Research

Date: 2026-12-06. Repository evidence: PR #33 head a9257e5.
No production credentials were read or copied for this planning phase.

## Runtime Boundary

Decision: add `ProvisionedProtonProvider` beside the legacy API provider, sharing
only a small `ProtonTransportProvider` base for selected-peer state, approved
ordering and NAT-PMP. Both remain implementations behind one Mole daemon.

Rationale: `Mole._full_renewal_owned` currently calls `authenticate` or
`prepare_recovery`; the latter still performs session, entitlement, catalogue
and certificate requests. `register_wireguard` requires a session before it
will reuse saved credentials. The new provider must not inherit those methods
or acquire an SDK session. Preserve the existing `VPNProvider` abstract methods
and legacy public `ProtonProvider` export. Local preparation supplies the old
method contract without pretending an account login occurred.

Alternatives: patch authentication to prefer a cached session (retains provider
identity dependence); subclass the entire API provider (inherits accidental
fallback paths); duplicate lease management (two divergent safety paths).

## Reuse Recovery Enforcement

Decision: profile mode uses the existing validated gate, attempt identities,
bounded probe workers and external authorization contract. It requires the
same kernel/cgroup support and an explicitly configured validator; it cannot
quietly drop into legacy enforcement when these are missing. Single-profile
operation is allowed without enabling multi-server failover.

Rationale: namespace kill switches already prevent direct egress, but local
expiry and current external authorization also need an enforceable workload
gate. `Config.validate_proton_recovery` currently requires multi-server failover
for validated API recovery; split that condition for local profile mode.
`Mole._validated_transport_evidence` and `discovery.canonical_candidate` currently
assume port 51820; V1 deliberately preserves that supported transport contract
and rejects other endpoint ports rather than claiming untested support.

The profile manifest supplies explicitly approved endpoint identity, not a
fictional fresh account entitlement. Keep private provenance separate from
runtime proof: handshake and current-exit validation still have to pass.

## Supported Input And Expiration

Decision: V1 imports a deliberately narrow IPv4 WireGuard subset compatible
with Mole's current gate: one IPv4 /32 address, global literal IPv4 endpoint on
51820, one peer, IPv4 default AllowedIPs, canonical 32-byte keys. Parse provider
DNS metadata but never execute or install it; DNS stays under Mole policy.
Reject hooks, Table/FwMark/ListenPort, IPv6, multiple peers/addresses and unknown
directives. Explicit rejection is preferable to partial support.

Rationale: `ValidationGate.closed_rules` blocks IPv6; silently accepting an
IPv6 profile would promise unsupported behavior. Provider DNS lines are normal
input and need not be treated as executable policy. Rendering uses only known
validated fields, with Mole-controlled mark/routing and keepalive 25 seconds.

Decision: require an explicit UTC expiry and evidence kind; no file-age or
one-year inference. Static evidence is operator-attested or taken from a checked
saved certificate. It cannot prove that a provider has not revoked a key early.
Use wall-clock expiry plus a non-extending monotonic deadline within a process;
restarts also check a private last-observed-wall watermark to reject backward
clock anomalies. Only a newly imported provider-issued credential can establish
a new lifetime; relabeling the same key cannot extend its recorded expiry.

## Durable Changes

Decision: immutable private bundles, a current pointer and a single activation
request/journal with compare-and-swap revision checks. Import performs no network
change. The daemon, not the CLI, owns the live trial, gate, commit and rollback.
Commit the current pointer after successful live acceptance; incomplete trials
on restart restore the previous currently valid profile or remain blocked.

Rationale: reuse the orchestrator's renewal owner and generation fencing rather
than introduce a second daemon or let a CLI race its active connection. Local
file locks are short-lived; never hold them over network waits.

## Public Compatibility

Decision: `PROTON_CONNECTION_MODE=provisioned` selects the new path; absent or
`api` retains the existing public behavior with one migration warning. Existing
`PROTON_RECOVERY_MODE` controls the legacy API path as before. Profile mode uses
validated enforcement irrespective of that legacy setting and reports its
effective policy. New init/examples select provisioned; PIA stays unchanged.

Decision: no account-assisted provisioning client in V1. Portal-issued profiles
and explicitly checked saved-credential enrollment are import inputs. Remove
automatic installation of the optional Proton SDK for new profile installs;
document an explicit legacy installation choice. Never uninstall an existing
SDK or alter legacy credentials during upgrade.

## Test And Release Boundaries

Decision: standard-library unittest, synthetic fixtures, fail-before/pass-after
tests per change; no new runtime dependency. Preserve Python 3.8+ and both CLI
entrypoints. Root/kernel acceptance is explicit, not part of unit discovery.

Decision: retain the open recovery PR unchanged. Implementation starts from its
identified head, so a later public feature PR must expose its dependency and
diff clearly rather than silently merging or shipping pending changes. Merge,
release and production deployment remain separately gated.

No unresolved technical choice blocks planning. Real credential association,
endpoint authorization, kernel support and external integration are acceptance
gates, not assumptions that planning has validated.

## Entrypoint And Validator Findings

The package CLI and repository `mole` have independent parsers/wizards; only
legacy run currently delegates. Both require contract tests and shared
profile/init/validation policy. `regions` and `autoselect` currently perform
account discovery and must be mode-aware. `install.sh --upgrade` already skips
dependency installation/init; preserve that behavior. Fresh installs currently
attempt the optional SDK unconditionally; replace that with explicit legacy opt-in.

`Attempt` currently canonicalizes account-catalogue candidates including
tier/load. A separate profile candidate parser and validator capability are
needed to avoid invented entitlement data or silently break strict validators.
Legacy attempt serialization stays unchanged. Unsupported profile-capability
responses block a new activation before modifying an existing working tunnel.
The deployed private validator's compatibility remains a separate live gate.

Existing `test_proton_client_identity.py` imports optional SDK exception types
unconditionally. Use synthetic fixture support rather than skipping legacy
tests when verifying an SDK-free profile installation.
