# Provisioned Proton WireGuard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make provisioned Proton profiles the recommended account-independent
runtime, preserve legacy public installations, and deploy the tested public code.

**Architecture:** One Mole daemon selects either the profile provider or the
retained API adapter. A private immutable profile store supplies credentials;
shared transport/lease supervision and the existing validated gate enforce
bounded recovery, authorization, expiry and application integration.

**Tech Stack:** Python 3.8+, standard library, unittest, Linux namespaces,
WireGuard/wg-quick, nftables/cgroup v2 validation, NAT-PMP and existing HTTP APIs.

**Spec:** [spec.md](spec.md), [data model](data-model.md),
[contracts](contracts/profiles.md), [research](research.md).
The approved host-specific design remains outside this public worktree.

## Global Constraints

- Torrent traffic MUST stay inside the configured VPN boundary.
- Zero account login, refresh, catalogue or certificate requests in profile runtime.
- No second Mole/qBittorrent instance and no silent API fallback.
- Preserve qBittorrent data and process continuity where safe, existing PIA
  behavior, supported Python 3.8+, and public API compatibility.
- External operations MUST have bounded waits and cancellation cleanup.
- Generic examples only; no credentials, real profiles or deployment records.
- No new runtime dependency, unrelated refactor, media cleanup or speed-limit change.
- Test-first changes and independent review precede deployment; unit success
  does not qualify an unexercised network acceptance check.
- Production, merge and release retain separate gates; source completion does
  not satisfy those gates.

## Review Focus

1. Symlink/FIFO/input races and unsafe ancestors must reject without active
   changes; Task 1 pins verified-descriptor validation.
2. Clock rollback across restart must not extend validity or kernel grants;
   Tasks 1/4 pin both clock and enforcement behavior.
3. New credentials at an unchanged endpoint must invalidate old evidence;
   Tasks 3/4 bind profile identity to attempt scope.
4. Crash/cancellation during activation must restore a valid prior record or
   stay blocked; Task 5 pins transaction boundaries.
5. Missing/broken optional SDK and legacy helper commands must not reintroduce
   account requests; Tasks 2/6 pin imports and command behavior.

## Technical Context

- Native Python CLI/daemon with package and legacy repository entrypoints.
- Base: PR #33 head `a9257e5`, Git branch `design/provisioned-proton-wireguard`;
  logical Spec Kit feature identifier `002-proton-provisioned-wireguard`.
- Private bounded JSON/INI storage, no application-database migration.
- Scale: 1-32 records, maximum three distinct endpoints per cycle, one connection
  owner and one activation request. Existing 900-86400-second cooldown remains.
- Existing cycle timeout 120-600 seconds, default 300; candidate cap 90 seconds.
  Activation reserves up to 90 seconds, at most half its total, for rollback.
- Target: zero account-service waits during reconnect; no throughput cap or
  promise that this fixes provider/router bandwidth limits.
- Test via standard-library unittest with synthetic QA-owned TMPDIR.
- No unresolved planning clarification. Real provenance and kernel/integration
  checks remain acceptance gates, not facts established by this plan.

## Constitution Check

| Gate | Before research | After design |
| --- | --- | --- |
| Approved-only, fail-closed networking | Pass | Pass: existing gate, no downgrade |
| Separate truthful component evidence | Pass | Pass: validity is not connectivity |
| Test-first, full suite, independent review | Pass | Pass: Tasks 1-6 and acceptance |
| Python 3.8+, PIA, public compatibility | Pass | Pass: adapter and entrypoint tests |
| Secret-safe bounded operations | Pass | Pass: bounded records and private store |

No constitution violation or dependency exception is proposed.

## Project Structure

Create `mole_pkg/profiles.py` (records/parser/store),
`providers/proton_transport.py` (shared existing lease/transport behavior),
`providers/proton_profiles.py` (local runtime), `profile_commands.py` (CLI).

Modify `config.py`, `mole.py`, `utils.py`, `providers/proton.py`,
`providers/__init__.py`, `validation.py`, `network.py`, `services/api_main.py`,
`cli.py`, `constants.py`, repository `mole`, `install.sh`, README, `config.example`.
Network changes are limited to profile identity, expiry and gate reuse.

Create `tests/test_profiles.py`, `test_profile_config.py`,
`test_profile_provider.py`, `test_profile_runtime.py`, `test_profile_activation.py`,
`test_profile_cli.py`, `network/provisioned_recovery_acceptance.py`.
Extend existing compatibility/recovery/lease/API suites where contracts overlap.

Planning artifacts live beside this file. `tasks.md` is the later Spec Kit
execution checklist; these tasks define implementation interfaces and tests.

## Task 1: Strict Profiles And Trusted Store

**Files:** Create `mole_pkg/profiles.py`, `tests/test_profiles.py`.
**Interfaces:** Dataclasses `WireGuardProfile`, `ProfileRecord`, `ProfileBundle`,
`ActivationRequest`; `parse_profile`, `load_bundle`, `credential_deadline` and
`ProfileStore`/`canonical_profile_candidate` signatures in
[contracts](contracts/profiles.md).

Test assertions include the fixed contract values, not guessed lifetimes:

```python
self.assertEqual(credential_deadline(2000, 1000, 10, None), 1010)
self.assertLessEqual(credential_deadline(2000, 900, 20, 1010), 1010)
with self.assertRaisesRegex(ValueError, '^profile_invalid$'):
    parse_profile(VALID_PROFILE + '\n[Peer]\nPublicKey = duplicate\n')
```

- [x] Write `ProfileParsing.test_one_peer_without_hooks`: canonical synthetic
  input parses; duplicate/unknown keys, defaults/interpolation, extra sections,
  hooks, non-IPv4/default routes, non-51820 endpoint, malformed keys and oversized
  input raise fixed `profile_invalid`, without input/key values in error/repr.
- [x] Write `ProfileStoreSafety.test_hostile_paths_and_interrupted_publish`:
  symlink/FIFO/traversal, wrong owner, unsafe ancestors, duplicate JSON keys,
  NaN/bool numbers and source mutation reject. Fault-inject copy/fsync/rename;
  current pointer and accepted bundle bytes remain unchanged on failure.
- [x] Write `ProfileClock.test_nonextending_validity`: expiry 2000, wall 1000,
  monotonic 10 gives deadline 1010; later clock rollback never increases it.
  Persisted future wall watermark blocks after restart; relabeling same-key
  expiry without checked renewal evidence cannot grant a new lifetime.
- [x] Run `python3 -B -m unittest tests.test_profiles -v`; reproduce meaningful
  feature failures before implementing the parser/store.
- [x] Implement strict ConfigParser/duplicate-detecting JSON and bounded trusted
  descriptor reads. Derive credential public identity via `wg pubkey`, timeout
  5 seconds, key on stdin, stderr suppressed. Use private files, fsync/rename,
  immutable revisions and short flock; never hold the lock over awaited I/O.
- [x] Run targeted tests green; commit only scoped source/tests and reviewed
  feature documents, no real profiles or disposable payloads.

## Task 2: Explicit Configuration And Shared Transport

**Files:** Modify `mole_pkg/config.py`, `mole_pkg/providers/__init__.py`,
`mole_pkg/providers/proton.py`, `mole_pkg/mole.py`; create
`mole_pkg/providers/proton_transport.py`, `tests/test_profile_config.py`;
extend existing provider/lease tests.
**Interfaces:** `Config.proton_connection_mode: str`,
`Config.proton_profile_dir: str`, `ProtonTransportProvider(VPNProvider)`.
Preserve factory signature, legacy provider export and existing lease methods.

- [x] Write `ProfileConfiguration.test_explicit_mode_without_credentials`:
  absent/api mode keeps validation with one warning; provisioned needs no
  account/version/SDK but does require store/gate/validator prerequisites.
  Unknown mode rejects. Pin literal config and MOLE_ overrides.
- [x] Write `ProfileImports.test_broken_sdk_is_not_imported`: fresh interpreter
  forbids any proton import; profile/PIA help/config/provider paths still work.
  Existing public legacy provider import remains supported separately.
- [x] Run the new suite red, plus `tests.test_providers`,
  `tests.test_port_forward_renewal`, `tests.test_independent_lease_renewal` to
  record the pre-refactor compatibility baseline.
- [x] Extract only common selection/policy/NAT-PMP code into the transport base,
  retaining delegates where old public/test patch paths require them. Keep
  account operations entirely in the API adapter. Use lazy provider imports;
  split mode-specific credential/gate validation. A single profile may use
  validated enforcement without enabling multi-server failover.
- [x] Run the same suites green; verify unchanged port/lease deadlines and PIA
  semantics. Commit the bounded refactor/configuration change.

## Task 3: Local Account-Independent Provider

**Files:** Create `mole_pkg/providers/proton_profiles.py`,
`tests/test_profile_provider.py`; modify relevant casts in `mole_pkg/mole.py`.
**Interfaces:** `ProvisionedProtonProvider` consumes Tasks 1/2 and implements
`prepare_recovery`, local `authenticate`, `get_server`, `register_wireguard`,
`restore_server`, `authorization_current` per the contract.

- [x] Write `ProfileProvider.test_no_account_calls_on_every_trigger`: forbid
  legacy authentication/SDK jobs, session/certificate reads and catalogue access.
  Startup, scheduled renewal, transport/mapping recovery and explicit restart
  make zero calls and never instantiate the API adapter as a fallback.
- [x] Write `ProfileProvider.test_finite_approved_candidates`: use only bundle/
  allowlist intersection, remain pinned when failover is disabled, count each
  physical endpoint once, respect cooldown/attempt bounds. No usable candidate
  means explicit exhaustion, not country-wide discovery.
- [x] Write `ProfileProvider.test_private_render_and_binding`: output matches
  approved IP/key/address/default route/keepalive; provider DNS/MTU cannot override
  Mole policy, and keys reach no logs/argv. Same-endpoint new credentials change
  scope. Missing expiry or changed endpoint/key rejects, never auto-resolves.
- [x] Run `python3 -B -m unittest tests.test_profile_provider -v` red.
- [x] Implement only local preparation/rendering. Generalize orchestrator type
  checks to the transport boundary where shared behavior is real; preserve
  API-specific operations in the legacy adapter. Manifest declarations do not
  become fabricated online entitlement or live connectivity evidence.
- [x] Run targeted plus all existing recovery/provider/policy suites green;
  commit independently tested local and legacy behavior.

## Task 4: Expiry, Authorization And Readiness Enforcement

**Files:** Modify `mole_pkg/mole.py`, `mole_pkg/utils.py`,
`mole_pkg/validation.py`, `mole_pkg/network.py`, `mole_pkg/services/api_main.py`;
create `tests/test_profile_runtime.py`; extend existing
gate, DNS, API and qBittorrent readiness tests.
**Interfaces:** `Mole._enforce_profile_validity() -> bool`; optional monotonic
credential deadline on `Attempt` (default None preserves old callers); profile
revision/digest/credential identity in scope/configuration digest; sanitized
status fields and fixed reason identifiers from the data model.
Use `canonical_profile_candidate` for profile attempts. Add
`ExitValidator.describe_profiles(config_digest: str, deadline: float) -> str`
and require the explicit validator capability in the contract; never invent
account tier/load metadata to reuse the old candidate parser.

- [x] Write `ProfileRuntime.test_expiry_closes_before_failover`: at exact expiry
  revoke precedes selection/connect, readiness clears, and expired records are
  not restored. Wall/monotonic rollback cannot extend validity.
- [x] Write `ProfileRuntime.test_kernel_grant_cannot_outlive_credentials`:
  emitted nft fence/grant lifetimes never exceed remaining credential validity.
  Missing/nonfinite/stale identity cannot renew; kernel acceptance later verifies
  enforcement when the controller stops refreshing.
- [x] Write `ProfileRuntime.test_component_failures_are_independent`: DNS,
  NAT-PMP, client sync and external registration fail with distinct bounded
  recovery owners; unknown required authorization never opens the gate, and
  stale leases never qualify the forwarded port.
- [x] Write `ProfileRuntime.test_status_and_warning_thresholds`: exact 30/14/7/1
  day boundaries, no watchdog-tick spam, existing response fields preserved,
  provisioned discovery source accepted by every reader, stale expiry rejected.
- [x] Write `ProfileRuntime.test_validator_schema_compatibility`: old API
  attempt payloads remain byte-for-byte stable; profile mode rejects an old
  validator before changing the active tunnel and uses the capability-checked
  profile mapping without fictitious account metadata.
- [x] Run new tests red; implement validity checks on admission/refresh and in
  supervision, kernel deadline caps and allowlisted state readers. Keep existing
  probing cancellation/failure diagnostics and old API/PIA behavior intact.
- [x] Run targeted plus validation, killswitch, DNS, API and readiness suites
  green. Commit after generation/permission tests pass.

## Task 5: Activation And Revalidated Rollback

**Files:** Modify `mole_pkg/profiles.py`, `mole_pkg/mole.py`;
create `tests/test_profile_activation.py`.
**Interfaces:** `Mole._activate_profile_bundle(request: ActivationRequest) -> bool`
consumes store request/CAS/finish methods. Existing two-second watcher consumes
the new request; the renewal owner serializes trial/rollback and reconnection.

- [x] Write `ProfileActivation.test_import_is_nonmutating`: staging never changes
  active config/gate/pointer; simultaneous requests return profile_store_conflict.
- [x] Write `ProfileActivation.test_commit_after_complete_acceptance`: publish
  current only after required transport/DNS/forwarding/client/authorization/hook
  evidence; stale completions cannot commit a new generation. Cancel at every
  await and assert no false acceptance or orphan probe process.
- [x] Write `ProfileActivation.test_crash_and_rollback_matrix`: before trial,
  during connect, after acceptance/before pointer and after commit all restart
  deterministically. Revalidate prior profile; expired/revoked/missing prior
  material stays blocked, never falls back to account login.
- [x] Write `ProfileActivation.test_budget_includes_rollback`: hung activation/
  restore completes within the configured total cycle, lease supervision stays
  live and no qBittorrent restart or speed-setting method is called.
- [x] Run tests red; implement private journal, reserved rollback time, drained
  validation before scope changes and CAS/fsync publication. No file lock is
  held across network waits; incomplete transactions never inherit open grants.
- [x] Run activation, bounded lifecycle, cancellation, command ownership and
  recovery orchestration suites green; commit transaction behavior.

## Task 6: Public CLI, Migration And Acceptance Tooling

**Files:** Create `mole_pkg/profile_commands.py`, `tests/test_profile_cli.py`,
`tests/network/provisioned_recovery_acceptance.py`; modify `mole_pkg/cli.py`,
`mole_pkg/constants.py`,
repository `mole`, installer, templates, README and existing compatibility tests.
**Interfaces:** `cmd_profiles(args)` and exact command semantics in the contract.
Both entrypoints share profile/init/validate/discovery policy, not copied rules.

- [x] Write `ProfileCLI.test_both_entrypoints_and_wizard_roundtrip`: synthetic
  prompts produce explicit profile config without SDK/password; no workload is
  started before activation acceptance. Test all profile commands and arguments.
- [x] Write `ProfileCLI.test_legacy_upgrade_is_nonmutating`: old mode/credentials
  survive with one warning; PIA defaults remain; --upgrade skips init and SDK
  changes. Fresh install skips SDK unless --legacy-proton-api is explicit.
- [x] Write `ProfileCLI.test_discovery_helpers_do_not_cross_modes`: profile
  regions lists imported metadata only; autoselect rejects with explicit
  activation guidance, no account call/config rewrite. Legacy apply/validate
  cannot bypass the shared profile validator.
- [x] Write `ProfileCLI.test_secret_safe_summary`: sentinel private key/evidence
  labels and malformed parser/child output never reach stdout/stderr/logs;
  activation reports queued, not connected.
- [x] Run CLI tests red; implement shared dispatch/new templates/install choice
  and migration docs. Correct old automatic certificate-renewal claims; do not
  promise a guessed one-year lifetime. Keep old SDK installed on upgrades.
- [x] Add explicit synthetic root acceptance patterned on the existing harness:
  lifecycle/route/Docker-overlap preflight, unique owned namespace/cgroup only,
  bounded cleanup in finally. Cover denied account access during local provider
  preparation, TCP/UDP/DNS/IPv6 escape, expiry without refresh and observer
  cancellation. Daemon/store tests separately cover startup/recovery/rollback;
  the complete daemon-plus-kernel/provider matrix remains a deployment gate.
- [x] Run [quickstart](quickstart.md), full existing/new suite and independent
  whole-branch safety/compatibility review. Fix findings with failing regressions;
  commit source/docs/tests only, no deployment changes.

## Public And Production Gates

- [x] Review diff/evidence and publish a clearly based feature PR preserving
  PR #33. Use maintainer GitHub no-reply identity; scan all artifacts for secrets
  and host records. No implicit merge/release.
- [ ] Refresh live network/service references. Privately prove real certificate,
  profile/private-key/live-peer association and expiry before reusing credentials;
  missing proof blocks reuse. No endpoint/ASN expansion or invented metadata.
- [ ] Confirm the deployed private exit validator supports the profile candidate
  capability/contract; validate any compatibility update separately, preserving
  existing policy/ASN restrictions and never publishing host authorization data.
- [ ] Prepare small lifecycle-recorded rollback material on approved backup
  storage; no QA snapshot, full app copy, torrent rollback or speed-limit change.
- [ ] Obtain scoped live-trial approval, deploy the tested candidate and retain
  qBittorrent PID where safe. Automatic failure rollback restores code/config,
  never overwrites a newly rotated working account session.
- [ ] Verify actual transfers, DNS/proxy, lease renewal/qBittorrent port,
  external incoming TCP and current-exit MaM separately. A UDP NAT-PMP response
  alone does not prove independent off-host UDP reachability.
- [ ] Separately authorize temporary API denial/fault injection; prove account-
  unavailable startup/recovery, then verify all temporary rules/jobs are gone.
- [ ] After explicit merge/release approval deploy the identifiable public
  revision, recheck source bytes/integrations and update private host docs.
  Retire only task-owned artifacts according to their lifecycle records.

## Self-Review

FR-001/003/004/005 -> Tasks 2-4 and acceptance; FR-002 -> Tasks 2/5;
FR-006/007/009/010 -> Tasks 1/5/6 and private association gate;
FR-008 -> Tasks 1/4; FR-011/012/013 -> Tasks 2/6/public review;
FR-014 and SC-001..006 -> regressions, full suite, independent/network/live gates.
Planning itself satisfies no implementation or production acceptance criterion.

Interfaces match the contract and each Review Focus item has a named test owner.
Deferred: provider-facing renewal/login client, IPv6 profiles, dynamic endpoint
discovery, unrelated router optimization and cleanup. Owner approved native
execution. Independent review and its regression-backed fixes are complete;
674 tests and the synthetic packet checks pass. Daemon orchestration also passes
with simulated I/O. Actual Python 3.8, installer and complete real-stack/live
acceptance remain unverified. Draft [PR #35](https://github.com/Kha-kis/mole/pull/35)
is stacked on #33; no merge, release or rollout is implied by source checks or
publication.
