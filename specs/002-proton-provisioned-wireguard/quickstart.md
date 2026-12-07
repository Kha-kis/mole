# Validation Quickstart

Run against the candidate source. These checks exist, but this document is not
a substitute for run-specific evidence or a claim of live-provider acceptance.

## Prerequisites

Use an isolated worktree and a private lifecycle-recorded QA run. On the managed
host run its QA storage check before creating payloads; stop on quota, mount or
ownership failure. No QA snapshots/holds or fallback to production/home/tmp.
Supply `QA_RUN` and create its private `tmp` directory before tests. Preserve
durable evidence separately before retiring disposable fixtures.

## Unprivileged Checks

From the worktree:

```bash
TMPDIR="$QA_RUN/tmp" PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_profiles tests.test_profile_config tests.test_profile_provider tests.test_profile_runtime tests.test_profile_activation tests.test_profile_cli -v
TMPDIR="$QA_RUN/tmp" PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_profile_review tests.test_profile_daemon -v
TMPDIR="$QA_RUN/tmp" PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
python3 -B -m mole_pkg --help
python3 -B ./mole --help
git diff --check
```

Expected: all assertions pass; both help surfaces expose profiles; no secret
output/account calls in local scenarios. The optional SDK exception fixture in
`test_proton_client_identity.py` preserves legacy coverage without requiring the
SDK in profile-only installations. Actual Python 3.8 execution is
required for a claimed compatibility matrix; AST parsing alone is insufficient.
Disclose unavailable interpreter coverage, do not install a global toolchain.

## Management Checks

Generate synthetic keys/profile files inside QA only, with known expiry and a
synthetic metadata manifest. Use a QA config/store and mocked network adapter:

```text
python3 -B -m mole_pkg profiles import --manifest INPUT --config QA_CONFIG
python3 -B -m mole_pkg profiles inspect --json --config QA_CONFIG
python3 -B -m mole_pkg profiles activate --bundle REVISION --config QA_CONFIG
```

Import stages only; inspect redacts; activate reports queued, not connected.
Bad expiry/path/permissions/content leave accepted bytes unchanged. Automated
tests exercise stopped-daemon first start, conflicting requests and interrupted
trial restoration; never point synthetic configuration at a real endpoint.
`test_profile_daemon.py` runs the actual daemon startup/recovery/shutdown with
strictly simulated network and validator I/O, including expired blocked startup.
It does not exercise a complete daemon against a real kernel/provider stack.

## Explicit Kernel Acceptance

Use the new `tests/network/provisioned_recovery_acceptance.py --help` first.
Require root, QA lifecycle, route/Docker-overlap preflight and unique run input.
The tool must provide a preflight-only invocation before mutation. The older
gate harness is prior art, not proof of the new feature.

The runner checks local provider preparation with account/network access denied,
then synthetic encrypted transport and profile-bound kernel gates: TCP/UDP/DNS,
no direct/unapproved/IPv6 escape, expiry without controller refresh, and negative
observer/cancellation cases. Activation/rollback are covered by the separate
daemon/store tests, not this packet harness. Its receipt explicitly marks the
complete live matrix incomplete. No production namespace/table/cgroup/profile
is modified. A complete daemon plus kernel/provider integration remains a gate.

## Separate Production Acceptance

Use the private approved runbook and small checked rollback material. Confirm
exact tested revision, current config and real profile provenance/validity.
Keep the previous release until the bounded live trial passes transport,
DNS/proxy, forwarding/client and current-exit authorization checks.

No real key, hostname, endpoint/ASN approval, tracker URL or operational log
belongs in public evidence. Synthetic success proves neither real incoming
reachability nor provider entitlement, media performance or router optimization.
