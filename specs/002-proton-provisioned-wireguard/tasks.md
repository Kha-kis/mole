# Provisioned Proton Execution Index

This index mirrors the approved native task breakdown in [plan.md](plan.md).
Native execution began using that plan and its private commit/test ledger;
this Spec Kit index is synchronized from verified work, not a claim that the
unexercised deployment gates have passed. No parallel implementation is used.

## Setup And Foundation

- [x] T001 Verify isolated branch, private QA storage and 615-test baseline; `plan.md`.
- [x] T002 Add RED/GREEN parser/store regressions in `tests/test_profiles.py`.
- [x] T003 Implement `WireGuardProfile`, `ProfileRecord` and `ProfileBundle` constraints from [data-model.md](data-model.md) in `mole_pkg/profiles.py`.
- [x] T004 Implement trusted storage and clock/expiry constraints from [data-model.md](data-model.md) in `mole_pkg/profiles.py`.

## US1: Account-Independent Recovery

Independent check: local startup/restart/renewal/recovery never calls account
operations; alternatives remain finite and explicitly approved.

- [x] T005 [US1] Pin explicit mode and SDK-free imports in `tests/test_profile_config.py`.
- [x] T006 [US1] Share NAT-PMP without account dependencies in `mole_pkg/providers/proton_transport.py`.
- [x] T007 [US1] Add bounded approved local selection in `mole_pkg/providers/proton_profiles.py`.
- [x] T008 [US1] Prove no-account triggers, tamper rejection and same-endpoint credential identity in `tests/test_profile_provider.py`.

## US2: Protected Workload Integration

Independent check: tunnel, DNS, lease, client, hook and authorization evidence
remain distinct; expired or unknown permission cannot admit workload traffic.

- [x] T009 [US2] Bind profile attempts and validator capability in `mole_pkg/validation.py`.
- [x] T010 [US2] Enforce credential-capped kernel permits in `mole_pkg/network.py`.
- [x] T011 [US2] Supervise validity and independent component state in `mole_pkg/mole.py`.
- [x] T012 [US2] Preserve status/API compatibility in `mole_pkg/utils.py` and `mole_pkg/services/api_main.py`.
- [x] T013 [US2] Run synthetic packet/probe checks via `tests/network/provisioned_recovery_acceptance.py`; component scope only.

## US3: Deliberate Credential Replacement

Independent check: import leaves active state unchanged; an explicitly queued
trial commits only after acceptance and revalidates rollback on failure.

- [x] T014 [US3] Pin warning/clock/expiry boundaries in `tests/test_profile_runtime.py`.
- [x] T015 [US3] Implement `ActivationRequest` and store CAS/journal constraints from [data-model.md](data-model.md) in `mole_pkg/profiles.py`.
- [x] T016 [US3] Own bounded activation/rollback in `mole_pkg/mole.py`.
- [x] T017 [US3] Exercise cancellation, interruption, conflict and restoration timeout in `tests/test_profile_activation.py`.

## US4: Supported Public Migration

Independent check: both entrypoints share management policy; old configs are
not silently converted and new profile setup needs no SDK/password.

- [x] T018 [US4] Implement management/wizard in `mole_pkg/profile_commands.py` and `mole_pkg/cli.py`.
- [x] T019 [US4] Share CLI policy in repository `mole`; retain safe legacy apply behavior.
- [x] T020 [US4] Make the optional account SDK explicit in `install.sh` and update `config.example`/`README.md`.
- [x] T021 [US4] Verify CLI roundtrips, nonmutating legacy validation and installer argument policy in `tests/test_profile_cli.py`.
- [x] T022 [US4] Finish independent whole-branch review and regression-backed fixes; `plan.md`.
- [x] T023 [US4] Publish reviewed generic source as draft [PR #35](https://github.com/Kha-kis/mole/pull/35), stacked on #33; no merge, release or deployment.

## Acceptance And Release Gates

- [x] T024 Run 674-test suite, shell syntax and Python 3.8 syntax checks; `quickstart.md`.
- [ ] T025 Run actual Python 3.8 runtime coverage when available; `quickstart.md`.
- [x] T026a Verify actual daemon startup/recovery/shutdown with simulated I/O in `tests/test_profile_daemon.py`; `quickstart.md`.
- [ ] T026b Verify complete daemon-plus-kernel/provider integration, separately from simulated orchestration and component packet checks; `quickstart.md`.
- [ ] T027 Privately validate real key/profile/certificate association and validator compatibility; no public deployment records.
- [ ] T028 Obtain scoped live-trial authorization, validate transfers/forwarding/current-exit registration and rollback; `plan.md`.
- [ ] T029 Merge/release/deploy only with their separate gates and record provenance; `plan.md`.

Dependencies: foundation -> US1 -> US2 -> US3 -> US4 review -> integration gates.
US1/US2 tests can be rerun independently; native source changes stay sequential.
No parallel worker example applies because the owner selected native execution.
The MVP is local provisioned recovery, not a claim of live production readiness.
