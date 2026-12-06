# Feature Specification: Provisioned Proton WireGuard Runtime

**Feature Branch**: design/provisioned-proton-wireguard
**Created**: 2026-12-06
**Status**: Design and implementation plan approved 2026-12-06; implementation in progress
**Input**: Replace routine account-authentication-dependent connections with
provisioned profiles, preserve integrations, and publish the generic solution.

## User Scenarios & Testing

### User Story 1 - Connect without account services (Priority: P1)

An operator wants an already-provisioned, authorized connection to start and
recover even when account login, client-version checks or server discovery fail.

**Why this priority**: Management-service failure must not unnecessarily stop
usable, independently provisioned transport credentials.

**Independent Test**: Deny all account-management requests while starting and
recovering from verified synthetic provisioned profiles.

**Acceptance Scenarios**:

1. Given a valid approved profile, startup reaches verified connectivity with
   no account login, session refresh, certificate registration or catalogue request.
2. Given a failed endpoint and a valid approved alternative, recovery selects
   only a provisioned alternative and never widens its approval policy.
3. Given all profiles are unusable, traffic stays blocked and exhaustion is
   reported with a bounded retry time, without falling back to account login.
4. Given failed optional provisioning or renewal and a still-valid working
   profile, the working connection is not torn down solely for that failure.

### User Story 2 - Preserve protected application operation (Priority: P1)

An operator wants existing protected applications, forwarding and registration
to continue under the new connection path without a second production instance.

**Independent Test**: Exercise transport, name resolution, forwarding,
application synchronization and external-registration failures independently.

**Acceptance Scenarios**:

1. Migration preserves application data and process continuity where safe;
   traffic never escapes the protected boundary during connection changes.
2. Forwarding leases and application-port changes remain independently supervised.
3. Actual transport, DNS, forwarding, application and external-registration
   outcomes are reported separately, with no stale state qualifying readiness.
4. Account unavailability cannot weaken endpoint or external authorization rules.

### User Story 3 - Replace credentials deliberately (Priority: P2)

An operator wants to know when credentials need replacing and install a
validated replacement before their working connection expires.

**Independent Test**: Advance a synthetic clock through warning and expiration
boundaries and inject interrupted, invalid and unauthorized replacements.

**Acceptance Scenarios**:

1. Expiration comes from verified provisioning evidence, not file age or a
   guessed lifetime; missing evidence is identified before activation.
2. Warnings precede expiration, and expired credentials cannot qualify readiness.
   Active-profile expiration closes workload traffic and attempts only approved,
   unexpired alternatives; no usable alternative leaves traffic blocked.
3. Failed replacement validation preserves the last valid profile and connection.
   Static checks do not interrupt it; explicit live activation may use a bounded,
   fail-closed trial with revalidated rollback to a still-authorized valid profile.
4. Replacement and rollback retain secret-safe evidence and enforce current policy.

### User Story 4 - Offer a reproducible supported release (Priority: P2)

An operator wants the recommended public configuration to match the software
deployed, with clear migration for existing installations.

**Independent Test**: Migrate representative legacy configurations and verify
release provenance, generic examples and rejection of secret-bearing artifacts.

**Acceptance Scenarios**:

1. New setup recommends provisioned operation rather than routine account login.
2. Legacy settings receive explicit migration handling, not a silent change
   of provider, endpoint, credentials or fallback behavior.
   In the first release, existing API-backed configurations continue in their
   current mode with a migration warning, while new setup selects provisioned mode.
3. Production is deployed from an identifiable reviewed revision; source,
   tests and generic migration instructions are available upstream.

### Edge Cases

- A profile is truncated, symlinked, permissive, duplicated or replaced in use.
- Imported configuration contains executable hooks or conflicting route/DNS rules.
- Credentials are revoked early or time changes across expiration boundaries.
- An endpoint changes address, key or hosting network, or every candidate fails.
- An external authorization check fails despite a verified encrypted tunnel.
- Concurrent recovery and replacement attempts try to publish stale evidence.
- An existing registered certificate is reusable but its key association or
  expiration evidence cannot be established.

## Requirements

### Functional Requirements

- **FR-001**: Routine startup/recovery from provisioned profiles MUST make zero
  account-management requests and MUST NOT depend on a client-version identity.
- **FR-002**: Provisioned operation MUST replace the selected production path,
  not add a second application or VPN-manager instance.
- **FR-003**: Only explicitly approved profile destinations and identities may
  carry traffic; unknown or changed authorization is not an automatic approval.
- **FR-004**: The existing protected networking boundary MUST remain fail-closed.
- **FR-005**: Transport, DNS, forwarding, application synchronization and external
  registration MUST retain bounded operations and separately attributable health.
- **FR-006**: Account-assisted provisioning/renewal MUST be explicitly invoked
  out of the routine recovery path and MUST NOT silently replace credentials.
  V1 supplies import/enrollment of separately obtained credentials only; new
  provider-facing account authentication/renewal commands are outside its scope.
- **FR-007**: Profile import MUST reject executable configuration and ambiguous
  or untrusted inputs without printing secrets or touching the active profile.
- **FR-008**: Activation MUST require verified expiration and identity evidence;
  monitoring MUST warn before expiry and distinguish early revocation/failure.
  Active-profile expiry MUST block workload traffic before bounded failover to
  an approved, unexpired alternative.
- **FR-009**: Existing provider-issued credentials MAY be imported only after
  private association, validity, endpoint approval and capability checks.
- **FR-010**: Replacements MUST be private, atomic, generation-safe and reversible;
  invalid candidates MUST NOT destroy the last valid record.
  Static validation MUST leave the current connection untouched; explicit live
  activation MAY briefly interrupt traffic for a bounded fail-closed trial and
  rollback, without requiring a parallel production daemon.
- **FR-011**: New-install defaults/examples MUST recommend provisioned operation;
  existing users MUST receive explicit, documented compatibility/migration handling.
- **FR-012**: Existing alternate providers and public interfaces MUST be preserved
  unless an announced migration explicitly changes their contract.
- **FR-013**: Public artifacts MUST contain only generic code, synthetic tests and
  migration documentation, never operator profiles, keys or deployment records.
- **FR-014**: Regression tests and independent review MUST precede production
  rollout, with leak, failure-recovery and integration evidence recorded separately.

### Key Entities

- **Provisioned profile**: approved credential reference, endpoint identity,
  verified expiration and capabilities; no readiness claim merely from existence.
- **Profile bundle**: explicitly ordered approved choices and private provenance.
- **Management operation**: explicit provisioning/renewal isolated from reconnect.
- **Connection evidence**: current generation's transport and integration proofs.
- **Migration record**: old/new mode, release identity, validation and rollback.

## Success Criteria

### Measurable Outcomes

- **SC-001**: Every valid-profile startup/recovery test succeeds with all account
  services unavailable and records zero attempted account-management requests.
- **SC-002**: All invalid/expired/unauthorized-input tests reject before activation
  and observe zero workload packets outside the allowed boundary.
- **SC-003**: All synthetic single-fault cases identify the failing component and
  recover within their configured bounded policy when an approved path exists.
- **SC-004**: All expiration warnings and atomic replacement/rollback cases pass
  deterministic-clock tests without destroying a still-valid working profile.
- **SC-005**: Controlled deployment preserves application data/process identity
  where safe and passes actual-transfer plus required integration checks.
- **SC-006**: Full existing/new regression suites and independent review pass;
  the deployed revision and public migration path are traceable.

## Assumptions

- Extend the existing manager rather than replace the host architecture.
- An operator has valid provider-issued credentials and approves each profile.
- No hardcoded certificate lifetime is assumed from creation or file modification.
- Existing explicit endpoint and external-registration restrictions stay in force.
- The owner approved the written design. Live cutover, credential provisioning,
  merge and release retain separate gates; native implementation is approved.
