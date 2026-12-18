# Provisioned activation verification

## Reproduction and Regression

The first activation tests failed before the repair: activation could commit
without a separate workload promotion, rollback sampled a pending client
update once, a partially persisted journal was not recovered by the active
daemon, and a blocked startup did not install relay restrictions. The
regressions now cover those cases, restricted rollback to the exact prior
profile, and expiry of a required proof near the promotion boundary.

## Evidence

- Full Python discovery suite: 753 passing tests. Includes a simulated daemon
  paused after authorization with DNS still pending, trusted-clock and
  preflight failures, interrupted persistence, failed receipt writes, journal
  cleanup retry, cancellation, and rollback.
- Provisioned synthetic packet acceptance: root and unprivileged workload
  traffic, ingress and forwarding denied while restricted; existing local
  and host-facing DNS and proxy relays denied; scoped control and host
  management passed. Promotion reuses the existing timers; revoke, malformed
  readback, and controller-death expiry close the relevant packet paths.
- The separate validated account-API firewall matrix also passed in full:
  permission expiry after 90 seconds with the controller dead, late-grant
  denial, stale generation, and atomic rollback of invalid transactions.
- The provisioned packet harness uses synthetic credential metadata and test
  namespaces. It does not represent a live-provider or production rollout.
- CLI version, Python 3.8 syntax compatibility, and installer shell checks
  were inspected separately. No real profile or deployment data is required.
- Independent re-review checked the startup and live relay guards, exact prior
  selection, provisional receipt and cleanup ordering, and clock reanchoring.
