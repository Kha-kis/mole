# Verified exit observation extension

Extends [validation](../../001-proton-pool-recovery/contracts/validation.md).
Fixed HTTPS adapters are ipify (JSON) and AWS Check IP (ASCII). Default
PROTON_EXIT_OBSERVATIONS=1 preserves the original digest and wire messages.
A second successful response must still agree. In mode 2 the public
configuration digest includes the mode and describe must advertise
exit_observations_v1. Provisioned mode still requires provisioned_profiles_v1.

Strict validate adds observations, a map of api.ipify.org and
checkip.amazonaws.com to the same public IPv4 as exit_ip. The success and
denial schemas stay unchanged. A single error field from the helper
cannot grant permission. Only fixed, recognized diagnostic codes may be
logged. An older observer or authorizer cannot downgrade strict mode.

For provisioned attempts the installed local public key must match the
credential in addition to the peer, endpoint, mark and handshake checks.
The reference policy caps a grant at the earliest supporting expiry.
An incomplete route lookup, ambiguous ASN, insufficient validity or
missing confirmation cannot extend the previous approval.
Only an otherwise qualifying short-lived cached route may trigger an
as-of-now refresh. The result must independently cover the gate lifetime,
confirm the same prefix and origin and not regress the snapshot time.
Timeout and refresh share a single extra request under the same deadline.

No changes to validation budgets, existing cgroup rules, console secrets,
API readiness flags or test-vs-production separation.
