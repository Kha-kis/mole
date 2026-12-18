# Provisioned activation repair

The administrator's opt-in activation and a failed trial's restoration now use
a restricted firewall grant. The protected workload stays quarantined while
the daemon verifies the candidate. The existing independently expiring
kernel fence bounds the phase as well as credential validity. Promotion
switches the permitted rules atomically under the same grant and fence.

The profile store persists the selection and result before the final firewall
transaction, retaining the trial journal. Deleting that journal afterward is
retryable housekeeping, not a new activation check. A crash with the journal
present restores the exact previous selection without opening it until the
same checks pass. An unverified rollback records a blocked result that cold
start and periodic health checks do not bypass.

The operator selects and validates namespace DNS before queueing. The scoped
trial accepts only declared resolver and NAT-PMP endpoints. The managed local
DoT listener uses cached required filters; fallback resolvers keep their own
DNS port. Clock reanchoring requires synchronized time, and eligible
allowlisted records can recover when the implicit preference cannot be used.

Scope is the portable runtime, docs and synthetic QA. Production settings,
live profiles, host-specific rollout helpers and live provider results are
not included.
