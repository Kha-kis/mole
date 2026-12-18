# Provisioned activation opens workload traffic too early

**Verdict:** Valid, release-blocking. The pending provisioned runtime is not yet in the stable public release.

## Cause and Reproduction

During a pending profile activation, pause after the transport and exit validator
pass and before the DNS, mapping, client sync or hook assertion returns. The
candidate uses the same nftables workload grant as ordinary operation and can
forward packets before those assertions, even if it subsequently rolls back.
An independent network namespace must exercise the same rule paths.

Other review findings: profile import can reanchor after reboot without proving
time synchronization; bootstrap does not require an actionable namespace
resolver before queuing; a preference not in the eligible allowlist can
prevent failover; rollback samples asynchronous client sync only once; and the
DNS helper applies the local listener port to other resolvers.

## Required Behavior

- **AC-01:** A pending or failed activation does not permit ordinary ingress,
  egress, forwarding, DNS relay or proxy relay. Only the authenticated exit
  probe, VPN transport, explicitly scoped DNS/mapping checks and existing
  local management needed for acceptance may pass.
- **AC-02:** Only the current, checked candidate can open workload traffic.
  The selected profile is durably recorded before opening. Promotion cannot
  create or extend a grant, survive expiry, or reopen a stale attempt.
- **AC-03:** Cancellation, timeout and partial persistence leave workloads
  closed until the existing bounded rollback independently passes transport,
  authorization, DNS, forwarding, client and hook checks. A failed rollback
  stays closed.
- **AC-04:** Setup checks real resolver prerequisites before queuing. Probe
  ports are per resolver; a local DoT service has literal IPv4 upstreams
  during activation. Nonlocal hooks cannot use ordinary network access in trial.
- **AC-05:** A boot change requires positive synchronization before credential
  anchors change. Do not discard a valid eligible profile because an implicit
  preference is unavailable; reject invalid explicit pins.
- **AC-06:** Keep legacy/PIA behavior, Python 3.8+ and the existing secret
  boundary. Test only synthetic namespaces. Do not change production or
  publish deployment configuration, authorization inputs or logs.
