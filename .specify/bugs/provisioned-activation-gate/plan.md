# Provisioned activation repair plan

1. Keep a distinct restricted firewall grant while activation (or its rollback)
   verifies readiness. Scope the trial checks to the Mole service cgroup and
   declared destinations and protocols. Block resolver and proxy relay paths
   from other workloads while the restriction is in force.
2. Make authorization and workload-open state separate. Recheck readiness and
   identity, persist the selected profile with its recovery journal still
   present, then atomically replace the trial rules with workload rules under
   the same fence and grant. Finalize only after kernel readback. On failure,
   first revoke, then recover the previous profile using the same barrier.
3. Share the namespace resolver prereq and per-endpoint ports between the
   queueing CLI and runtime. Require a dedicated daemon service cgroup.
4. Enforce clock trust and eligible profile choice independently of the gate.
5. Run red/green, full unit and isolated packet tests, including a controller
   interruption, stale promotion, failure/cancellation, and post-commit
   traffic. Independently review and scan exact source before publishing.

The project constitution applies. Acceptance tests never access real accounts,
profiles, tracker endpoints, or production namespace state.
