# Verified exit changes for one provisioned profile

The optional validator accepts address changes only for **one** reviewed
profile, its exact WireGuard peer, credential and configuration. Replacing
or reimporting the bundle requires a new approval. This example is not a
failover-pool validator. Do not use it to approve a pool of profiles.

Every round sends two HTTPS observations through the VPN and asks
[RIPEstat Prefix Overview](https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview)
from the host about the observed IPv4 address. That discloses the host's
source and queried address to RIPEstat. Budget about 2,880 lookups per
day per continuously active instance, plus retries. RIPEstat
[asks regular users above 1,000 calls/day to register](https://stat.ripe.net/docs/data-api/ripestat-data-api).
Check provider policies before deploying. A fresh reply describes the route seen
by that service; it does not prove ownership or tracker authorization.
Outages or rate limits may interrupt traffic. Use an existing external
policy if these dependencies or disclosures are unsuitable.

The lookup uses the latest available routing snapshot, not a live BGP feed.
The response must be current (at most 30 seconds old), the snapshot at most
16 hours old, and the announced prefix must contain the observed IP with
a single origin and no filtered entries. The approval expires by the
earliest of response expiry, snapshot age limit, profile expiry, credential
deadline and 120 seconds. Less than 90 seconds of coverage is rejected.
Only a timeout or an otherwise authorized, short-lived cached response
permits one more query, within the unchanged validation deadline. For a
short cache lifetime the retry uses [RIPEstat's as-of query](https://stat.ripe.net/docs/data-api/api-endpoints/prefix-overview)
for the current second. It must confirm the same prefix and origin with
an equally recent or newer snapshot. No stale authorization is reused.

## Setup

1. Install Mole v0.10.1 or later. Keep the previous validator and config
   available for rollback. Use a separate root-owned entry per instance.
   Use the packaged installer or ensure all imported modules, their directories
   and the wrapper are root-owned and not group- or world-writable. The
   validator refuses symlinks in the package tree. From the source tree, as root:

   ```sh
   install -o root -g root -m 0755 examples/validators/mole-provisioned-exit /usr/local/lib/mole/alpha-exit
   ```

2. In the intended provisioned configuration, set
   `PROTON_EXIT_VALIDATOR=/usr/local/lib/mole/alpha-exit` and
   `PROTON_EXIT_OBSERVATIONS=2`. Keep the existing cgroup delegation,
   profile, server and other prerequisites. Do not start an unconfigured
   service. Use the same effective config and environment for binding
   and runtime.

3. Inspect the profile identity and expiry independently. Generate a
   **non-authorizing** template for the current selection, or append the
   staged revision and profile ID for a first activation. No keys or IPs
   are printed. Do not redirect output over an active approval file.

   ```sh
   /usr/local/lib/mole/alpha-exit --binding /etc/mole/instances/alpha/config
   ```

4. Use the output as the contents of a new root-owned mode 0600 file
   `/usr/local/lib/mole/alpha-exit.json`. Set `approved_asns` to a sorted
   list of one to eight distinct, independently approved positive ASN
   integers. Do not infer approval from the current exit. The template's
   empty list is invalid by design. Keep both files and their parent
   directories protected against writes by other users. Recheck ownership
   and the profile identity before activation.

5. Start only the intended service. Verify its current gate, DNS, port
   renewal and client readiness. A successful handshake alone does not
   establish authorization. The helper rejects missing observations,
   changed bindings, a stale response, an unrelated prefix, and multiple
   or unapproved origins. A different ASN must never silently become trusted.

For rollback, confirm the gate is closed, disconnect the candidate and
restore the previously reviewed validator, release and matching config
together. Verify the old policy passes before resuming traffic. Do not
remove a firewall guard to work around a rejected approval.
