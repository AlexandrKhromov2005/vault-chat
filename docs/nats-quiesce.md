# Unactivated NATS quiesce orchestration

Status: **reviewed source components, not wired into a production cutover entry point**. `scripts/vps/nats_quiesce.py` performs no I/O, invokes no
shell or arbitrary commands, reads no credentials and modifies no broker. It is
the application-side gate for a later reviewed NATS backup or topology-change
executor; the helper itself is not a marker, activation command or permission to
mutate a broker.

## Fixed scope

The module works on the existing `vault-chat` Deployments only:

- `gateway` (ingress), `media` and `calls` are stopped first;
- `chat` (the sole NATS `PUSH_SIGNALS` publisher) stops last;
- `auth` is the sole consumer and is verified but never stopped or resumed here.

The injected `QuiesceBackend` protocol returns the exact inventory of those five
Deployments, their immutable Deployment UIDs, exact replica counts and Pod
identities. Extra, missing, duplicated, unauthorized or changed workloads are
rejected before any stop. Every callback receives a timeout bounded by the
caller's remaining forward timeout (separate bounded 120-second recovery budget after a failed mutation) and only structured identities, never command
strings.

## Required evidence

Before success, the workflow requires:

1. all five Deployments running and ready with exact original Pod identities;
2. separate process readiness, push-consumer readiness, FCM-provider health and
   fresh metrics evidence from `auth`; unknown health is not accepted;
3. authenticated baseline broker/server and raft identity before any stop (counts
   may be nonzero), held constant throughout transition;
4. per-Deployment shutdown receipts that are verified, graceful, not forced or
   timed out, account for every exact original Pod, and report no loss-counter
   change; a fresh inventory must confirm disappearance of those Pods;
5. three fresh, authenticated NATS observations of either the exact standalone
   (`nats-0`, `nats-metrics`, `data-nats-0`) or exact HA (`nats-ha-a/b/c-0`,
   `nats-ha-metrics`, `nats-ha-peer`, per-broker PVCs) topology, validated by
   the reviewed `scripts/vps/nats_ha_migration.py` rules at zero counts;
6. unchanged cumulative loss/failure counters, no pending increase, zero final
   pending gauges, preserved `auth` Pods, and all stopped producers still absent
   after the checks.

Chat live-event publishing is best effort and graceful close can time out on
its drain deadline, so `/jsz` zero alone is not proof that in-memory events were
stored. The verified receipt and unchanged loss counters are required in
addition to the broker observations. This does not claim that no pre-existing
event was already lost; it records only the evidence above.

## Failure and recovery

Any failure before broker mutation restores only the originally stopped exact
Deployments, in reverse stop order, restoring each original replica count and
verifying its UID, new Pod identities and readiness. If a restore fails, or a
Deployment was unexpectedly replaced, the raised `QuiesceError` carries an
explicit `InterventionState` naming unresolved targets; no replacement object
is touched. If a failure occurred before any stop, no resume is attempted.

Success returns a bounded `QuiescedHandle` containing the fixed topology
identity, stopped targets and shutdown evidence. Its explicit single-use
`resume()` method re-verifies that the exact deployments are still quiesced,
restores them in reverse order, validates receipts and readiness, and rejects
reuse or replacement. The handle writes no cluster marker and performs no
broker action.

## Tests

`tests/ops/test_nats_quiesce.py` uses only deterministic fake backends and fake
clocks. It covers standalone and HA success, partial stops, unverified or lossy
shutdown receipts, metrics changes, FCM and unknown-health refusal, stale or
changed and unauthenticated NATS observations, unauthorized workload names,
recreated producers, replacement UIDs, rollback and handle-resume failures,
intervention states, callback timeout bounds and handle reuse.

The eventual cutover executor must acquire and hold a shared, authenticated
transition lock across all controllers, backup, marker and rollback actions;
exclude unrelated Deployments only after verifying that no other producer
or active job can write to the broker; prove the actual FCM/provider and
shutdown receipts rather than assuming process readiness. The pure handle's
single-use guard is not a distributed lease or proof of cluster exclusivity.

The Chat process now emits a versioned structured final shutdown receipt
with gRPC graceful/forced status, queue drained and pending, cumulative
Redis event failure/drop/encoding counters and push stored/lost/encoding
counters, without message content or credential values. The K3s adapter binds the log source to the exact original Pod UID and compare
these counters to a pre-stop observation. No receipt is accepted merely
because the process disappeared.

## Explicit local K3s adapter and final Auth phase

The opt-in source adapter in `scripts/vps/nats_quiesce_k3s.py` requires the
explicit expected kube-system Namespace UID. It refuses alternate workload or
cluster identities, reads no Secret objects, uses UID/resourceVersion/replica
CAS patches, and binds metrics, logs and exit observations to original Pods and
container IDs. The exit watcher starts before a scale request and must observe
the exact container running before accepting a clean Completed exit. The HA
monitor query includes `raft=true` to obtain the real JetStream raft groups
and leader replicas; standalone retains its original fixed loopback query.

The generic producer handle leaves Auth running. A separate final-Auth helper
requires that live handle, three fresh direct zero-broker observations with
unchanged broker identity, the original exact Auth runtime, positive fresh
provider/consumer/broker health, and unchanged final counts. It only accepts
a single structured Auth receipt and independent exit code 0 / Completed,
then rechecks the exact workload inventory and three zero observations after
Auth exits. Failed or ambiguous operations try Auth-first recovery, then
reverse producer recovery; replacements or partial restorations require
intervention. Generic producer scaling/log methods still reject Auth.

These helpers are **not a topology cutover or migration authorization**.
The CNPG+NATS HA guard remains fail-closed until the combined deployment,
exclusive transition lock, backups and recovery, actual end-to-end FCM
provider evidence, and controlled rollback are verified. Disposable
component-level shutdown/monitoring tests and deterministic negative tests
do not establish production readiness.
