# Experimental single-VPS NATS JetStream HA overlay

Status: **unactivated experimental source overlay**. The Kubernetes helper
recognizes an explicitly validated private HA marker only for a compatible
profile and refuses overlap with standalone resources. CNPG+NATS HA remains
fail-closed until the full migration and recovery are verified. No production
acceptance is claimed; the existing standalone NATS and PVC remain the
rollback path.
The existing [push overlay](push.md) and `deployments/k8s/vps/push` remain the
current opt-in path; this overlay does not modify or delete them.

The kustomization is in `deployments/k8s/vps/push-ha`. It reuses
`deployments/k8s/vps/app`, the existing push Auth/Chat patches, and sets
`AUTH_PUSH_NATS_REPLICAS=3`. The three new one-replica StatefulSets
`nats-ha-a`, `nats-ha-b` and `nats-ha-c` reuse the pinned NATS and exporter
images and include the original `deployments/nats/nats.conf` with a dedicated
`nats-ha.conf`. The shared config still supplies the client cert-mapped ACL,
limits and loopback monitoring listener; the client server identity is still
`rpc-nats`, while each broker has its own route TLS Secret
`route-nats-ha-a`, `route-nats-ha-b` or `route-nats-ha-c` and a distinct peer
key. Service `nats` is the private client endpoint, headless Service
`nats-ha-peer` provides per-Pod client/route DNS, and `nats-ha-metrics` is a private headless service for discovering each
exporter endpoint independently; the later migration must configure the
Prometheus DNS-SD job to scrape all three, not a random ClusterIP endpoint. Each broker has its own `vault-retain` PVC and
bounded resources.

All three logical brokers can run on one physical VPS: anti-affinity is
preferred, not required. This is **not physical HA** and does not survive host
failure; a future three-node deployment and actual capacity validation would
be separate changes. The reference [NATS HA lab](nats-ha-lab.md) is isolated
evidence only, not acceptance of this overlay or of production.

## Route certificates (manual helper)

`scripts/vps/nats_route_certs.py` is a manual helper and is never invoked
automatically. It creates a dedicated route CA and three EC P-256 leaves with
`serverAuth`/`clientAuth` EKUs and SAN FQDN
`nats-ha-<x>-0.nats-ha-peer.vault-chat.svc.cluster.local` (x = a, b, c) in an
operator-private root such as `secrets/nats-routes` (mode 0700, private keys
0600). It uses no passwords and prints no key material. `secret_entries()`
returns the mapping for Kubernetes Secret `stringData` entries
`route-nats-ha-a`, `route-nats-ha-b`, `route-nats-ha-c`, each containing only
`ca.pem`, `tls.crt` and `tls.key`; the dedicated CA private key
`ca/ca.key` stays in the private host root and is never included.

The helper is strict and idempotent on a complete verified set: it preserves
existing CA and leaf material, refuses partial, mismatched, symlinked or
unsafe existing material, verifies CA trust, hostnames, EKUs, key/certificate
matches and distinct peer public keys, and publishes initial material
atomically from a private staging directory on the same filesystem. It never
rotates or replaces an existing CA automatically. Do not copy the route CA
key or share it with the RPC CA used by `scripts/gen-rpc-certs.py`; peer keys
are not shared.

## Activation guard (required before any later migration)

Do not apply `deployments/k8s/vps/push-ha` on top of the current standalone
push overlay or leave both resource sets in `vault-chat`. They share Service
and selector names (`nats`, `app: nats`) and selectors could
overlap, routing clients across unrelated JetStream stores. A later reviewed
migration must:

1. stop traffic to the old broker and drain/verify pending push signals and
   in-flight Auth/FCM work (signals expire within an hour) before switching;
2. stop the standalone push NATS and its old resources only in that migration,
   keeping the existing standalone PVC and rollback path intact until the new
   path is accepted;
3. define and test rollback to the standalone broker and preserved PVC, and
   switch monitoring to the three individual HA exporter endpoints;
4. verify the combined CPU, memory, disk, JetStream store and connection
   budgets on the single host, plus real Kubernetes acceptance of three
   logical brokers, leader/pod loss, client reconnect, PubAck/deduplication,
   pending-signal handling and enforcing NetworkPolicy on the target CNI.

No such application migration or production acceptance has been performed.
The isolated component-level acceptance below means the overlay must
not be treated as production-ready until the remaining migration and integration gates pass.

## Disposable single-node K3s acceptance

The fixture used for the real component-level test is recorded verbatim in
`tests/ops/nats_vps_fixture.py`. It deliberately requires the known disposable
KVM restore guest, marker, synthetic deployment revision and local-only route;
it must not be used on a production host. Stage the exact verified NATS,
exporter and Go probe images into its K3s containerd, the rendered push-ha
NATS-only objects (three StatefulSets, three private Services, one ConfigMap
and three policies), the checked-in credential generators and the fixture
script under `/root/vault-nats-capacity`. The fixture refuses existing NATS
StatefulSets, client Service and RPC NATS Secret, creates only new synthetic
credentials, and never modifies the application deployments. Its probe Pods
are deliberately not Ready, so they cannot join the existing application
Service endpoints. It checks three distinct bound PVCs, three metrics
endpoints, mTLS identity denial, replicated stream/consumer, stable-ID
publish, retained ACK, deterministic removal of the logical leader Pod by
scaling its own StatefulSet to zero, subsequent write/ACK and replica rejoin.

This test succeeded in a 2-vCPU/3915-MiB VM with the existing synthetic
messenger and compact SIEM: zero observed lost or duplicated signals,
three distinct metrics endpoints, successful rejoin and a subsequent signal,
with 1227 MiB available at completion. The measured 1.408-second interval
covers a graceful logical-broker removal and subsequent survivor operation;
it is not a crash, host failure, app/FCM migration or production RTO/SLO claim.
The migration, actual per-broker Prometheus discovery and combined resource
acceptance remain separate gates.

## Unactivated migration preflight and per-broker monitoring

The pure `scripts/vps/nats_ha_migration.py` helper validates the nested
standalone `/jsz?streams=true&consumers=true` response (account, stream,
consumer and aggregate counts); its schema was checked read-only against
NATS 2.15. A valid zero snapshot alone is **not** permission to migrate:
freeze every producer first, keep the Auth consumer healthy, and require
bounded consecutive zero snapshots with increasing timestamps and the same
broker identity. Missing, inconsistent, repeated or unexpected data fails
closed. If Auth/FCM cannot drain within the window, abort and restore the old
application configuration; do not discard pending or unacknowledged signals.
Stop the old broker before applying the overlapping HA selectors, retain the
standalone PVC, and ensure the old Services cannot select new brokers. A
rollback must first stop the HA path and preserve any acknowledged data.
This helper executes nothing and does not authorize or implement a cutover.

The pure monitoring renderer accepts explicit `ha=True` (default stays
standalone). It selects only `nats-ha-metrics` via DNS A discovery at port
7777 and alerts if fewer than three discovered targets report both
successful scraping and healthy JetStream, including zero discovery. Actual
profile selection and monitoring reload remain explicit migration steps.

### Durable cutover and retained-store gate (preparatory)

The staged cutover uses a separate root-private `.env.nats-transition` record.
It binds the cluster UID, current deployed commit, original CNPG marker digest,
reviewed source and target render digests, verified backup receipt digest,
original standalone controller/Service/PVC/PV identities, and original five
application Deployment and Pod identities. The record advances with bounded
canonical evidence digests under the common host operation lock, with separate
checkpoints for each controller/Service removal. Neither the record nor the
existence of a HA overlay authorizes an activation. Ordinary mutating commands
refuse either a pending journal or an interrupted `.next` journal write; even
terminal state requires explicit verified recovery before normal reconciliation.

The storage observation gate reuses the authenticated broker inventory parser.
A fresh forward cutover rejects pre-existing alternate stores; the exact
original PVC/PV UID and claimRef must remain bound in `vault-retain`, the PV
reclaim policy and StatefulSet claim retention must be `Retain`, and a preserved
claim must not be mounted by another Pod. After HA starts, it requires three
separate bound stores, exact ready endpoint identities and no old controller or
Service. The reverse component check requires the original store to return
without deleting HA claims. Pure request builders use UID and resourceVersion
preconditions, fixed Kubernetes paths and foreground deletion; they cannot
construct a PVC/PV delete request.
The HA creation request builder is available only in the
`standalone_resources_removed` phase with fresh complete inventories and all
five original application Deployment UIDs at zero replicas. It checks the
cluster/commit and exact CNPG marker digest, revalidates the reviewed source
and target renders, and refuses pre-existing target ConfigMaps, policies,
controllers, Services or claims. It emits ten POST requests (policies first,
then ConfigMap, Services and controllers); no update, replacement, broker
mutation or data-store deletion can be constructed. A future executor must
hold the operation lock, verify the TLS secret prerequisites and recheck
inventories immediately before acting. A failed or interrupted POST sequence
must retain the partial resources for a separately reviewed recovery path;
this builder cannot authorize resuming a partial forward cutover or write
an activation marker.
Once the three HA storage and endpoint identities are verified, the separate
Auth client staging builder requires `ha_brokers_ready` and the same original
application UIDs with zero replicas. It checks the reviewed CNPG source spec,
TLS broker URL, exact source environment and marker; it emits a single
UID/resourceVersion-preconditioned JSON patch appending only
`AUTH_PUSH_NATS_REPLICAS=3`. It cannot resume Auth or accept an already changed
environment. It requires the complete observed Auth spec to equal an
independently obtained server-defaulted reviewed source spec at zero replicas.
The executor must obtain that dry run and verify TLS and provider health.

Before the Auth staging request is valid, `nats_cutover_target_ready.py`
requires the retained standalone PVC/PV plus all three HA stores, controller,
Pod/container and Service identities to remain identical across direct
observations. Three or more bounded fresh rounds of each broker's `/routez`,
`/varz` and `/jsz?streams=true&consumers=true&raft=true` must agree on the exact
peer/server mesh, configured route/client TLS and certificate validity,
stable metadata leader, three-peer quorum, no pending metadata requests and
an empty JetStream before any client starts. The leader must see both
followers current; a follower must see its leader current (its view of the
other follower need not be current, as observed in the pinned server).
This verifies configured TLS plus a formed route mesh, not a per-route
negotiated cipher, and does not prove FCM delivery. The digest of the actual
ready receipt must be the durable `ha_brokers_ready` journal evidence, bound
to the preceding journal identity, before the pure Auth CAS request can be
built. It is rejected if stale or if any bound broker/container/store or
Service changed; a reviewed recovery path must handle stale evidence rather
than overwriting the journal. Ordinary production compatibility remains
fail-closed.

These are source-only guardrails, not a cutover CLI or a complete recovery
implementation. Real application/FCM drain, backup and restoration for an active
HA stream, combined CNPG operational profile, and end-to-end migration/rollback
still require separate verified acceptance before activation.

### Native snapshot limitations

NATS 2.15.4 includes upstream JetStream snapshot and R1/R3 scaling fixes.
A disposable native snapshot exercise with the `PUSH_SIGNALS` work-queue
retention policy confirmed that both 2.15.3 and 2.15.4 restore the two retained
unacknowledged messages (one delivered, one pending) from R1 to R3 and from R3 to R3. The R3 snapshot also restored the
in-flight signal as pending (ack floor remained 1; pending became 2,
ack-pending became 0). Both original payloads were delivered after restore,
but the pre-snapshot delivery-attempt state was not preserved exactly. A repeated
message ID for a retained message is deduplicated, but one for an already
acknowledged (removed) message is accepted and can be delivered again. Do not
claim broker-level exactly-once delivery or treat a successful snapshot API
response alone as migration/backup acceptance.

Auth's per-recipient marks in PostgreSQL are part of the application recovery
contract. Restoring those marks consistently and testing repeated signal IDs at
the recipient dispatcher are required. Provider send success followed by a
failed mark write remains an at-least-once boundary; a broker snapshot does not
eliminate it. The standalone-to-HA cutover, backup/restore and active profile
interlocks remain closed pending complete acceptance. Existing brokers on the
previous image pin must be upgraded and separately verified before using the
new pin's strict broker identity checks.

### Clean-drain recovery checkpoint (stage-only)

The native snapshot limitation motivates a separate maintenance checkpoint,
not a claim of online backup or exactly-once provider delivery. The source
helpers `nats_backup_watermark.py` and `nats_backup_checkpoint.py` require a
verified final Auth handle, exact original application Deployment identities
at zero, and exact broker inventories before/after each bounded observation.
The direct `/jsz` samples must agree across the reviewed broker set on zero
message/byte/pending/ack-pending/redelivery/waiting counts, stream and consumer
creation identities, first/last sequence, delivered and acknowledgement floor.
Zero counts alone can conceal a publish followed by ACK between samples. A
changed sequence, broker identity, leader, consumer identity or application
inventory rejects the checkpoint. The pre-backup sample must precede the
backup start by at least the two-minute broker duplicate window and the final
sample must follow backup completion; the whole checkpoint is bounded.

This mechanism is read-only. A later maintenance executor must hold the host
operation lock and fence all producers/consumer credentials and paths through
the entire interval; collect the consistent four-domain backup, attachments,
configuration, exact authenticated receipt and SIEM bundle; bind the zero
watermark and original identity evidence to those artifacts; and restore the
original application on any aborted checkpoint. A fresh restore must create
the reviewed empty broker topology and verify the restored Auth recipient
marks, queue configuration and actual application/provider delivery before
opening ingress. Data written after a backup is outside that backup's RPO.
Neither the ordinary active HA backup guard nor any runtime profile guard is
removed. A clean checkpoint is not a native JetStream archive.

`cnpg_nats_stage_render.py` is a separate, read-only rendering composition.
It accepts an explicit stage-only four-domain CNPG profile and independently
reviewed standalone and HA overlay digests. The complete standalone render
passes the existing CNPG validation. Only the exact reviewed NATS broker
sub-render (including TLS, routes, NetworkPolicies, storage, and image pins)
can replace the standalone broker objects; the only additional Auth setting
is `AUTH_PUSH_NATS_REPLICAS=3`. The TLS endpoint and CNPG database adaptation
remain intact. Both push and push-preview share the same broker-subrender
checksums. Changing a broker resource requires explicit review, regenerated
fixtures/checksums and a new component acceptance; recomputing a caller's
whole-render checksum cannot authorize such a change. The helper does not
render Secrets, apply manifests, produce an active profile marker, or compose
SIEM resources. The trusted caller still needs accepted exact source renders,
validated profile and all real cutover/backup/restore checks.

### Combined backup format 3: off-host verification (source-only)

The proposed format-3 bundle is separate from the current format-1/2 backup
and restore paths. It contains four age-encrypted PostgreSQL custom dumps,
attachments, configuration, an exact image inventory, and both encrypted
native SIEM snapshot artifacts. An independently trusted manifest digest
binds the source commit and cluster UID, zero-queue watermark and bounded
120-second clean-drain checkpoint, original inventory/quiesce evidence,
Auth recipient-mark fingerprint and SIEM receipt. The manifest itself is
age encrypted. Age protects the ciphertext; it does not authenticate the
sender, so the digest must originate from separately trusted operator state.

`combined_backup_verify.py` opens private regular files without following
symlinks, fully authenticates each age stream, checks measured ciphertext and
plaintext digests, rejects unsafe archives and requires the exact CNPG and
NATS image pins. It independently checks the SIEM snapshot receipt/repository
and requires the snapshot time to fall within the combined checkpoint.
A prepublication verification of a private fixture is distinct from a
complete bundle. This is not a restore executor or evidence that restoring
arbitrary database data is safe: actual database restore, fingerprints,
application replay and provider checks are still required. No existing
format-2 guard accepts a format-3 bundle and no automatic publication or
production activation is introduced here.

Fresh recovery preparation must include the six exact Vault Chat application
image references from the archived selector even while their Deployments have
zero replicas. Inventory the Pod templates of the workload controllers in
addition to live Pods; verify the imported OCI revision labels separately.
Exact CNPG, NATS, OpenSearch and Fluent Bit pins and an enabled preview image
must also be represented. A missing image is a failed recovery preflight.
The format-3 handoff verifies completed encrypted artifacts before creating an
exclusive operator-private plaintext directory, rechecks actual streams and
writes `DECRYPTED-FORMAT3` only after local verification. The fresh target
independently authenticates the manifest against the trusted digest and checks
all nine plaintext hashes. This marker is not a format-1 COMPLETE marker, a
restore operation or a production activation marker.

### Locked standalone removal component

The internal `nats_cutover_locked_source.run_source_step` performs exactly
one source transition (scale to zero, remove its StatefulSet, remove the
metrics Service, remove the client Service). It has no command-line or
production activation entry point. The caller must keep the existing root
host lock, verified backup receipt, final application shutdown and producer
fence. The durable `applications_quiesced` evidence must bind a typed backup
checkpoint (including the exact zero-queue watermark and broker identity).
A fresh direct three-sample comparison precedes the only scale request.
Each step binds the current cluster UID, deployment commit, active CNPG
marker, stopped application UIDs and retained PVC/PV. It issues only an
identity-preconditioned Kubernetes request, waits for actual postconditions,
then advances the journal with a digest of the observations and request.
A failed or ambiguous response does not trigger an automatic retry, nor
does the component infer success from a missing resource. Explicit recovery
is required. The coordinator, real backup authentication, fence integration,
HA activation and rollback are separate gates; no production cutover is
enabled by this component.

### Locked pre-client HA creation component

The internal target executor requires the same root operation lock and exact
durable `standalone_resources_removed` checkpoint. It independently checks
the reviewed ten resources, all five stopped application UIDs, the retained
standalone PVC/PV, the separately installed base network policies that select
NATS, and the original metrics NetworkPolicy before any mutation. It verifies
the existing RPC leaf and three dedicated route leaves against the exact
private material and their Kubernetes Secret UIDs/resource versions. It does
not generate or rotate credentials. All ten creates are server-side dry-run
validated, then the old metrics policy is removed with UID and resourceVersion
preconditions and its absence confirmed. The private, exclusive intent file
records each attempted operation before it is sent and each observed created
UID afterward. An uncertain response, partial target, changed Secret, stale
identity, or existing intent requires explicit reviewed recovery; no POST is
resent and no application or marker is changed.

Three direct, spaced observations of each broker's route, server and
JetStream state must confirm the same three empty brokers, exact TLS-configured
mesh and agreed metadata quorum. The actual original PVC/PV and three distinct
HA stores must be retained. Only then may the journal advance to
`ha_brokers_ready` and return the bound typed readiness receipt. The intent
and receipt remain private for a subsequent reviewed recovery or client-stage
operation. This component is not a production command, does not create the
Auth consumer or send notifications, and does not establish FCM delivery,
backup authentication, rollback or integrated capacity acceptance.

### Explicit pre-client revalidation and locked Auth staging

If HA-ready evidence is stale following a restart, it must not be silently
replaced in the journal. This component authenticates the complete prior
target intent and original readiness receipt against the durable journal,
rechecks the exact created object UIDs and server-defaulted reviewed
specifications, protected network policies, retained data stores and TLS
Secret identities, then takes three new direct empty-target mesh observations.
It allows changed Pod/container runtime identity only if the original
StatefulSet, Service, PVC/PV and meta peer identities remain unchanged. The
original journal evidence is retained; the fresh observation is bound in a new
exclusive private Auth staging intent.

The component verifies the actual Auth RPC certificate and broker trust CA,
and compares the stopped Auth spec with an independently server-defaulted
reviewed source at zero replicas. It issues exactly one UID/resourceVersion
JSON PATCH adding AUTH_PUSH_NATS_REPLICAS=3. Auth remains at zero, no provider
or application is started, and no active profile marker is written. It
advances the journal to ha_clients_staged only after verifying the exact
observed spec, original stopped applications, unchanged target identity and
TLS Secret UIDs. Any failed or uncertain response leaves the staging intent
pending; both the shell and Python normal-operation guards refuse an
interrupted intent. Actual provider acceptance, client resumption, rollback
and production activation remain separate.

### Pre-client reverse execution and durable source checkpoint

The private source checkpoint persists the typed backup/shutdown proof and
actual zero-queue watermark, with a canonical encoding whose digest must
match the quiesced journal. It does not create or authenticate a backup;
the coordinator must establish those facts before writing it. This file
and the rollback intent also block normal deployment operations even if the
main journal is missing or damaged.

The pre-client reverse executor operates only with the verified
`ha_clients_staged` journal and all original application UIDs at zero. It
authenticates the prior target and Auth staging intents, independently
revalidates the reviewed target resources, TLS, durable stores and three
fresh empty-broker observations, and writes a private reverse intent before
advancing the journal to `rollback_pending`. It restores only the appended
Auth replica-count field to the reviewed stopped source configuration;
then scales the exact three HA StatefulSets to zero with UID and
resourceVersion tests, observes the original pods and endpoints disappear,
and deletes only the ten recorded target objects in reverse order. Every
attempt and observed result is persisted. An ambiguous response is not
resent, and an unrelated terminating object is not ignored.

The original standalone PVC/PV and all three HA PVC/PVs must remain intact
and unmounted throughout this operation. The journal remains
`rollback_pending`; no standalone or client is started, no marker is
modified and no PVC/PV deletion is possible. A later source restoration
component must independently restore the reviewed source topology and verify
the actual original backup checkpoint, retained data and post-restore
acceptance before advancing the journal further. This is intentionally not
an end-to-end live rollback or production activation command.

### Restore the original standalone broker after pre-client reversal

With the original five application identities still stopped, the source
restore component requires a durable typed source checkpoint and validates
the entire prior target/Auth and reverse intent chain, including the exact
UIDs and order of all previous mutations. It retains all four PVCs/PVs,
preflights the exact reviewed standalone manifests with server dry-run,
and creates only the original metrics policy, two Services and StatefulSet.
A separate private source restore intent blocks normal operation and records
every create attempt and observed response; ambiguous operations are never
resent. The original source ConfigMap and disk must be retained. The restored
broker must have exactly the original observed stream/consumer watermark
with three independent spaced observations, and no application starts.
The journal advances only to `rollback_standalone_ready`, not verified
end-to-end rollback. Authentication of actual backup/quiesce receipts and
client restoration/verification remain separate coordinator responsibilities.

### Locked internal HA client resume (ingress remains stopped)

The internal resume component operates only after `ha_clients_staged`, with
an authenticated durable source checkpoint and explicit fresh empty HA
receipt, and exact original stopped Deployment specs. The trusted caller
must separately establish real backup and provider authorization, including
the exact private provider-material digest. Credentials are compared in
memory against the existing Secret, never emitted in a receipt. The four
internal RPC leaves, their Secret identities and common NATS CA are checked.
The reviewed internal Deployment specs are independently server-defaulted
at zero; a UID/resourceVersion/full-spec compare-and-set changes only the
original replica count. Auth, Chat, Calls and Media resume in that order,
with exact new ready Pods and unchanged HA/durable storage evidence. Gateway
stays at zero. Each request and verified response is persisted in a private
resume intent; unknown responses never trigger a repeated mutation. The
normal operations and empty-target rollback refuse the presence of that
intent, even if all applications still appear stopped.

The final internal receipt is explicitly not provider acceptance, ingress
activation, or `ha_verified`. The coordinator must authenticate actual
application/provider acceptance and handle new queue/recipient-mark data
before further rollback or opening ingress. An old pre-client checkpoint
cannot authorize discarding post-client data. The isolated fixture tests
actual local synthetic provider delivery separately without real devices.

### Exact internal receipt and fresh provider positive proof (read-only)

The internal receipt parser requires the complete canonical intent, original
HA and Auth receipt chain, four ordered original Deployment UID receipts and
all final ready internal Pods with Gateway at zero. It rejects incomplete,
changed or falsely provider-verified intent. Current runtime identity must
be independently revalidated; a previous receipt alone does not establish
fresh application or provider readiness.

The positive-probe verifier separately binds one explicitly scoped challenge
and exact PubAck, fresh direct three-broker drained cursors and unchanged
stream/raft identity, one accepted Send counter increment, fresh positive
Auth provider and consumer/broker health, one new delivery/ACK, and one
exact recipient mark. It rejects unrelated/failed/retried/duplicate activity
and changed application or Auth runtime. The caller must fence unrelated
publishers, authenticate the exact approved recipient and collect direct
metrics and marks. Synthetic fixture scope does not authorize real FCM or
production activation. HTTP 200 confirms provider acceptance, not device
delivery. The verifier performs no IO, publication, ingress or marker change.

### Durable one-shot provider evidence

Before publishing the separately approved provider challenge, persist the exact
internal receipt, challenge scope and fresh before-capture digest under the
same root operation lock. An existing intent or partial write requires explicit
reconciliation rather than a retry. The private accepted proof binds the exact
intent, fresh after-capture and typed PubAck and acceptance evidence. It does
not itself advance the journal, start Gateway, or create the active HA marker.
Both new private markers block ordinary operations even if the main transition
journal is missing. Synthetic provider evidence never authorizes production.

### Real in-place combined intent boundary

The existing production HAProxy Deployment is fenced by scaling its exact
reviewed UID/spec to zero, not by deleting the edge namespace. A fresh
recovery's empty-edge guard is therefore not a valid migration gate.
`cnpg_nats_real_migration.begin` handles only the explicit
`approved-real-provider` in-place source scope. It requires the caller's
independently retained paired recovery digest, the existing durable edge CAS
intent and attempt, an independent same-endpoint TLS-negative observer, and
two live source observations under the root operation lock. The old
standalone retained claim, three new HA stores, actual source identity,
database/runtime and edge fencing must agree. An invalid or interrupted
intent blocks normal operations. `require_bound` checks the independently
retained intent digest and repeats the live source preflight; it does not
grant permission to open ingress.

This is not a production cutover command. The real coordinator must still
perform the reviewed source-edge start/rollback protocol, verify fresh
outside HTTPS and application acceptance on the source, then commit durable
evidence/marker with operational backup/restore support. Do not copy the
synthetic fixture's receipt or scope into the real path. Until those steps
are implemented and accepted, ordinary reconciliation stays fail closed.

`cnpg_nats_real_edge` implements the next locked source-only protocol. A
trusted coordinator must retain a distinct new-message challenge, old message
and attachment hashes and the same independent TLS probe identity before
exposure. `start` rechecks the genuine fenced intent and issues a single
UID/resourceVersion/full-spec CAS for HAProxy (not coturn), with an exclusive
fsynced attempt written first. `accept` requires that the exact source runtime
still agrees with the independently restored candidate, the actual listener is
active, and the same outside observer validates TLS, HTTP 200, the old message,
attachment, and new message. It returns receipt bytes for independent retention,
not an active marker. If acceptance fails, `contain` can fence the exact
started HAProxy with its own durable one-shot CAS and verify local drain plus
outside TLS-negative; it never restores the old broker or databases after
clients could have written. Ambiguous writes require explicit reconciliation.
The ordinary operational path and real production invocation remain blocked
pending real coordinator, durable commit, backup/restore and live acceptance.

The outside observer is implemented in `cnpg_nats_outside_probe.Probe` for the
trusted independent machine. Pin the exact numeric address, TLS server name,
approved CA, nonce and pre-existing dedicated canary account/room IDs. The
observer validates a positive TLS/application baseline and exact old canary
message + attachment before fencing. Connection refusal is negative;
timeout, routing failure and invalid certificates are inconclusive. The
observer then validates the same TLS endpoint, authenticated exact canary
history, and a single pre-pinned idempotent send which must be read back by
message ID. It uses no HTTP redirects, proxies, broad searches or raw response
logging, and never retries a potentially committed send. It returns typed
acceptance to the trusted coordinator, not permission to activate. Test
credentials remain on the observer, not in durable source receipts.

`cnpg_nats_real_cutover.execute` joins these staged real source components
while the root operation lock is held. The caller must independently retain
the exact intent and start attempt before exposure; re-observe the same fence
after retaining the attempt rather than replan a changed CAS. It obtains the
same outside TLS/application proof and separate direct TLS reads of every
exact ready Gateway Pod, brackets the read with complete live inventories,
and retains/fsyncs only `.env.nats-combined-real-acceptance` as a candidate.
`Probe.read_gateway` verifies the same accepted message ID using the trusted
Pod-name/UID-bound tunnel, not the load-balanced edge, and never sends again.
The independent observer must actually establish and authenticate that tunnel;
a caller's assertion is not evidence. Failed or ambiguous acceptance triggers
one exact containment CAS if HAProxy is observed started, or observes an
already-fenced zero replica workload without retrying the patch. An uncertain
containment remains pending for explicit reconciliation. Neither successful
candidate nor containment clears journals, rolls back data, enables HA or
permits ordinary backup/reconciliation. Real post-transition backup/restore,
active-profile commit and end-to-end live acceptance remain prerequisites.

`cnpg_nats_observer_transport` provides the observer-side implementation of
that trust boundary: pinned existing SSH identity/known-hosts, numeric source
management address, exact K3s namespace UID and ready Gateway Pod name/UID;
a bounded loopback-only `kubectl port-forward` to that Pod (not a Service),
with SSH stdio socketpair forwarding and the original validated TLS CA/name.
The forward and Pod identity are checked before/after the read, and subprocesses
are closed without exposing a new public listener. `EvidenceStore` requires a
new private independent directory and exclusively fsyncs each receipt in its
exact linked sequence; neither tampered earlier bytes nor symlinks are accepted.
The bounded `cnpg_nats_observer_channel` client/server use a preauthenticated
point-to-point SSH process's dedicated FDs, pinned session nonce, strict
sequenced frames and fixed baseline/fence/retain/accept/Gateway methods. The
observer compares the source's external/readback receipts against its actual
observations before retaining them. Credentials never cross this channel;
ambiguous send/retain is not retried. A reviewed launcher and isolated actual
source acceptance still must wire the SSH session to the staged coordinator;
this transport is not a production command or active-marker permission.
