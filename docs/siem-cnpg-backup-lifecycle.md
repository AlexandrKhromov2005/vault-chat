# SIEM CNPG backup, restore and rollback lifecycle (source-only design)

Status: reviewed source-only receipt/transport/archive validation, with
isolated native snapshot/restore acceptance. `scripts/vps/siem_backup_operator.py`
is an explicit operator-side CLI for a trusted private kubeconfig/context,
known cluster and Pod UIDs and local client TLS/age material. It captures the
exact reviewed native snapshot, streams repository encryption, authenticates
both age streams, validates the archive and writes the local receipt last.
`scripts/vps/siem_bundle_verify.py` independently rechecks a private encrypted
bundle without extracting plaintext. `scripts/vps/siem_offsite_operator.py` is
an explicit separate immutable publication CLI for an existing authorized
SFTP/S3 configuration, with exact ciphertext download hash and COMPLETE
readback. The live isolated fixture verified one daily index, one successful
shard, exact UUID and a restored synthetic record, with independently
reinitialized security/RBAC; actual rclone local emulation verified the
publication mechanism, not an external production SIEM backup.
The lifecycle is **not** wired into the production `backup.sh`, `restore.sh`,
`archive.py` or SIEM activation. No production evidence is claimed here.

The existing backup archive format is deliberately not extended. `archive.py`
validates only the exact fixed `FILES`/`SHA256SUMS` inventory for formats `1`
and `2`; adding SIEM bundle members to that format would change every
existing backup's required file set and restore path. SIEM uses a separate
bundle, manifest and trusted-operator receipt until a reviewed integration
changes both the backup and restore contracts together.

## What is backed up, what is excluded, what is retained elsewhere

| Item | Treatment | Reason / recovery source |
| --- | --- | --- |
| OpenSearch data indices named exactly `vault-siem-YYYY.MM.DD` | Backed up by native OpenSearch snapshot with an explicit sorted index list | The collector writes only daily normalized schema v1 indices (`Logstash_Format On`, `Logstash_Prefix vault-siem`); template has one shard and zero replicas |
| Snapshot repository state and snapshot identity | Manifest binds repository name/type/location, exact snapshot name, 22-character snapshot UUID, `state=SUCCESS`, exact index set, shard totals/failures, start/completion times | Prevents restoring a partial, wrong or mismatched snapshot |
| `.opendistro_security` / security configuration | **Never snapshotted or restored** | Reinitialize with reviewed `roles.yml` plus validated operator `internal_users.yml` and `roles_mapping.yml` using `securityadmin`; verify users, roles, no demo admin |
| Index template, ISM retention policy, alert monitor definitions | **Not restored from snapshot**; re-applied idempotently from pinned reviewed source and verified by readback | `include_global_state=false`; `index-template.json`, `ism-retention-policy.json`, `alert-monitors.json` and `roles.yml` are the source of truth |
| Alert history, findings, alert state, alerting config indices, ISM state, job-scheduler/system indices | **Explicit exclusions** in the manifest/receipt (`EXCLUSIONS`) | Internal plugin state is tied to the single-node profile, version and security reinitialization; no lossless alert-history promise is made |
| OpenSearch global state | **Excluded** (`include_global_state=false`) | Avoids restoring templates, security, cluster settings or internal metadata over a reinitialized target |
| Operator private material (`ca.key`, `ca.crt`, node/admin keys and certificates, `internal_users.yml`, `roles_mapping.yml`, `credentials.json`) | **Outside** the snapshot repository and SIEM bundle; operator-owned private storage backed up separately with the existing age mechanism | Never put private keys or credentials in a snapshot repository, Kubernetes manifest, logs or this bundle; validate with `siem_material.py` before reuse |
| Fluent Bit offset databases `/var/lib/vault-siem/offsets/*.db` and in-memory buffers | **Not backed up**; documented lossy/replay semantics below | Offsets are tied to host log files/rotation and are not a durable event archive |
| Application databases, media, configuration and existing backup sets | Unchanged existing backup lifecycle (`backup.sh`/`restore.sh`/`archive.py`) | SIEM snapshot does not replace existing backups; its bundle is separate |

The daily index pattern is strict: exact `vault-siem-YYYY.MM.DD`, valid
calendar date, no wildcard, no duplicate, sorted, non-empty, and at most
`MAX_INDICES = 40` entries (the retention policy deletes after 30 days; the
margin is bounded). A snapshot with zero indices fails closed. Any system,
hidden, security, alerting, ISM or other index fails schema validation even
if it starts with `vault-siem`-like text.

## Collector buffer, offset and backpressure semantics

The collector is not a lossless archive and this lifecycle does not claim
one. The reviewed configuration has:

- independent per-namespace tail/stat inputs with `storage.type memory`,
  `Mem_Buf_Limit` 3 MB or 5 MB per input, and emitter memory limits of 5 MB;
  raw chunks are not persisted to disk;
- `Read_from_Head On` for tail inputs and `Read_From_Tail Off` for the host
  systemd input. Each input has a host-path offset database under
  `/var/lib/vault-siem/offsets/` (`DirectoryOrCreate`), which survives a
  collector restart on the same host but is not part of the OpenSearch
  snapshot, offsite bundle or operator material backup;
- the output has `Retry_Limit False`, so it retries in memory indefinitely.
  When memory buffers fill, Fluent Bit applies backpressure and pauses the
  inputs. If host log files rotate or are deleted while the collector is
  paused or during a long OpenSearch outage, those lines can be lost;
- no durable disk buffer or journal replay queue exists. Snapshot backup
  covers only records already indexed in OpenSearch at snapshot time.
  Records in collector memory, in retry queues, written before a snapshot but
  not yet indexed, or written after the snapshot are not in the backup.

On a fresh restore host the offset databases are absent. Tail inputs can
re-read currently present host files from the head and the systemd input
does not start from the tail, so duplicate re-ingestion and gaps after log
rotation are both possible. Offsets are deliberately not restored from the
snapshot bundle because restoring stale offsets onto a new host can skip
available lines or point at unrelated files. Alert monitors have no
external notification actions; alert evaluation is an every-minute check of
a relative five-minute window, not an immediate streaming alert. None of
this provides exactly-once delivery or recovery of logs lost before they
reached OpenSearch.

## Backup plan (bounded, for later reviewed implementation)

Constants and strict validation live in `scripts/vps/siem_backup_receipt.py`.
The implementation must not add a ServiceAccount permission, OpenSearch
service, public/host port, Ingress, privileged Pod or host namespace. Use
the existing `opensearch` ClusterIP Service/port `9200` only through the
existing reviewed operator workflow (for example an ephemeral verified
port-forward with the operator admin client certificate and CA/hostname
verification enabled). Never disable TLS or hostname verification, never
put the admin key on the node, and never use the writer credential for
snapshot administration.

1. **Private local repository storage (open design item).** Provision a
   dedicated private directory for the per-backup native `fs` repository
   under the fixed root `/var/backups/vault-chat/siem/<backup_id>/repository`
   with mode `0700`, non-symlink ownership by the operator/OpenSearch
   runtime as reviewed. The explicit CNPG backup siblings add a 10Gi default RWO claim,
   exact mount and reviewed `path.repo`, validated only with `backup=True`.
   The default profile and read-only root filesystem are unchanged. Actual
   storage provisioner, free space, ownership, snapshot and cleanup must be
   exercised before activation; no hostPath or broader RBAC is allowed.
2. **Enumerate exact indices.** List `vault-siem-*` candidates, validate each
   against the strict daily pattern and the 40-index bound, sort them and
   pass the exact comma-separated list. Fail closed if the list is empty,
   contains an unexpected/security/system index, changes during the
   operation, or contains a duplicate. Do not use a wildcard in the snapshot
   request.
3. **Register one per-run repository.** Register only the reviewed `fs`
   repository type with the exact derived name
   `vault-siem-repo-<backup_id-lowercase>` and location
   `/var/backups/vault-chat/siem/<backup_id>/repository`. The backup ID is a
   strict UTC stamp `YYYYMMDDTHHMMSSZ`; the repository directory is fresh so
   the bundle contains no unrelated older snapshots. Read back the
   repository settings and reject any type/name/location mismatch.
4. **Take one native snapshot.** Request snapshot name
   `vault-siem-<backup_id-lowercase>` with `include_global_state: false`,
   the exact enumerated index list, `ignore_unavailable: false` and no
   partial success. Wait for completion and read the snapshot status and
   metadata. Require `state=SUCCESS`, an OpenSearch 22-character base64url
   UUID, the exact requested index list, `shards.total` equal to the index
   count (one primary shard each), `shards.successful=total`,
   `shards.failed=0`, an empty `failures` list, and bounded start/completion
   timestamps (within four hours of the backup stamp, duration at most four
   hours). A missing snapshot, non-`SUCCESS` state, failed shard, extra or
   missing index, or wrong UUID rejects the backup.
5. **Build the manifests and encrypted bundle.** Write the canonical strict
   snapshot manifest (schema below) to private storage. Create a private tar
   stream of only the per-run repository directory and encrypt it as
   `siem-manifest.json.age` and `siem-repository.tar.gz.age` with the
   existing age recipient/streaming mechanism (`encrypted_backup.py` or
   equivalent existing age tooling). No plaintext snapshot repository or
   manifest is left in a world-readable or shared location. Do not add these
   names to `archive.py` format 2 or to `backup.sh`'s fixed checksum set.
   Unregister the repository only after the snapshot is `SUCCESS` and the
   repository copy is complete and verified; do not delete the private
   source until the off-host handoff is verified.
6. **Verify off-host and issue the receipt.** A trusted off-host host with
   the private age identity decrypts the two age objects, verifies the
   canonical manifest digest against the decrypted manifest, checks the
   repository tar has only safe relative regular-file/directory members,
   and verifies the ciphertext SHA-256/size of each artifact. It emits the
   canonical receipt with `build_receipt(...)` bound to the exact manifest
   digest, snapshot identity, exclusions, artifact digests/sizes and a
   bounded verification timestamp. The receipt is a trusted-operator,
   digest-bound attestation, not a stand-alone signature; its authenticity
   depends on trusted receipt generation/transfer and the age-authenticated
   ciphertext. Only sanitized receipt/manifest metadata crosses back to the
   VPS; never copy the age identity or plaintext repository into the
   repository tree.
7. **Encrypted offsite handoff.** Hand off only the exact two encrypted
   artifacts and the receipt using the existing reviewed off-host
   transfer/age mechanisms (future reviewed integration with the existing
   `BACKUP_AGE_RECIPIENT`/`BACKUP_REMOTE`/`rclone.conf` conventions is
   deliberately not added to `backup.sh` here). Keep private local and remote
   permissions restricted (`0700`/`0600`, no symlinks), verify ciphertext
   digests after copy, and retain at least the last verified backup plus a
   second independently verified backup before pruning an older one. Local
   and offsite retention periods are not yet approved; do not auto-delete
   the only verified snapshot.

## Manifest and receipt contract

`siem_backup_receipt.py` is pure: with an explicit `now` it performs no
filesystem, network, subprocess, clock or cluster operation and returns only
sanitized identity fields. It never handles age identities or prints secret
material.

Canonical manifest JSON (UTF-8, sorted keys, no extra whitespace, bounded at
`MAX_MANIFEST_BYTES = 8192`) has exactly:

- `version: 1`, `kind: vault-siem-snapshot-manifest`, strict UTC
  `backup_id`;
- `repository`: exact `name` (`vault-siem-repo-...`), `type: fs`, exact
  derived private `location`;
- `snapshot`: exact `name`, 22-character `uuid`, `state: SUCCESS`,
  `include_global_state: false`, sorted exact `indices` (1..40 strict daily
  names), `shards` with only `total/successful/failed` where
  `total=successful=len(indices)` and `failed=0`, empty `failures`, bounded
  `started_at`/`completed_at` integers;
- `excluded`: the exact ordered `EXCLUSIONS` list.

The canonical receipt (bounded at `MAX_RECEIPT_BYTES = 8192`) binds
`version/kind`, `backup_id`, `verified_at`, `manifest_sha256`, exact copies
of the validated repository/snapshot/exclusions, and `artifacts` mapping
each exact bundle filename (`siem-manifest.json.age`,
`siem-repository.tar.gz.age`) to exact ciphertext `bytes` and lowercase
`sha256`. Each artifact is bounded to 64 GiB and the bundle total to 100 GiB.

`validate_manifest`, `build_receipt`, `verify_receipt` and `hash_artifact`
reject duplicate/non-canonical JSON keys, non-finite numbers, extra/missing
fields, wrong types (including booleans for integers), oversized documents,
wrong kinds/versions, malformed timestamps, stale/future clock bounds,
snapshot failures or failed shards, wrong shard counts, `include_global_state`
true, wildcard/system/security/alerting indices, identity mismatches,
missing/reordered exclusions, artifact digest/size mismatches and bundle
bounds violations. Fresh use requires a recent receipt; historical restore
must pass `allow_historical=True` explicitly, while still rejecting future
or malformed records and every digest/identity mismatch. Missing or invalid
snapshot evidence always fails closed.

Operator-side preflight (run from the repository with trusted receipt storage):

```sh
python3 -m scripts.vps.siem_bundle_verify \
  --directory /private/verified-backup \
  --identity /private/operator.agekey \
  --backup-id YYYYMMDDTHHMMSSZ
```

Use `--historical` only on a deliberate recovery. Files and identity must be
private, regular, owner-controlled, non-linked files. The verifier retains
open descriptors, checks size/digest and detects file changes, requires both
`age` processes to exit successfully and validates a bounded complete gzip/tar
stream: only explicit regular files/directories in the reviewed one-snapshot
repository layout, no links, extensions, traversal, duplicates or hidden
trailing entries. The archive's exact snapshot UUID and index count must
match the receipt. A receipt is trusted operator evidence, not a signature.
The verifier does not extract or restore; staging remains a separate operation.

Explicit operator capture (only after the reviewed backup-enabled profile
and authenticated Pod identity are confirmed):

```sh
python3 -m scripts.vps.siem_backup_operator \
  --kubeconfig /private/kubeconfig --context reviewed-context \
  --cluster-uid EXPECTED-KUBE-SYSTEM-UID --pod-uid EXPECTED-OPENSEARCH-POD-UID \
  --tls-ca /private/ca.crt --tls-cert /private/admin.crt --tls-key /private/admin.key \
  --directory /private/siem-backups --recipient age1... --identity /private/operator.agekey
```

The transport checks the cluster UID, current Pod UID/controller/runtime,
pinned OpenSearch image, dedicated bound PVC and exact `path.repo` config before
and after requests. It uses an ephemeral Pod-bound loopback port-forward with
full TLS verification; operator admin TLS/age material is not copied to the
cluster. A failed/ambiguous snapshot is never marked complete.

Separate offsite publication of a verified local bundle (same existing
operator-approved external root, separate `siem/<backup-id>` prefix):

```sh
python3 -m scripts.vps.siem_offsite_operator \
  --directory /private/siem-backups/YYYYMMDDTHHMMSSZ \
  --backup-id YYYYMMDDTHHMMSSZ --identity /private/operator.agekey \
  --remote EXISTING-APPROVED-REMOTE:backup-root --config /private/rclone.conf
```

The operator authenticates the complete age bundle before any transfer. The
SFTP/S3 backend is validated using existing backup configuration checks,
source files remain descriptor-bound, and the exact ciphertext/receipt
bytes are downloaded and hashed. The immutable `COMPLETE` record is sent and
read back last, then recorded locally. Retention and cron are intentionally
not enabled by these manual helpers. No new destination is selected.



## Restore and verification plan

Restore only into a fresh, separately reviewed target: never overwrite an
existing SIEM data directory, existing `vault-siem-*` indices, an existing
security index or a live production cluster. Fail closed before changing
anything if the manifest, receipt, artifact digests/sizes, snapshot
identity, timestamps, index set or exclusions are missing or invalid.

1. On a fresh OpenSearch node using the pinned image and reviewed TLS
   settings, initialize the security index with `securityadmin` over HTTPS
   with CA/hostname verification, using reviewed `roles.yml` and validated
   private operator `internal_users.yml`/`roles_mapping.yml`. Verify the
   security index, writer/analyst roles, no demo users and absence of admin
   private keys in the cluster. Never restore `.opendistro_security` or any
   old security/global state.
2. Re-apply from the pinned reviewed source and verify by readback the index
   template, ISM retention policy and alert monitors. These are not taken
   from the snapshot. Monitor definitions are reconciled by stable identity,
   not blindly duplicated.
3. Decrypt the verified bundle into a private `0700` directory, verify the
   manifest digest and safe tar members, and register a read-only/isolated
   `fs` repository pointing at the restored snapshot repository directory.
   Confirm repository type/name/location, list snapshots and require exactly
   the manifest snapshot with matching name/UUID before restore.
4. Restore only the exact manifest index list with
   `include_global_state: false`, no wildcard, no partial/ignore-unavailable
   substitution and no rename. Never select security, alerting, ISM or
   system indices. Wait for completion and reject any accepted/partial
   mismatch.
5. Verify the restored target before activating the collector: exact index
   name set and no extras, shard health on the single node, strict mappings
   and schema fields from the reviewed template, searchable sample records
   for the expected fields/time range, and idempotent readback of template,
   retention policy, alert monitors and RBAC. Record only sanitized
   counts/status evidence; never dump raw logs or credentials. Then start the
   collector with its normal separate Secrets and read-only mounts.

If no valid snapshot/receipt exists, restore is refused: do not silently
start an empty production SIEM or fabricate success. An empty fresh lab may
be started only as an explicitly labeled new empty profile, not as a restore.

## Rollback plan

Rollback is a fresh-target rebuild, not an in-place security-index or
snapshot overwrite. Before activation, retain the previous verified
manifest/receipt/bundle and the exact reviewed configuration/operator
material. To roll back:

1. Keep the current target isolated and do not point the collector at it
   while rebuilding. If needed, capture a separate verified snapshot of
   current indices first; never assume a rollback merges newer data.
2. Provision a fresh target, reinitialize security from validated operator
   material plus reviewed roles, re-apply source configuration, and restore
   only the chosen prior verified exact index snapshot as above.
3. Verify the same mapping/count/RBAC/template/retention/monitor checks, then
   switch the collector. Records written between the chosen snapshot and the
   rollback are lost from the target unless separately exported; collector
   offsets are not restored, so replay/duplication and gaps follow the
   collector semantics above. Record the explicit data-loss window; do not
   promise lossless rollback.

## Explicit unknowns and boundaries before production

- The snapshot repository storage mount and `path.repo` are **explicit opt-in only**
  in the current profile. A reviewed manifest/storage design (including pod
  filesystem access and how the operator copies the private per-run
  repository without privileged Pods, new hostPath exceptions, ServiceAccount
  broadening or new ports) remains required.
- Actual snapshot/repository size, duration, I/O impact, local free-space
  headroom, offsite bandwidth and restore time have not been measured. The
  64 GiB per-artifact/100 GiB bundle bounds are safety limits, not capacity
  planning evidence.
- Restore across OpenSearch versions/repository format versions is not
  promised; use the same pinned `opensearchproject/opensearch:3.10.1` image
  and verify in the lab. Whether the `fs` repository needs a particular
  unregister/copy sequence is a lab check.
- Local vs offsite retention count/duration, snapshot frequency/RPO/RTO,
  retention beyond the 30-day ISM delete window and alert-history compliance
  requirements are not agreed. Alert history/state is excluded from v1; any
  later requirement needs a separate reviewed export path and must still
  never restore the security index or blindly restore alerting config.
- Clock synchronization/NTP between VPS and off-host trusted host must keep
  skew inside the 120-second receipt bound. Receipt trust transfer/authentication,
  age recipient/identity rotation and rclone remote durability/immutability
  are existing operator concerns, not implemented here.
- Collector quiescing during snapshot is not implemented; records in
  flight/retry and host logs rotated during an outage may be absent. Lab
  evidence is needed for actual collection/backpressure/retention behavior,
  restore drill, negative RBAC tests and combined single-VPS capacity before
  collector activation. No production activation or evidence is claimed by
  this source-only change.
