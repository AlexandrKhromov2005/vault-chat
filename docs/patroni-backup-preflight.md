# Primary-aware Patroni backup/restore preflight (unactivated source only)

`scripts/vps/patroni_backup_preflight.py` is a pure, unactivated planning module
for the four fixed domains from [patroni-four-profile.md](patroni-four-profile.md):
Auth, Chat, Media and Calls. It does not execute `pg_dump`, `pg_restore` or any
SQL, read files, secrets, environment variables or credentials, call the
Kubernetes API, write markers, deploy manifests, use a shell or network, or
change `scripts/vps/backup.sh` or `scripts/vps/cluster.py`. The existing runtime
backup/restore path remains on its standalone static `*-postgres-0` behavior;
nothing opts into this plan yet.

## Trust boundary and inputs

The caller must supply already-parsed, trusted local observations from one fixed
domain namespace:

- **Service**: the exact per-domain selectorless primary `ClusterIP` Service,
  with only TCP `postgresql` `5432 -> 5432`, no selector, no node port, no
  external endpoints and no headless `clusterIP: None`.
- **Endpoints**: core/v1 `Endpoints` (not `EndpointSlice`, which is explicitly
  rejected) naming the same domain Service. There must be exactly one ready
  address, no `notReadyAddresses`, no deletion timestamp, and a `targetRef` of
  kind `Pod` in the same namespace with name and UID. Its address must be an
  RFC1918 IPv4 Pod address matching the Pod's live `status.podIP`/`podIPs`.
- **Pods**: a bounded Pod list in that namespace. Every Pod must be
  `application=patroni`, the exact domain `cluster-name` scope and a valid
  `spilo-role`. Exactly one Pod may be labeled `primary`; it must be Running,
  Ready and not deleting, and its name, UID, IP and namespace must match the one
  Endpoints target. Cross-namespace Pods, duplicate Pod identities, two primary
  labels, a missing primary, stale role/targetRef UID or an unroutable address
  are refused.
- **SQL observation**: a separate narrow observation
  (`database`, `authenticated_role`, `pg_is_in_recovery`, `server_ip`, `server_port`) containing no query,
  password or other credential field. It must confirm the fixed domain database,
  the exact domain owner/backup role (not runtime, admin, replication, rewind,
  `postgres` or another domain's role) and `pg_is_in_recovery=false`.
  Collect `inet_server_addr()` and `inet_server_port()` in the same authenticated TCP SQL session and require the exact verified primary Pod address.

A label, one observation family, or mixed objects from different domains cannot
produce a plan. The module does not obtain or prove authentication itself; it
only consumes the trusted observation supplied by the caller.

## Returned plan and repeated check

`build_backup_plan`, `build_restore_plan` and `build_backup_restore_plan` return
the same immutable, bounded `BackupRestorePlan`: fixed domain namespace,
selectorless primary Service FQDN, verified primary Pod name/UID/IP, port 5432,
owner/backup role and database, allowed operations `pg_dump`/`pg_restore`, and
explicit `recheck_before_and_after` plus `source_only` flags. It is descriptive
planning data, not an executor and not live verification.

`recheck_backup_restore_plan` (and the backup/restore wrappers) repeats every
Kubernetes and SQL observation and requires exact equality with the original
plan. It rejects a different primary Pod, UID, IP, Service, role, database,
recovery state or tampered plan. This is only a detection gate: a caller must
run it before and after the future operation, and must fail closed on any
change. It cannot prevent writes or failure between checks.

## Pending work and limitations

This change is deliberately source-only and does not claim to provide a safe
live backup:

- **Cross-domain atomic freeze is pending.** The four clusters are independent;
  no consistent multi-domain freeze or snapshot point exists here, and a
  per-domain preflight/dump does not make four dumps mutually consistent.
- **Failover handling is pending.** Repeated checks can reject a changed leader
  after a failover, but no Patroni REST/cluster watcher, quorum assertion,
  retry/abort orchestration or split-brain handling is implemented.
- **Backup authentication is pending.** No Secret lookup, password/credential
  flow, `pg_hba`, TLS or role-provisioning verification is performed; the SQL
  observation is trusted input, not authentication proof.
- **Restore and rollback are pending.** There is no restore execution, schema
  or ownership verification, old-volume preservation, application cutover,
  rollback or acceptance drill for these four clusters.
- **EndpointSlices are unsupported.** Only core/v1 `Endpoints` with validated
  Pod `targetRef` identity is accepted.
- **Future caller checks are required.** A future opt-in executor must obtain
  fresh observations through trusted local API/SQL access, validate the fixed
  domain mapping, and enforce the before/after check. Until that executor and
  its acceptance scenarios exist, the current backup path remains unchanged.

Focused synthetic tests are in
[tests/ops/test_patroni_backup_preflight.py](../tests/ops/test_patroni_backup_preflight.py).
