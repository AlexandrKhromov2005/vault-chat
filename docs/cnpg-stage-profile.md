# CloudNativePG — staged four-domain profile

The CNPG profile is an explicit opt-in foundation; it is **not the current
production deployment**. See #396. It does not activate a controller or mutate
an existing database. The intended first rollout leaves NATS standalone and
SIEM unactivated; those have separate acceptance and migration plans. The
existing standalone and Patroni paths are retained for controlled migration and
recovery. Never start the old databases with stale state after new writes.

## Design

* Auth, Chat, Media and Calls each own one separate CNPG namespace, cluster,
  database, owner/runtime identities, CA and three persistent volumes. The
  actual primary is addressed via its operator-managed `-rw` Service. There is
  one required synchronous acknowledgement and quorum-based failover. A
  single physical VPS remains a common failure domain; this profile does not
  protect against loss of that VPS or storage.
* `cnpg_four_profile.py` renders the exact four digest-pinned PostgreSQL 16.x
  Cluster resources. `cnpg_network_profile.py` provides additive narrow
  NetworkPolicies; unrelated existing allow rules cannot be overridden by
  these objects. The runtime/migration paths use domain-scoped credentials,
  `sslmode=verify-full` and an explicit public CA mount. The Calls client
  implements required TLS and certificate/hostname verification with epgsql;
  the standalone `sslmode=disable` path remains only for current legacy
  configuration, not the CNPG profile.
* `cnpg_metrics.py` and the explicit `cnpg=True` monitoring renderer discover
  all members using headless DNS Services, without granting Prometheus a
  Kubernetes API token. Native metrics use HTTPS, verified per-domain CA and
  server name, bounded scrapes and metric/label allowlists. The CNPG profile
  must not be used together with the Patroni monitoring profile. Custom
  connections metrics are aggregated by the fixed database, not username or
  application name. Legacy exporter jobs/TCP probe alerts are not used in
  this opt-in profile. Topology alerts are not proof of node-level HA.
* `cnpg_backup_preflight.py` verifies the actual primary by correlating
  Service UID/selector, owned EndpointSlice, Pod UID/readiness/address and
  independent SQL evidence of role, database, primary state and TLS.
  `cnpg_backup_client.py` renders a bounded, non-root, domain-scoped client
  with no API token, explicit verified TLS, and safe argument vectors. A
  fresh empty destination is required for transactional restore. No private
  CA key or credential is passed into these renderers.

## Verified in isolated synthetic K3s labs

The provider comparison used identical PostgreSQL 16.15 workloads in four
three-member clusters and 8,000 acknowledged SQL updates per provider;
CNPG's median cgroup working set was 620.22 MiB versus Patroni 1379.52 MiB
(55.0% lower). It was not a full application load test. CPU did not decrease
in that experiment. The exact patched PostgreSQL 16.16 source profile was
then checked with actual strict replication, encrypted connections, denied
plaintext/wrong CA, domain network REJECT counters and no runtime DDL. Each
of four primary loss tests on the benchmark profile preserved acknowledged
rows; failover took 8.28–8.96 seconds in that fixture. Unsafe two-member
loss did not promote a stale survivor; without synchronous standbys the
write did not acknowledge. The old application is not implicitly migrated
by these tests.

Actual candidate Calls code on the isolated existing OTP/epgsql runtime
passed correct CA, wrong CA, wrong hostname, rejection of a PostgreSQL
SSLRequest refusal, and the preprovisioned migration. Prometheus gathered all
12 native PostgreSQL targets over HTTPS; promtool and live topology/metrics
queries passed. These results do not authorize deployment without the gates
below.

## Release gates

Before any activation: verify exact controller and PostgreSQL images, current
source tree and full CI. Measure the separate CNPG profile with actual app
and monitoring on the intended single VPS resource profile, including migration
headroom and representative traffic. Install the controller and four fresh
clusters; copy only public CA certificates and exact owned Secrets through a
verified lifecycle. Authenticate a fresh encrypted backup and rehearse all
four actual database transfers, compare rows/sequence state, keep original PVCs,
apply reviewed runtime permissions and migrations, verify application operation,
monitoring and alerts, and test restore and rollback. Persist the active profile
so normal backup/update/restore operations cannot fall back to stale singleton
resources. After new acknowledged writes, rollback requires verified reverse
transfer rather than simply starting old PVCs. No production switch should
occur if any gate fails or the resource budget cannot safely support it.

## Explicit activation and recovery interface

These commands are deliberately not the ordinary `up` route. They require a
fresh full integration acceptance on the exact source revision and single-VPS
resource profile before production use.

1. Prepare and independently verify the exact source and six application
   images. Build with the recorded source-revision label; import without
   overwriting an existing tag. Verify the official CNPG operator artifact
   and reviewed PostgreSQL/manager digests. Do not fetch an unpinned operator.
2. Run a fresh full encrypted backup. On the trusted off-host computer
   verify all ciphertext and six age streams, without writing plaintext, using
   the existing identity file. For example (paths are placeholders):

   ```sh
   umask 077
   python3 -m scripts.vps.cnpg_backup_receipt /private/backup/20261225T190000Z /private/age-identity > /private/receipt.json
   ```

   Transfer only the sanitized receipt (not the age private key) to the VPS.
   The backup directory must still match its exact SHA256 manifest, and both
   the backup and authentication receipt must be fresh. The root-owned VPS
   command, under the exclusive existing operation lock, is:

   ```sh
   scripts/vps.sh cluster activate-cnpg \
     --operator-artifact /private/verified-cnpg-1.31.0.yaml \
     --backup-dir /var/backups/vault-chat/20261225T190000Z \
     --backup-receipt /private/receipt.json \
     --image-tag VERIFIED_IMAGE_TAG --revision VERIFIED_40_HEX_SOURCE_REVISION
   ```

   The operator and fresh four-domain clusters are staged while the old app
   is serving. The application and edge are frozen for exact encrypted
   logical transfer, all twelve members are compared, and old singleton
   StatefulSets are stopped with their PVCs retained. The durable CNPG active
   marker is published before selecting the new application images or
   accepting any new authoritative writes. A verified pre-marker recovery can
   bring the old workloads back; after the marker (or an ambiguous marker
   write), there is no automatic rollback. The pending transition journal
   blocks ordinary startup or the old Compose path. Inspect the retained
   data and explicitly recover forward; never simply start stale databases.
3. For disaster recovery of an active CNPG backup, authenticate using the off-host receipt command
   with `--recovery` (historical backups allowed), then decrypt using the trusted
   off-host procedure into a private directory. Transfer the resulting receipt
   and its exact plaintext hashes with the private backup copy. Transfer
   the authenticated format-1 directory only to a completely fresh recovery
   host using a protected transfer. Keep the age identity off the VPS and
   protect all plaintext during recovery. Use the exact archived tagged
   images, accepted source revision and official operator artifact:

   ```sh
   scripts/vps.sh cluster restore-cnpg /private/authenticated-backup/20261225T190000Z \
     --operator-artifact /private/verified-cnpg-1.31.0.yaml \
     --backup-receipt /private/receipt.json \
     --revision VERIFIED_40_HEX_SOURCE_REVISION
   ```

   This route requires no old markers, application namespaces, workload or
   retained storage. It restores four fresh clusters using transactional
   primary-aware restore, verifies replica fingerprints and media object
   checksums, and only then records the active K3s/CNPG markers. The normal
   legacy restore route refuses an active CNPG archive. Interrupted recovery
   stays fail-closed; do not retry into a partially restored target or remove
   its data automatically.

For a relocation to a different public IPv4 address, use the same authenticated
backup and receipt and add `--relocate-ip NEW_PUBLIC_IPV4 --certificate-dir
/private/new-public-certificate`. The latter directory must be root-owned 0700,
with root-owned regular 0600 copies of `fullchain.pem` and `privkey.pem`.
The actual target must own the new address. The recovery validates the IP SAN,
key match, expiry and public CA chain before creating its pending journal.
It replaces only the archived public IP and those two public TLS files during
extraction; all other archived secrets and the original backup/receipt remain
unchanged. A genuinely Docker-free K3s host is supported; an absent Docker
client with retained data, sockets or unit state is refused.

This is not a live synchronization or a traffic cutover. Fence source writes
and drain durable deliveries before the final authenticated backup. Keep the
old host fenced while the new host accepts authoritative writes, and do not
automatically roll back to stale data. Verify the new endpoint, client settings,
external ingress and certificate renewal before directing users to it.

The source-level commands and component tests alone are **not** evidence of
production rollout. The exact complete fresh-host recovery and activation,
post-restore application smoke/monitoring, full load and recovery gates
must be accepted before operational use. NATS HA and SIEM activation remain
separate. No federation or E2EE activation is implied.

### Native K3s preview image artifact

If the recovered configuration opts into the preview workers, a Docker-free
host must receive the exact OCI preview archive from the trusted source, along
with an independently verified image identity. Before migration, validate the
source using the existing Docker/containerd/CRI image check and preserve its
`PreviewImage` tag, reference, containerd_ref, docker_id, manifest_digest and
config_digest fields as JSON. Keep that pin alongside the matching OCI archive
in the protected off-host deployment artifacts. Install it at
`/etc/vault-chat/native-preview-image.json` (root:root, 0600; directory
root:root, 0700), then import the exact archived image into k3s containerd.
Never regenerate this pin from an unverified destination image or substitute
an image from a registry. On a demonstrably Docker-free host, recovery,
startup and subsequent readiness checks verify the pinned index/manifest
chain and exact CRI image ID; an absent, mismatched or unsafe pin fails
closed. On existing Docker hosts the prior independent Docker verification
remains unchanged.
