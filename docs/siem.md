# SIEM deployment and operations

This directory contains the reusable SIEM deployment definitions for the
collector and the OpenSearch destination:

- `fluent-bit.conf` and `normalize.lua`: collector pipeline and protected
  normalization filter.
- `opensearch.yml`: isolated node settings with TLS and security enabled.
- `index-template.json`: strict schema v1 index template for `vault-siem-*`
  (priority 200, one shard, zero replicas, unknown fields rejected).
- `ism-retention-policy.json`: Index State Management policy for `vault-siem-*`
  that deletes indices after 30 days.
- `roles.yml`: least-privilege `vault_siem_writer` and
  `vault_siem_analyst` definitions. It contains no users, passwords or API
  credentials.
- `alert-monitors.json`: two stable query-level monitors, both enabled every
  minute. The warning monitor queries `vault-siem-*` for `WARN` in the last
  five minutes and raises trigger severity `2`; the error monitor queries for
  `ERROR` in the last five minutes and raises trigger severity `1`. Both use a
  zero-size response with `track_total_hits: true`, trigger when the total is
  greater than zero, and have empty notification action lists.
- `deployments/k8s/siem/opensearch.yaml` and its kustomization: optional
  single-node lab Kubernetes workload for OpenSearch (StatefulSet, ClusterIP
  Service, default-deny NetworkPolicy and ConfigMap generated from
  `opensearch.yml`). It is lab-only, not production and not high availability.
- `deployments/k8s/siem-single-vps`: optional bounded single-VPS kustomize
  profile that reuses the existing lab overlay and only applies a strategic
  resource and heap patch to the OpenSearch StatefulSet. It is not included by
  production kustomizations and is not yet final, combined or production ready.
- `scripts/vps/siem_material.py`: manual operator material helper for private
  TLS, hashes and role mapping. It performs no Kubernetes, network,
  installation or activation operations.
- `scripts/vps/siem_staging.py`: pure validation and staged apply-list planner
  for the compact profile, plus separate node TLS, collector CA and writer
  Secret adapters. It is a source-only draft with no executor; see
  [staged compact SIEM profile](siem-staged-compact-profile.md).

## Scope and rollout status

These files are checked-in deployment inputs. This repository does not perform
a production rollout, provision a production OpenSearch instance, generate
production secrets or apply these settings to a live cluster. The acceptance
test under `tests/ops/siem_opensearch_acceptance.py` runs on a disposable
rootless-Docker lab and uses only synthetic identities and runtime-generated
certificates. Operators must review and apply the files to a dedicated
instance. The Kubernetes overlay under `deployments/k8s/siem` is optional and
is not included by any production kustomization; it deploys a single-node lab
workload only, with no production deployment or high-availability guarantee.
The single-VPS overlay and manual material helper also have no installer,
activation command, automatic rollout or production deployment. No SIEM
production state or live workload is changed by checking in these files.

## Dedicated instance and capacity

Use a dedicated OpenSearch instance or dedicated cluster for SIEM storage; do
not share it with unrelated search workloads or reuse development or
production default installations. Size it for the expected ingest rate and
the 30-day retention window: allocate enough memory for the configured heap
plus filesystem cache, enough CPU for indexing and search, and enough disk for
raw normalized indices plus alerting/security metadata. The acceptance lab
uses one node with roughly 2.5 GiB memory and 2 CPUs only to exercise the
configuration; that is not a production capacity plan, and the single-node
template with zero replicas has no high-availability guarantee.

## Private TLS and credentials

Generate a private CA and separate node, admin client and collector trust
material outside the repository. Keep private keys in private directories
with mode `0600`; mount only `ca.crt` into the collector, and never place an
admin client key on the OpenSearch node. Configure `opensearch.yml` with TLS
enabled for both HTTP and transport, hostname verification enabled, and the
exact node/admin distinguished names. Set `DISABLE_INSTALL_DEMO_CONFIG=true`
and keep `plugins.security.allow_default_init_securityindex: false` so demo
users and default credentials are not installed. Do not use default or weak
passwords. Create unique strong credentials for the writer and analyst users
at deployment time, store their bcrypt hashes in the security configuration,
and inject only the collector's credentials at runtime. The usernames
`writer` and `analyst` in the acceptance test are synthetic test identities
and must not be used as production defaults.

## Safe, idempotent installation

1. Start the dedicated OpenSearch node with the reviewed TLS settings from
   `opensearch.yml` and demo configuration installation disabled.
2. Initialize the security index with the admin client certificate using the
   OpenSearch `securityadmin` tool, with hostname and CA verification enabled.
   Load `roles.yml` from this directory together with operator-managed
   `internal_users.yml` and `roles_mapping.yml` that contain the real
   identities and bcrypt password hashes. Recheck the resulting roles before
   continuing.
3. Apply `index-template.json` by named upsert to
   `PUT /_index_template/vault-siem-template`; the stable template name makes
   repeated application idempotent. Verify the fetched template has the
   strict mapping and expected field types.
4. Apply `ism-retention-policy.json` by named upsert to
   `PUT /_plugins/_ism/policies/vault-siem-retention`; the stable policy ID
   makes repeated application idempotent. Read it back and confirm the
   `hot` to `delete` transition and the `vault-siem-*` template pattern.
5. Reconcile the two monitors from `alert-monitors.json` by their stable
   names and trigger IDs. List existing monitors first: update an existing
   monitor by its server-assigned ID with a PUT instead of blindly POSTing a
   second copy, and create only when no matching monitor exists. Verify the
   stored definitions retain the relative five-minute window, severity
   filters, trigger severities `2` and `1`, and empty action arrays. Avoid
   deleting or overwriting unrelated monitors.
6. Deploy the collector with `fluent-bit.conf` and `normalize.lua` mounted
   read-only, with the private CA mounted read-only and the writer credentials
   supplied from a secret. Verify HTTPS connectivity and that only normalized
   records reach `vault-siem-*`.

## Optional Kubernetes single-node lab

The base overlay requires the application and edge namespaces. If the optional
preview workers are already installed, use `deployments/k8s/siem/preview`
instead of the base to grant read-only Pod metadata access in the existing
preview namespace. Neither overlay creates the application preview namespace.

`deployments/k8s/siem` is an opt-in lab overlay for an existing cluster; it is
not referenced by production kustomizations and must not be used for
production deployment or high availability. It adds one `opensearch`
StatefulSet replica in `vault-siem`, a ClusterIP `opensearch` Service exposing
only TLS HTTP port `9200`, a NetworkPolicy that denies ingress and egress by
default and admits only the `vault-siem-collector` Pod selector to port `9200`,
and a ConfigMap generated from `deployments/siem/opensearch.yml`. There is no
NodePort, LoadBalancer, Ingress, host port or transport port `9300` exposure.

The StatefulSet runs as uid/gid/fsGroup `1000` with a read-only root
filesystem, no privilege escalation, all capabilities dropped, `RuntimeDefault`
seccomp and no ServiceAccount token. The configuration and TLS mounts are
read-only. An unprivileged initializer copies the pinned image's default
configuration to a bounded 64Mi ephemeral runtime directory, allowing
OpenSearch to generate its keystore while the reviewed `opensearch.yml` and
TLS child mounts remain read-only. The initializer mounts no credentials.
The optional Performance Analyzer CLI is disabled because it is not used
in this SIEM. Other writable locations are `/tmp`,
`/usr/share/opensearch/logs` and the PVC-backed `/usr/share/opensearch/data`. The node TLS Secret
`vault-siem-opensearch-tls` must contain only `ca.crt`, `node.crt` and
`node.key`. Never place the admin client key or collector password in that
Secret. Demo configuration installation is disabled and no default admin
password is initialized; operator-managed security files are loaded later via
`securityadmin`.

Prerequisites and capacity:

- Use the cluster's default StorageClass. The StatefulSet requests a 10Gi
  ReadWriteOnce PVC for `/usr/share/opensearch/data`; do not reduce it below
  10Gi, and size it for the expected ingest rate, 30-day retention and backups.
- Set `vm.max_map_count` to at least `262144` on each node that can run the Pod.
  Allocate enough CPU for indexing and search, and enough memory for the
  bounded 768Mi JVM heap plus JVM overhead, page cache and the configured 2Gi
  container limit. This single-node lab is a configuration and acceptance
  target, not a production capacity plan.

Staged startup and readiness semantics:

1. Apply the opt-in kustomization only after reviewing the workload, storage
   class and node prerequisites. Wait for the StatefulSet Pod and PVC, then
   inspect startup logs and the readiness state. Do not publish the workload
   outside the cluster.
2. OpenSearch can accept TCP connections on port 9200 before the security index
   is initialized. An open TCP port or unauthenticated request does not prove
   that TLS policy, security initialization, users or roles are ready, and Pod
   readiness by itself is not that proof.
3. Access the API only from trusted ephemeral operator tools through a Pod port
   forward, for example
   `kubectl -n vault-siem port-forward pod/opensearch-0 9200:9200`. Do not
   forward transport port `9300`. Verify the node certificate and hostname
   against the private CA with the admin client certificate, then run the
   OpenSearch `securityadmin` tool over HTTPS REST with CA and hostname
   verification enabled (never disable certificate or hostname verification),
   loading `roles.yml` and operator-managed `internal_users.yml` and
   `roles_mapping.yml`. Use a node certificate whose SAN matches the operator's
   verified endpoint, and keep admin keys outside the cluster and outside the
   repository in private operator storage.
4. Only after `securityadmin` succeeds and authenticated admin verification
   confirms the security index, roles and users should the collector be started
   or rolled out with its separate writer credentials Secret and CA-only
   trust mount. Then apply the index template, retention policy and alert
   monitors as above.

## Optional bounded single-VPS resource overlay

`deployments/k8s/siem-single-vps` is a compact opt-in kustomize overlay on top
of `deployments/k8s/siem` for a single-VPS lab profile. It reuses the same
optional manifests, pinned images, TLS Secret contract, RBAC, default-deny
NetworkPolicy, 30-day retention inputs, ClusterIP-only Service exposure and
10Gi PVC. It does not create another Namespace, publish the Service, weaken
security settings or reduce storage. Its only strategic merge patch changes
the existing OpenSearch container:

- JVM heap: `-Xms384m -Xmx384m`
- requests: `cpu: 200m`, `memory: 768Mi`
- limits: `cpu: "1"`, `memory: 1280Mi`

The earlier lab profile with a 768m heap and the experimental 384m profile were
exercised only on an isolated 2 vCPU / 4 GiB VM alongside the existing
messenger and monitoring workload. In those lab observations the minimum
available memory was 875MiB for the 768m profile and 1264MiB for the 384m
profile, and the experimental profile accepted real new CRI warning ingestion
without OOM or service restart. Those are point-in-time isolated lab results,
not full combined high-availability acceptance, not a capacity guarantee and
not production approval. The bounded profile is optional and not yet final or
production ready. Existing `deployments/k8s/siem` and
`deployments/k8s/siem/preview` paths are unchanged. The single-VPS overlay
does not create the preview namespace or its optional RBAC; any preview
metadata grant needs separate review and the sibling
`deployments/k8s/siem-single-vps-preview` overlay when the existing
`vault-chat-preview` namespace is present. The default compact overlay is
unchanged. Stage ordering and remaining blocked checks are documented in
[staged compact SIEM profile](siem-staged-compact-profile.md); no executor or
production activation is included.

## Manual operator material helper

`scripts/vps/siem_material.py` prepares operator-owned material outside the
repository and never performs live Kubernetes operations, network calls,
installation, activation or automatic rotation. It requires local `openssl`
and `htpasswd`, run by the operator/root on the operator host. For example,
after creating a private parent directory and chosen `PRIVATE_ROOT` path as
mode `0700`, the manual command is:

```sh
python3 scripts/vps/siem_material.py PRIVATE_ROOT
```

The helper generates and validates:

- a private dedicated CA (`CN=vault-siem-ca`) and PKCS8 RSA node/admin keys
  with separate leaf certificates;
- the node certificate `CN=vault-siem-node` with SANs `DNS:localhost`,
  `DNS:opensearch.vault-siem.svc.cluster.local` and `IP:127.0.0.1`, and
  explicit `serverAuth` plus `clientAuth` EKUs;
- the admin client certificate `CN=vault-siem-admin` with no SAN and explicit
  `clientAuth` EKU only, matching `deployments/siem/opensearch.yml`;
- unique random non-default writer and analyst usernames and strong random
  passwords; bcrypt hashes are produced with `htpasswd -nBi -C 12` over stdin,
  never on the command line or in logs;
- private operator `internal_users.yml` and `roles_mapping.yml` matching the
  reviewed `vault_siem_writer` and `vault_siem_analyst` roles, with no demo
  admin user and no raw passwords in YAML;
- a private runtime `credentials.json` containing the raw writer/analyst
  values needed by the operator later; it is never printed or logged.

It validates PEM encoding, CA trust, exact distinguished names, SANs, EKUs,
key pairs and distinct CA/node/admin keys, and the security role mapping. The
root must be a real operator-owned mode `0700` directory with a real parent
that is not group- or world-writable. Every stored file is a non-symlink,
non-hardlink regular file with mode `0600`. Partial, mismatched, symlinked,
hardlinked, extra-entry or insecure sets are rejected without modifying them.
A complete existing set is validated and preserved idempotently; there is no
automatic rotation. Initial creation uses a private temporary staging directory
in the same parent and an atomic rename. The helper never reuses the synthetic
test acceptance helper as production state.

The Python API returns separate Kubernetes secret input mappings without
applying them. `prepare_material(root)` / `secret_mappings(root)` return the
node TLS mapping for `vault-siem-opensearch-tls` with only `ca.crt`, `node.crt`
and `node.key`, and the collector CA mapping for `vault-siem-opensearch-ca`
with only `ca.crt`. They never include the CA signing key, admin key or admin
certificate. The writer credential mapping for
`vault-siem-opensearch-credentials` with only `username` and `password` is
returned only by explicitly calling `writer_credential_mapping(root)` (or
`secret_mappings(root, include_writer=True)`), and never includes analyst
credentials. It is intended to be requested only after the security index is
initialized and verified. `--validate PRIVATE_ROOT` checks an existing set
without changing it.

Required later secure operator install sequence (not automated here):

1. Create and protect the private operator root outside the repository and
   outside cluster Secret YAML. Run the helper locally; do not copy private
   keys or `credentials.json` into the repository, logs or issue trackers.
2. Review and, only when intentionally choosing the optional lab profile,
   apply `deployments/k8s/siem-single-vps` after the prerequisites above. Wait
   for the single Pod and PVC. Create the node TLS Secret from the node mapping
   only (`ca.crt`, `node.crt`, `node.key`); do not put `ca.key`, admin material,
   collector credentials or analyst credentials in that Secret.
3. Access port `9200` only through a trusted ephemeral Pod port-forward, verify
   the node certificate and hostname against the private CA, and run
   `securityadmin` over HTTPS with CA and hostname verification enabled. Load
   the reviewed `deployments/siem/roles.yml` together with the private operator
   `internal_users.yml` and `roles_mapping.yml`. Keep the admin client key in
   private operator storage outside the cluster. Confirm security
   initialization, roles, users and the absence of demo admin users before
   continuing.
4. Only after that verification, explicitly request the writer credential
   mapping, create the separate `vault-siem-opensearch-credentials` Secret with
   only writer `username` and `password`, and create
   `vault-siem-opensearch-ca` with only `ca.crt` for the collector. Start or
   roll the collector only then, with read-only config and CA mounts. Never put
   the CA signing key, admin private key or analyst credentials in collector
   material.
5. Apply and verify the index template, retention policy and alert monitors as
   described above, then verify HTTPS collector connectivity and normalized
   indexing. Keep `ca.key`, admin key/certificate and analyst credentials
   outside the cluster and under operator-only storage.

Limitations: this repository contains no production installer, activation
command, Secret applier, credential rotation or backup workflow for the helper;
the operator must perform the later reviewed steps manually and protect/back up
the private root. The helper does not configure `vm.max_map_count`, storage
class, network routing or OpenSearch itself. The bounded profile is single-node
and has no combined high-availability or production acceptance; the additional
roles/retention/monitor checks remain required as before.

## Operational limitations

The collector buffers normalized records in memory and retries indefinitely,
but it does not provide durable delivery across long outages. If OpenSearch
is unreachable long enough for buffers to fill, Fluent Bit applies
backpressure; if the host logs rotate while the collector is paused or during
a prolonged outage, those log lines can be lost. Monitor collector retry and
drop counters and host log retention rather than assuming the SIEM has a
complete historical copy.

The retention policy deletes indices after 30 days, and the index template
uses zero replicas on a single node. The alert monitors have no external
notification actions, so raised alerts and their state are only available in
OpenSearch alerting APIs or indices until an operator or separate integration
handles them. A monitor scheduled every minute evaluates a five-minute
relative window and is not an immediate streaming alert.
