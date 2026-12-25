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
