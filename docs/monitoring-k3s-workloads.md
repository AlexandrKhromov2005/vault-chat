# k3s monitoring workload renderer

`scripts/monitoring/k3s_workloads.py` is a pure renderer for the planned
monitoring workload.  It is deliberately separate from
`scripts/vps/cluster.py`, the monitoring migration guard and the cutover path.
It reads no files, environment variables or secret files, performs no network
access, writes no files, logs nothing and deploys nothing.

## Inputs and output

`render(settings, public_ip, config_texts, secret_refs)` returns a Kubernetes
JSON `List`.  The settings are the loopback port values validated by
`config.settings()`/`k3s.py`: `PROMETHEUS_PORT`, `ALERTMANAGER_PORT`,
`GRAFANA_PORT`, `NODE_EXPORTER_PORT`, `BLACKBOX_PORT` and
`ALERT_JOURNAL_PORT`.  They must be distinct integers from 1024 through 65535.
`public_ip` is a validated IPv4 address.

`config_texts` is an in-memory mapping of the static monitoring files:

- `alerts.yml`, `blackbox.yml`, `consoles/{index,operations,realtime,services}.html`,
  `user/dashboards.{css,js}`,
- `grafana/provisioning/dashboards/default.yml` and the four
  `grafana/dashboards/*.json` files, and
- `alerts.py` from `scripts/monitoring/alerts.py`.

The renderer appends the unique K3s-only `vault-chat-probe-presence` alert
group to the supplied alerts text.  That group extends the probe-presence
rules with three HAProxy rules scoped to `job="node"`, all `for: 2m` and with
distinct labels (`job=node`, `service=haproxy` and a per-condition label):

- `HAProxyMetricsUnavailable`: `haproxy_scrape_success == 0` or absent;
- `HAProxyMetricsStale`: `time() - haproxy_scrape_timestamp_seconds > 180` or
  absent;
- `HAProxyGatewaySlotsUnavailable`: `sum(haproxy_server_status{proxy="gateways",state="UP"}) == 0`
  while `haproxy_scrape_success == 1`.

It also appends two K3s-only NATS rules for the optional push overlay, both
`for: 2m` with distinct `job=nats`, `service=nats` and per-condition labels:

- `NATSMetricsUnavailable`: `up{job="nats"} == 0`;
- `NATSHealthUnhealthy`: `up{job="nats"} == 1 unless on(instance) (gnatsd_healthz_js_enabled_only_status_value{job="nats",value="ok"} == 1)`.

It also appends K3s-only MinIO scrape/health rule, `for: 2m` with distinct
`job=minio`, `service=minio` and condition labels:

- `MinIOMetricsUnavailable`: `up{job="minio"} == 0` or absent, or
  `minio_cluster_health_status{job="minio"}` is not `1` or absent.

NATS uses DNS SD, so when the optional push overlay (and therefore
`nats-metrics`) is absent there are zero targets and no `up{job="nats"}`
series.  Both NATS rules stay silent for that absence; if a target exists it
alerts when `up` is zero, when the positive health series is not `ok`, or when
that health series is missing while `up == 1`.

These rules are rendered only by `k3s_workloads.py`; they are not added to the
shared `deployments/monitoring/alerts.yml` Compose rules.  The renderer
generates Prometheus, Alertmanager and Grafana datasource configuration using
the same loopback targets, labels, jobs and dashboards as `k3s.py`, and embeds
all supplied console, user-asset, dashboard and receiver text unchanged.
The shared Services dashboard includes three K3s-only native HAProxy panels
(current sessions, UP slot count and connection-error rate, all `job="node"`),
four NATS aggregate panels (connections, in/out message rates, memory and
JetStream total messages/consumers, all `job="nats"`), PostgreSQL domain
panels, and three MinIO aggregate panels (capacity, drives/nodes and cluster
health, all `job="minio"`).  NATS is optional: the DNS SD job is absent without
the push overlay, so its panels may show no data there; Compose also does not
collect the native HAProxy textfile metrics or K3s MinIO metrics, so those
panels may show no data there.  No data is not zero load.
ConfigMap keys are flat safe names; volume items map
them to the original filenames.
Grafana plugin preinstall and automatic update are disabled to retain the signed
bundled datasource on the read-only filesystem.
Existing `node_load15` dashboard/console content and existing
alert labels are therefore preserved.

`secret_refs` contains a Grafana Kubernetes Secret key reference, for example:

```python
{
    'grafana': {'name': 'vault-monitoring-secrets', 'key': 'grafana_admin_password'},
}
```

An optional `telegram` entry may contain a bot token Secret reference and a
validated integer `chat_id`.  Both parts are required together; a partial
Telegram configuration is rejected rather than dropped.  The bot token is
mounted only in the Alertmanager container, and the Grafana password key only
in the Grafana container.  Secret values are never accepted or rendered.
The fixed separate MinIO token Secret `vault-minio-metrics-token` (key
`token`) is projected as the entire directory `/run/secrets/minio-metrics`
read-only into Prometheus only; no `subPath` is used, and root/application S3
credentials are never referenced.

## Planned resources and invariants

- One dedicated, administrator-controlled namespace `vault-chat-monitoring`.
  Pod Security admission enforces privileged (required by the node-exporter
  read-only hostPath exception); audit and warn remain restricted. All workload
  container security settings below remain mandatory. No untrusted workloads.
- One `Deployment` named `vault-monitoring`: `replicas: 1`, strategy
  `Recreate`, Pod label `app=monitoring`, with six sidecar containers in the
  same Pod: Prometheus, Alertmanager, Grafana, node-exporter, blackbox-exporter
  and the loopback `alerts.py` receiver.  Images are the exact pinned images
  from `deployments/docker-compose.monitoring.yml`; the receiver uses
  `python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e`.
- Every listener is bound to `127.0.0.1` on its validated port.  There is no
  Service, host network, host port, NodePort, Ingress, external IP, privileged
  mode, host PID or automounted service-account token.  Operators will later
  use local-only `kubectl port-forward`; no TCP/HTTP health probes against Pod
  IPs are rendered.
- Every container sets `runAsNonRoot: true` with an explicit compatible UID
  and GID (Grafana `472:472`, the other five `65534:65534`), drops all Linux
  capabilities, disables privilege escalation, uses a read-only root
  filesystem and sets `seccompProfile: RuntimeDefault`.
- CPU and memory requests and limits are present for every container.  Memory
  limits do not exceed the Compose limits: Prometheus 256Mi, Alertmanager 96Mi,
  Grafana 384Mi, node-exporter 64Mi, blackbox 64Mi and alert receiver 32Mi.
- Prometheus TSDB, Grafana state and Alertmanager state use three separate
  `ReadWriteOnce` PVCs with `storageClassName: vault-retain`.  They do not
  reference or overwrite old Docker volumes.  Prometheus retains the existing
  `3d` and `512MB` bounds.  The only `emptyDir` is Grafana's `/tmp`.
- Only ConfigMaps, Secret references, PVCs, the Grafana `/tmp` emptyDir and the
  node-exporter hostPath exception are mounted inside the Pod.

## Node-exporter hostPath exception

Node-exporter is the only container allowed to read host paths.  Its Pod
volumes mount the host root filesystem, `/proc`, `/sys` and
`/var/lib/vault-chat/metrics` as read-only `hostPath` volumes of type
`Directory` (not `DirectoryOrCreate`), so a missing metrics directory fails
closed.  Each mount sets `recursiveReadOnly: Enabled` and
`mountPropagation: None`; there are no writable nested mounts.  The container
runs with the explicit non-root identity `65534:65534`.  It does not use
`hostNetwork` or `hostPID`.  Host support must provide readable `/proc`, `/sys`
and root filesystem views plus an existing readable
`/var/lib/vault-chat/metrics` directory; no other container receives these
source paths.

## Network policies

Two distinct one-direction policies avoid the known k3s both-direction policy
defect:

- `default-deny-ingress` applies `Ingress` only to every Pod in
  `vault-chat-monitoring`.
- `monitoring-egress` applies `Egress` only to `app=monitoring`.  It allows
  exact TCP ports to exact Pod labels in namespace `vault-chat`: Auth, Chat,
  Media and Gateway metrics `9100`, Calls metrics `50056`, optional NATS
  metrics `7777`, MinIO `9000`, Redis `6379`, and Auth/Chat/Media/Calls
  Postgres `5432`.  It also allows CoreDNS
  (`kube-system`, `k8s-app=kube-dns`) UDP/TCP 53 and the single public IPv4
  `/32` on TCP 443 for the Gateway readiness probe.  No other application or
  namespace is allowed, and no `0.0.0.0/0` rule is rendered.  The NATS
  metrics Service and its ingress-only policy exist only in the optional
  push overlay; when it is absent DNS SD for job `nats` yields zero targets
  and no false NATS alert.  MinIO native metrics reuse the existing MinIO
  `9000` egress/readiness allowance; the MinIO scrape adds no static egress or
  ingress rule.

Telegram notifications are optional.  Supplying validated Telegram receiver
metadata without explicit verified restricted egress fails closed: rendering
raises instead of silently dropping the receiver or granting broad internet
access.  The only current safe state is default-deny egress for Telegram; an
explicit list of public IPv4 `/32` HTTPS CIDRs can be supplied to the renderer
when restricted egress has actually been verified.

## Trust boundary, failure behavior and acceptance

The renderer is a pure data transformation.  Its output is not a deployment:
the `.env.monitoring` migration guard remains in place, no monitoring workload
is applied, and no Prometheus/Grafana/Alertmanager data is migrated.  Missing,
empty, malformed or unknown configuration text, invalid settings, invalid
public IPv4, partial Telegram metadata, invalid secret references and
unverified Telegram egress all raise `ValueError` before any manifest is
returned.  Secret values never enter ConfigMaps, rendered configuration or
logs.

Pure unit coverage lives in `tests/ops/test_k3s_workloads.py`: it checks the
JSON List, loopback listeners, image pins, preserved supplied assets and k3s
render parity, resource budgets, security contexts, scoped secret references,
separate retained PVCs, the sole node-exporter hostPath exception, strict input
validation, the exact split-direction NetworkPolicy matrix (including optional
NATS metrics `7777`), the MinIO projected-directory token mount and the
K3s-only HAProxy, NATS and MinIO alert rules with distinct labels.  Focused
dashboard/render coverage in `tests/ops/test_monitoring.py` checks the three
native HAProxy Services panels, four NATS aggregate Services panels, three
MinIO aggregate Services panels and exact metric names, while
`tests/ops/test_k3s_monitoring.py` checks the optional DNS SD `nats` job,
the authenticated MinIO scrape job and their strict server-aggregate
metric/label allowlists; existing private metrics Services/policies remain
unchanged.  `tests/ops/test_minio_token.py` covers token Secret construction,
the daily refresh marker, bounded suppressed kubectl calls and failure
behavior without token leakage.

Actual deployment verification is still required in a later change: apply only
after a verified monitoring transition exists, confirm policy behavior in the
running namespace, check loopback-only listeners via local port-forward,
verify node-exporter's read-only host view and textfile directory, and confirm
no legacy Docker volumes or public listeners were touched.

### PostgreSQL native metrics (K3s)

Each of the four domain StatefulSets includes a pinned PostgreSQL exporter
sidecar with explicit UID/GID 65534, no capabilities, read-only filesystem,
and a separate `vaultmetrics` login with only `pg_read_all_stats`. The
monitor-specific password for each domain is generated by `scripts/vps.sh init`
without replacing existing credentials and stored in a separate Secret.
The role is reconciled through local owner psql, refuses unexpected role
membership and avoids logging the password on reconciliation errors. No
application or owner credentials are mounted into the sidecar.

Prometheus scrapes private `*-postgres-metrics:9187` Services; only the
monitoring Pod is allowed by NetworkPolicy. Existing TCP readiness probes
on 5432 are unchanged. Scraped series are restricted to `pg_up`, scrape
errors, the native `pg_replication_is_replica` role (0 primary, 1 standby), and aggregate `pg_stat_database` counts for the known domain DB and
`postgres`; no SQL statements, table names or user names are retained. The
Services dashboard shows connections, commit/rollback rates, and primary/standby role by domain. A single primary does not imply a functioning standby; replication lag must be measured on the HA lab.
`PostgresMetricsUnavailable` alerts per domain after two minutes of failed
exporter scrape, absent/down database health, or scrape error. These are
K3s-only rules.

### MinIO native metrics (K3s)

MinIO exposes native `/minio/v2/metrics/cluster` metrics on the existing
private `minio:9000` Service. The pinned MinIO test validated a dedicated user
with the `admin:Prometheus` policy and a standard HS512 JWT
(`iss=prometheus`, `sub=monitor`, `username`, `exp=now+30days`); anonymous
`GET`/`LIST`/`PUT` remain denied. Provisioning owns the dedicated credentials
in `.env.vps` and exposes `monitor_credentials(values)` and
`bearer_token(values, now=...)` through `scripts/vps/minio_metrics.py`.

The K3s runtime reads only the required `.env.vps` values through the existing
safe reader, builds the separate `vault-minio-metrics-token` Secret (key
`token`) in `vault-chat-monitoring` and applies it server-side from stdin with
generic errors only. Prometheus mounts only the projected Secret directory
`/run/secrets/minio-metrics` read-only (no `subPath`) and authenticates through
`authorization.credentials_file`. Root and application S3 credentials are
never mounted in monitoring, and no token enters a ConfigMap. The operations
timer refreshes the token at most once per UTC day only when the exact regular
`.env.cluster` marker (`VAULT_RUNTIME=k3s`), `.env.monitoring` and the
monitoring namespace exist; it uses bounded suppressed `kubectl` calls and an
atomic private `/run` day marker. A failed refresh does not advance the marker
and is retried on the next minute.

Prometheus keeps only the exact server-aggregate allowlist:
`minio_cluster_capacity_usable_free_bytes`,
`minio_cluster_capacity_usable_total_bytes`,
`minio_cluster_drive_online_total`, `minio_cluster_drive_offline_total`,
`minio_cluster_health_status`, `minio_cluster_nodes_online_total`,
`minio_cluster_nodes_offline_total`. Per-bucket, per-object and path metrics
are rejected, and only the stable `__name__`, `job`, `instance` and `service`
labels are retained so panels can aggregate without server-label collisions.
The Services dashboard shows capacity, drives/nodes and cluster health.
`MinIOMetricsUnavailable` alerts after two minutes for a failed/absent scrape
or unhealthy cluster status. These are K3s-only rules; no new static egress or
ingress policy was added because the monitoring egress and MinIO ingress rules
for port `9000` already existed.

### Native TURN metrics (K3s)

Coturn's metrics endpoint is enabled only on the VPS K3s edge and binds
`127.0.0.1:19641`; no public port or Service is added. The existing operational
collector writes only unlabeled aggregate traffic counters (normalized with
`_total` suffixes) and rate-limit bucket gauges into `coturn.prom`. Usernames,
peer IPs, transport labels and per-session metrics are never retained. Idle
traffic samples may be absent until the first allocation; a scrape or parse
failure replaces stale samples with a failure marker. The Services dashboard
shows relay bytes/packets per second and rate-limit bucket occupancy. K3s-only
alerts distinguish failed/missing scrape from stale textfile. The private
19101/19641 ports are preflighted before migration, not opened in firewall.

### Native K3s API metrics

The root operations timer uses the already-installed local K3s client to
read only the API server's `/metrics` endpoint, with a bounded timeout and
response size. Only fixed response classes (including code 0 as unknown),
read-only/mutating inflight counts, and control-plane process memory/CPU
aggregates are retained in `k3s-api.prom`. Other request labels are discarded.
Prometheus receives only the read-only textfile; no kubeconfig, new RBAC
permission or public port is added. A scrape failure replaces old values;
K3s-only alerts detect absence or staleness. The Services dashboard shows
request rates, inflight counts, memory and CPU.
