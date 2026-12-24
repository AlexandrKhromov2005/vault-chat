# k3s private monitoring planning and connectivity slice

This document describes the private k3s monitoring target layout rendered by
`scripts/monitoring/k3s.py` and the application-side connectivity slice in
`deployments/k8s/vps/app`. The renderer remains a pure zero-I/O primitive over
validated `config.settings()` values and `PUBLIC_IP`: it reads no credentials
and writes no files. The manifest slice adds only private metrics Services,
application listener environment and ingress-only NetworkPolicies. It adds no
monitoring workload, performs no deployment, changes no cutover path and keeps
the `.env.monitoring` migration guard.

## Proposed private service DNS names

All Services are in namespace `vault-chat` and stay cluster-private. The four
ordinary metrics Services in the base app slice are `ClusterIP`; the Gateway
metrics Service is headless (`clusterIP: None`) so Prometheus DNS SD discovers
every ready replica. The optional push overlay adds the private `nats-metrics`
`ClusterIP` Service and its ingress-only NetworkPolicy. The original RPC
Services and the Gateway Service (including its existing edge port handling)
are unchanged.

| Purpose | Service DNS suffix `.vault-chat.svc.cluster.local` | Port | Selector / Prometheus job or probe |
|---|---|---:|---|
| Auth metrics | `auth-metrics` | 9100 | `app=auth`, job `auth`, label `service="auth"` |
| Chat metrics | `chat-metrics` | 9100 | `app=chat`, job `chat`, label `service="chat"` |
| Media metrics | `media-metrics` | 9100 | `app=media`, job `media`, label `service="media"` |
| Calls metrics | `calls-metrics` | 50056 | `app=calls`, job `calls`, label `service="calls"` |
| Gateway metrics | `gateway-metrics` (headless Service) | 9100 | `app=gateway`, job `gateway`, DNS SD type A, label `service="gateway"` |
| NATS metrics (optional push) | `nats-metrics` | 7777 | `app=nats`, job `nats`, DNS SD type A, label `service="nats"` |
| MinIO readiness | `minio` | 9000 | `storage-ready`, `/minio/health/ready`, module `http_ready` |
| MinIO native metrics (optional authenticated scrape) | `minio` (existing Service) | 9000 | static scrape `/minio/v2/metrics/cluster`, job `minio`, bearer `authorization.credentials_file`, projected Secret directory `/run/secrets/minio-metrics`, no new egress/ingress |
| PostgreSQL native metrics | `auth-postgres-metrics`, `chat-postgres-metrics`, `media-postgres-metrics`, `calls-postgres-metrics` | 9187 | one static scrape per domain, job `postgres-<domain>`; private ClusterIP, monitoring-only NetworkPolicy |
| Redis data probe | `redis` | 6379 | `data-tcp` |
| Auth Postgres probe | `auth-postgres` | 5432 | `data-tcp` |
| Chat Postgres probe | `chat-postgres` | 5432 | `data-tcp` |
| Media Postgres probe | `media-postgres` | 5432 | `data-tcp` |
| Calls Postgres probe | `calls-postgres` | 5432 | `data-tcp` |

The Gateway headless Service must return per-pod A records for at least three
ready Gateway replicas; Prometheus DNS SD then discovers each replica. Existing
Prometheus job names and `service` labels are retained, as are the loopback
scrape/blackbox targets on the configured intra-pod ports, the gateway-ready
probe against `https://PUBLIC_IP/ready`, the Alertmanager webhook receiver URL
on `ALERT_JOURNAL_PORT`, and the Grafana Prometheus/Alertmanager datasource URLs
on their configured loopback ports. The generated `vault-chat-probe-presence`
group is meant to be appended next to `deployments/monitoring/alerts.yml`;
existing alert rules and dashboards (including `node_load15` dashboard queries)
must remain unchanged.

`profile-cache` is not added to the renderer probes or policies. `nats` exists
only in the optional push overlay; the renderer therefore uses DNS SD for job
`nats`, keeps only its exact server-aggregate metric families and
`__name__/job/instance/service/value` labels, and the monitoring egress policy
allows only `app=nats` TCP `7777`. The push manifest provides the private
`nats-metrics` Service, the pinned `nats-exporter` sidecar and an ingress-only
NetworkPolicy from `vault-chat-monitoring`/`app=monitoring`. When push is
disabled, DNS SD discovers zero targets and there is no `up{job="nats"}`
series, so NATS absence produces no false alert; no static target or probe
job is added for it.

## Application listeners and connectivity

All application listeners bind only inside the Pod and are reached through the
dedicated Services above:

- Go services: `AUTH_METRICS_ADDR=:9100`, `CHAT_METRICS_ADDR=:9100`,
  `MEDIA_METRICS_ADDR=:9100`, `GATEWAY_METRICS_ADDR=:9100`.
- Calls: `CALLS_PRODUCTION=true` enables metrics by default and
  `CALLS_MONITOR_ENABLED=true` runs the periodic monitor; the overlay also sets
  `CALLS_METRICS_ENABLED=true` explicitly. Calls parses `CALLS_METRICS_ADDR` as
  an IP literal, so it sets `CALLS_METRICS_ADDR=0.0.0.0:50056`; a hostname or
  empty host is rejected.

`deployments/k8s/vps/app/metrics-policies.yaml` keeps access narrow:

- Every policy is ingress-only and covers one destination Pod selector. There
  are no `egress` rules in these application policies because of the k3s
  direction bug; the split existing `default-deny`/`default-egress` policies
  remain untouched.
- Metrics ingress to `app=auth|chat|media|gateway` on port `9100` and
  `app=calls` on `50056` comes only from a Pod with label `app=monitoring` in
  namespace `vault-chat-monitoring` (`namespaceSelector` label
  `kubernetes.io/metadata.name`). No application peer can reach another
  application's metrics port through these policies.
- Probe ingress to `minio` on `9000` and to `redis`/`auth-postgres`/
  `chat-postgres`/`media-postgres`/`calls-postgres` on their exact ports comes
  only from that same namespace and Pod label. In the optional push overlay,
  `nats-metrics` TCP `7777` uses the same `vault-chat-monitoring`/`app=monitoring`
  identity and the `nats-metrics` Service remains a private `ClusterIP`.
- No metric port is exposed with a node-level port, Ingress, load balancer, or
  host filesystem/network setting. The existing RPC Services and Gateway ports
  are unchanged.

## Future monitoring Pod

The future `vault-chat-monitoring` namespace is planned for an ordinary Pod
(not a host-network workload) with label `app=monitoring`. Prometheus,
Alertmanager, Grafana and blackbox are co-located in that Pod, so the rendered
loopback addresses (`127.0.0.1` for local jobs, Alertmanager webhook,
datasources and the blackbox `/probe` endpoint) remain intra-Pod loopback
traffic. The separate pure renderer `scripts/monitoring/k3s_workloads.py`
renders the planned six-container workload JSON List; see
[monitoring k3s workloads](monitoring-k3s-workloads.md). Its output is not
applied or wired into cutover, and no monitoring workload or namespace manifest
is committed here; the policies only establish the identity expected from that
future Pod.

## Required actual verification before deployment

1. Add the future monitor Pod and its own namespace policies in a separate
   deployment change. Verify its Pod identity (`vault-chat-monitoring`,
   `app=monitoring`), that it reaches each metrics Service port `9100`/`50056`
   and each MinIO/TCP probe port `9000`/`6379`/`5432`, and that other Pods and
   namespaces cannot reach those ports. Confirm no extra exposure exists.
2. Verify `.svc.cluster.local` names resolve and are reachable from that
   ordinary Pod; do not assume host-network monitoring can resolve cluster DNS
   or use host loopback. Confirm DNS SD discovers at least three Gateway pod
   targets and that targets follow replica rollouts.
3. Render the plan with the real validated settings and verify `up == 1` for
   all metrics/local jobs and `probe_success == 1` for gateway-ready, MinIO,
   Redis, Auth/Chat/Media/Calls Postgres probes; with push enabled verify
   `up{job="nats"} == 1` and the positive NATS health series; with push absent
   verify DNS SD yields zero `nats` targets and no `NATSMetricsUnavailable` or
   `NATSHealthUnhealthy` alert fires. Verify presence alerts carry
   unique `{severity, job, instance}` labels and fire when a target disappears.
4. Verify existing rules and dashboards (including `node_load15`) are intact,
   Alertmanager webhook delivery still reaches the configured loopback URL,
   and Grafana datasources still reach loopback Prometheus/Alertmanager. Confirm
   no legacy Docker `172.31.240.*` targets remain in the rendered config.
5. Keep the `.env.monitoring` guard and do not perform migration/cutover until
   a verified monitoring transition exists.

These checks are required because this slice supplies manifest connectivity
and a pure renderer only; it does not prove cluster networking, NetworkPolicy
behavior in a running namespace, monitoring workload creation, alert delivery,
or deployment state.
