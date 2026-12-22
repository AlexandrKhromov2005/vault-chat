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

The renderer appends the unique `vault-chat-probe-presence` alert group to the
supplied alerts text, generates Prometheus, Alertmanager and Grafana datasource
configuration using the same loopback targets, labels, jobs and dashboards as
`k3s.py`, and embeds all supplied console, user-asset, dashboard and receiver
text unchanged.  ConfigMap keys are flat safe names; volume items map them to the original filenames.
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
  Media and Gateway metrics `9100`, Calls metrics `50056`, MinIO `9000`, Redis
  `6379`, and Auth/Chat/Media/Calls Postgres `5432`.  It also allows CoreDNS
  (`kube-system`, `k8s-app=kube-dns`) UDP/TCP 53 and the single public IPv4
  `/32` on TCP 443 for the Gateway readiness probe.  No other application or
  namespace is allowed, and no `0.0.0.0/0` rule is rendered.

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
validation and the exact split-direction NetworkPolicy matrix.  Existing
private metrics Services/policies and `k3s.py` tests remain unchanged.

Actual deployment verification is still required in a later change: apply only
after a verified monitoring transition exists, confirm policy behavior in the
running namespace, check loopback-only listeners via local port-forward,
verify node-exporter's read-only host view and textfile directory, and confirm
no legacy Docker volumes or public listeners were touched.
