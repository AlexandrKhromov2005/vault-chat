# k3s preview workers planning (preparation only)

This is **PREPARATION only**. The opt-in standalone manifests in
`deployments/k8s/vps/preview/` are not integrated into the cluster, are not
included by the `vault-chat` app, push or base overlays, and are not applied by
`scripts/vps.sh` or any other script. No k3s, kubelet, containerd, Pod Security
Admission guard, `.env.*` guard, NetworkPolicy in the existing overlays, or
runtime configuration is changed here. The actual VPS keeps its two healthy
`vault-chat/preview:v0.6.1` workers untouched.

The standalone entry point is
[`deployments/k8s/vps/preview/kustomization.yaml`](../deployments/k8s/vps/preview/kustomization.yaml).
It contains only the preview `Namespace`, the two workers and their
`ClusterIP` Services, and the directional NetworkPolicies. Static coverage is
in [`tests/ops/test_k3s_preview.py`](../tests/ops/test_k3s_preview.py).

## Namespace and resources

- A dedicated namespace, `vault-chat-preview`, enforces, audits and warns
  `restricted` Pod Security Admission. The workers do not live in
  `vault-chat`.
- Two independent single-replica `Deployment` objects,
  `media-preview-1` and `media-preview-2`, with separate `ClusterIP`
  `Service` objects of the same names on TCP port `50054`. Both use
  `Recreate`, label `app` equal to their own name, no host ports, no
  host-network/PID/IPC namespace, no `hostPath`, no `Ingress`, no
  `NodePort`/`LoadBalancer`/external IP, and no Service exposure outside the
  cluster network.
- The image is the required placeholder
  `vault-chat/preview:PREVIEW_RELEASE` with
  `imagePullPolicy: Never`. It must be replaced in a later explicit overlay
  with the digest or tag of an image verified and imported on the node; the
  existing `v0.6.1` images are never pulled or overwritten by this change.
- Worker environment and health preserve
  [`deployments/docker-compose.preview.yml`](../deployments/docker-compose.preview.yml):
  `PREVIEW_DECODER_PATH=/usr/local/bin/preview-decoder`,
  `PREVIEW_GRPC_ADDR=:50054`, empty `PREVIEW_METRICS_ADDR`,
  `RPC_TLS_MODE=mtls`, `RPC_TLS_SERVICE=preview`,
  `RPC_TLS_DIR=/run/secrets/rpc`, and the image entrypoint without an
  overriding command. Readiness and liveness run
  `/usr/local/bin/service -health 127.0.0.1:50054`; the grace period is 15
  seconds.
- Both Pods set `runtimeClassName: vault-preview` (required but not
  implemented or integrated yet), `automountServiceAccountToken: false` and
  `enableServiceLinks: false`. Pod and container security contexts require
  non-root UID/GID `65532:65532`, `fsGroup: 65532`,
  `seccompProfile: RuntimeDefault`, no privilege escalation, all capabilities
  dropped, and a read-only root filesystem.
- Limits are `cpu: "1"` and `memory: 192Mi`; requests are `cpu: 100m` and
  `memory: 64Mi`. The memory limit matches Compose's 192 MiB without swap;
  CPU matches one core.
- The only mounted credential source is the Secret reference `rpc-preview`,
  exposing only the `ca.pem`, `tls.crt` and `tls.key` keys read-only at
  `/run/secrets/rpc` with mode `0440`. No Secret contents, CA signing key,
  JWT keys, database/S3 credentials, API credentials or other service
  certificates are included. There is no writable volume.

## NetworkPolicy boundaries

All policies are split by direction to avoid the k3s bug that also applies
egress rules to incoming traffic:

- In `vault-chat-preview`, `default-deny-ingress` is `Ingress`-only and denies
  all ingress to every preview Pod.
- `default-deny-egress` is `Egress`-only and denies all egress from every
  preview Pod, including external traffic and other namespaces.
- `preview-from-media` allows ingress to the two preview Pods (`app` in
  `media-preview-1`, `media-preview-2`) only from namespace `vault-chat`
  selected by `kubernetes.io/metadata.name: vault-chat` and Pod label
  `app=media`, on TCP port `50054`.
- A separate policy in `vault-chat`, `media-to-preview`, is `Egress`-only for
  `app=media` and allows only the exact namespace label
  `kubernetes.io/metadata.name: vault-chat-preview` and the two preview Pod
  labels on TCP port `50054`. It does not modify existing policies.

The existing `vault-chat` `default-egress` policy already permits additive
same-namespace traffic. It cannot be tightened to restrict the workers if the
workers were placed in `vault-chat`, because that would widen their access to
the other application Pods. The separate namespace is therefore part of the
isolation boundary, not just naming.

A separate future Media Deployment patch,
[`media-preview-patch.yaml`](../deployments/k8s/vps/preview/media-preview-patch.yaml),
sets `MEDIA_PREVIEW_GRPC_ADDRS` to the two cross-namespace cluster FQDNs
`passthrough:///media-preview-1.vault-chat-preview.svc.cluster.local:50054` and
`passthrough:///media-preview-2.vault-chat-preview.svc.cluster.local:50054`.
It is intentionally not in `kustomization.yaml` or the app/push overlays and
is not applied automatically.

## RuntimeClass and cgroup gates

`runtimeClassName: vault-preview` is a hard requirement of these Pods, but the
RuntimeClass itself is **not implemented, installed or integrated** in this
change. There is no RuntimeClass manifest, containerd change, kubelet setting
or global `podPidsLimit` for all workloads here.

Actual cgroup `pids.max<=16` and `swap.max=0` must be proven on a real test guest before this RuntimeClass is enabled, per preview
worker on the live cgroup hierarchy under the RuntimeClass handler. PID
isolation must never be omitted, and a global kubelet limit for all workloads
is not an acceptable substitute because it does not prove or scope per-worker
isolation. The RuntimeClass handler must also enforce the CPU and memory
budgets above. Until that proof exists, the manifests remain preparation only
and must not be applied to the VPS.

## Required verification before any opt-in apply

1. Prove on a real test guest that the `vault-preview` RuntimeClass handler is
   installed, admitted, and actually yields cgroup `pids.max<=16` and
   `swap.max=0` for each preview worker, without a global kubelet PID limit.
2. Confirm Pod Security Admission `restricted` admits the two Pods, the image
   is locally available with `imagePullPolicy: Never`, the health probes pass,
   and the workers serve mTLS identity `preview` through the `rpc-preview`
   leaf/CA mount only.
3. Verify in the running namespace that the preview Pods have no egress,
   that `vault-chat` Media reaches both preview Services on TCP `50054`,
   and that other Pods, namespaces and identities cannot reach them.
4. Verify no host ports, host namespaces, `hostPath`, external Service
   exposure or extra credentials appear, and that the existing healthy
   `vault-chat/preview:v0.6.1` deployment is unchanged until a deliberate
   cutover.
5. Only then explicitly apply the standalone preview kustomization, and later
   add the Media patch to an opt-in app/push overlay after checking the FQDN
   connectivity. This preparation performs no commit, push, deploy or cluster
   apply.

The static tests in `tests/ops/test_k3s_preview.py` only inspect the committed
files with the Python standard library; they do not contact a cluster, run
containers, or prove the runtime gates above.
