# k3s preview workers (explicit opt-in)

Preview migration is integrated and exercised on an isolated synthetic VM; the
production VPS is not changed by this source. With no `.env.preview`, migrate
refuses running preview workers. Set this operator file to match the live Compose
configuration (never commit it):

```dotenv
PREVIEW_IMAGE_TAG=v0.6.1
PREVIEW_MEDIA_ENABLED=0
```

The two healthy workers may be migrated with Media inactive (0), preserving the
existing behavior; choose 1 only when Media already uses both workers in Compose.
The worker image tag is independent of the app release. The Compose worker
overlay is selected by the file, the Media overlay only by the explicit flag.
Preflight rejects missing/partial/unknown workers, an image/tag mismatch and
inconsistent Media routing before backup or downtime.

The standalone entry point is
[`deployments/k8s/vps/preview/kustomization.yaml`](../deployments/k8s/vps/preview/kustomization.yaml).
It contains only the preview `Namespace`, the `vault-preview` `RuntimeClass`,
the two workers and their `ClusterIP` Services, and the directional
NetworkPolicies. Static coverage is in
[`tests/ops/test_k3s_preview.py`](../tests/ops/test_k3s_preview.py).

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
  `imagePullPolicy: Never`. The migration replaces exactly two placeholders with the verified local tag;
  Docker image identity is linked through the OCI manifest to the CRI config
  digest. The image is imported locally, never pulled.
- Worker environment and health preserve
  [`deployments/docker-compose.preview.yml`](../deployments/docker-compose.preview.yml):
  `PREVIEW_DECODER_PATH=/usr/local/bin/preview-decoder`,
  `PREVIEW_GRPC_ADDR=:50054`, empty `PREVIEW_METRICS_ADDR`,
  `RPC_TLS_MODE=mtls`, `RPC_TLS_SERVICE=preview`,
  `RPC_TLS_DIR=/run/secrets/rpc`, and the image entrypoint without an
  overriding command. Readiness and liveness run
  `/usr/local/bin/service -health 127.0.0.1:50054`; the grace period is 15
  seconds.
- Both Pods set `runtimeClassName: vault-preview` (declared only in the opt-in
  preview overlay), `automountServiceAccountToken: false`
  and `enableServiceLinks: false`. Pod and container security contexts require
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

An explicit Media Deployment patch,
[`media-preview-patch.yaml`](../deployments/k8s/vps/preview/media-preview-patch.yaml),
sets `MEDIA_PREVIEW_GRPC_ADDRS` to the two cross-namespace cluster FQDNs
`passthrough:///media-preview-1.vault-chat-preview.svc.cluster.local:50054` and
`passthrough:///media-preview-2.vault-chat-preview.svc.cluster.local:50054`.
It is not applied automatically: only `app-preview` and `push-preview` outer
overlays are selected for the explicit active Media mode.

## RuntimeClass and cgroup gates

[`runtime-class.yaml`](../deployments/k8s/vps/preview/runtime-class.yaml) declares
`apiVersion: node.k8s.io/v1`, `kind: RuntimeClass`, `metadata.name: vault-preview`
and `handler: vault-preview`. It is listed only in the explicit preview
`kustomization.yaml`; migration stages it separately before starting workloads.

For an explicit cluster install, `scripts/vps/cluster-install.sh`
prepares the node runtime handler before restarting k3s:

- `/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.tmpl` starts with
  `{{ template "base" . }}` and adds
  `[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.'vault-preview']`
  with `runtime_type = "io.containerd.runc.v2"`,
  `base_runtime_spec = "/var/lib/rancher/k3s/agent/etc/containerd/vault-preview-oci.json"`
  and the matching `.options` table with `SystemdCgroup = true`.
- The deterministic base OCI JSON is generated from
  `/usr/local/bin/k3s ctr oci spec`, with
  `linux.resources.pids.limit = 16` and
  `linux.resources.memory.swap = 201326592` (192 MiB). Together with the Pod's
  192 MiB memory limit this yields `memory.max=201326592` and
  `memory.swap.max=0`.
- `cluster-install.sh` installs the template and OCI JSON atomically (temporary
  file plus rename) before the K3s restart. It refuses to overwrite an unmanaged
  conflicting file: the template is recognized by a management marker or exact
  known content, and the JSON spec must match the deterministic content exactly.
  Unrelated user containerd configuration is never overwritten.
- The production host is cgroup v2 with swap enabled. `cluster-install.sh`
  guards that requirement by checking the unified cgroup v2 hierarchy before
  installing the runtime files. `deployments/k8s/vps/k3s.yaml` sets kubelet
  `fail-swap-on=false`; the default `NoSwap` policy remains required so Pods
  actually get no swap even with swap enabled on the host.
- On an isolated Ubuntu K3s v1.36.8 / containerd v3 test guest with 512 MiB
  guest swap active, two real preview Pods were proven to have `pids.max=16`,
  `memory.max=201326592` and `memory.swap.max=0` under the `vault-preview`
  RuntimeClass handler. This is isolated runtime proof, not a production apply.

Actual cgroup `pids.max<=16` and `swap.max=0` must be confirmed for each
worker. PID isolation must never be omitted; a global kubelet limit is not an
acceptable substitute. The migration verifies both Pods, exact image identity,
runtimeClassName: vault-preview, health, `pids.max=16`, memory and swap limits
before exposing the public edge.

## Cutover and rollback

Stage only namespace, runtime class, isolated network policies, exact image and
`rpc-preview` leaf secret while Compose serves. Start workers only once all
Compose services have stopped, then start the application and verify readiness.
The active opt-in overlay includes Media routing; inactive mode leaves Media
unchanged. The rollback verifies preview Pods are absent before restarting Compose,
without deleting data or starting two live stacks. After the cutover marker,
automatic rollback is refused because newer messages may exist in k3s.

On an isolated synthetic VM, actual K3s preview generation, authorization,
four database fingerprints, object hashes, monitoring, encrypted backup before and
after migration, explicit rollback and preview generation after rollback were
verified. Production cutover still requires fresh backup, exact CI and readiness
checks. See [cluster migration](cluster.md).

## Backup, restore and mTLS rotation boundaries

- `.env.preview` stays an uncommitted operator file (`.gitignore`). The encrypted
  configuration archive includes `.env.preview` and both
  `deployments/docker-compose.preview.yml` and
  `deployments/docker-compose.preview-media.yml` only when `.env.preview` is
  explicitly configured; without it, preview files are absent and no preview
  behavior is activated.
- Before pausing services, backup strictly validates the opt-in configuration
  with `scripts/vps/preview.py config` and requires both overlay files. The
  encrypted `images.txt` records the verified `vault-chat/preview:<tag>` worker
  image in Compose and in the cluster; a missing or failed configured worker
  image listing aborts the backup. Preview workers are stateless, so they are
  not frozen separately while Media and MinIO data are frozen.
- `archive.py` only permits the exact preview configuration members, requires
  the configuration file and both overlays as a consistent regular-file set,
  and strictly validates `.env.preview` without printing its contents. Older
  backups without preview members remain valid.
- Restore refuses an existing `.env.preview` (including a symlink), preflights
  the restored preview tag and local Compose or cluster image availability
  without reading unrelated secrets or pulling, rejects a missing preview image
  in `images.txt`, and sets `.env.preview` to mode `0600` after extraction.
- Compose mTLS rotation stops and recreates `media-preview-1` and
  `media-preview-2` when `.env.preview` is configured because the certificate
  generator already issues the `preview` leaf; `mtls status` reports that leaf.
  Cluster restart delegates preview handling to the cluster restart path.

The static tests in `tests/ops/test_k3s_preview.py` inspect source files; runtime
proof is separate and must use an isolated test guest. The stage and image checks
are covered by `tests/ops/test_k3s_preview_source.py`. The focused deterministic
regressions for these backup, restore, archive and rotation boundaries are in
`tests/ops/test_preview_backup.py`.
