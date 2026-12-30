# Staged compact SIEM installation profile (source-only draft)

`scripts/vps/siem_staging.py` is a pure validation and planning API for the
opt-in compact single-VPS SIEM overlay. It is a source-only preparatory draft,
not an installer, not cluster activation and not production approval. Callers
supply Kubernetes objects already rendered from synthetic Kustomize and parsed
locally; the module reads no files, invokes no tools, contacts no cluster and
does not log values. Use only a local render from the exact reviewed, verified
repository tree. Shape validation is not a general Kubernetes security policy
or a substitute for source review; never accept arbitrary rendered workloads
from an external party. The Secret adapters return encoded values for private
stdin delivery only.

## API summary

- `validate_rendered(objects, preview=False)` validates the exact compact
  inventory and returns detached object copies. `preview` must be an explicit
  boolean.
- `build_plan(objects, preview=False)` performs the same validation and returns
  an `InstallationPlan` with ordered `ApplyStage` apply lists:
  1. `foundation`: the `vault-siem` Namespace, collector ServiceAccount, the two
     rendered ConfigMaps, collector pod-metadata Roles and RoleBindings scoped
     to `vault-chat` and `vault-chat-edge` (plus `vault-chat-preview` only when
     `preview=True`), and the default-deny NetworkPolicy. No workload is in
     this stage.
  2. `opensearch`: only the ClusterIP Service and StatefulSet. It requires the
     separate node TLS Secret from `node_tls_secret(...)` before the StatefulSet
     can start, and contains no collector workload.
  3. `collector`: only the collector DaemonSet. It is blocked until
     `COLLECTOR_BLOCKED_UNTIL` is separately verified:
     `security-index-initialized`, `authenticated-rbac-verified`,
     `tls-verified`, `index-template-verified`, `retention-policy-verified`,
     and `alert-monitors-verified`. It requires the separate collector CA and
     writer credential Secrets.
- `deployments/k8s/siem-single-vps-preview` is the sibling compact preview
  overlay. It reuses `deployments/k8s/siem-single-vps` and
  `deployments/k8s/siem/preview/rbac.yaml`, never creates the preview Namespace
  and leaves the default compact overlay unchanged. Use it only when the
  existing `vault-chat-preview` Namespace is actually present.

The validation rejects unexpected or duplicate resources, resources outside
the reviewed scope, Namespace creation other than `vault-siem`, cluster-wide
RBAC, Role grants beyond pod `get`/`list`/`watch`, non-ClusterIP Services,
public or host ports, Ingress, Secrets in rendered manifests, extra ConfigMap
keys, wrong TLS or CA Secret keys, literal credentials and any admin client
certificate/key or CA signing key field names and recognizable PEM markers.
It cannot certify the identity of arbitrary encoded input; use only the
separately validated operator material helper. The only collector RBAC is the
same-name Role and RoleBinding bound to `vault-siem/vault-siem-collector` in
the explicitly named namespaces. Workload images, privilege contexts and the
collector hostPath paths and read-only flags are also checked against the
reviewed profile; OpenSearch cannot use hostPath.

## Separate Secret adapters

The three pure named adapters accept explicit mappings whose values are
non-empty `bytes` and whose keys are strict and exact. They return separate
Secret documents with base64 `data` and never print or log values. Callers
encode the verified helper mappings explicitly, for example:

```python
node = node_tls_secret({
    key: value.encode('utf-8')
    for key, value in siem_material.node_secret_mapping(root).items()
})
ca = collector_ca_secret({
    'ca.crt': siem_material.collector_ca_secret_mapping(root)['ca.crt'].encode('utf-8')
})
writer = writer_secret({
    key: value.encode('utf-8')
    for key, value in siem_material.writer_credential_mapping(root)[
        'vault-siem-opensearch-credentials'
    ].items()
})
```

- `node_tls_secret(...)` has exact keys `ca.crt`, `node.crt`, `node.key` and
  produces `vault-siem-opensearch-tls` in `vault-siem`.
- `collector_ca_secret(...)` has exact key `ca.crt` and produces
  `vault-siem-opensearch-ca` in `vault-siem`.
- `writer_secret(...)` has exact keys `username`, `password` and produces
  `vault-siem-opensearch-credentials` in `vault-siem`. Request it only after
  security initialization, roles, users and authenticated access are verified.
  It never includes analyst credentials.

No adapter accepts or adds `ca.key`, `admin.key`, `admin.crt` or analyst
credentials. The admin client certificate and key remain in private operator
storage outside the cluster and repository.

## Remaining blocked work

This draft does not perform, and must not be described as completing:

- installation, applying any stage, or running any executor against a cluster;
- admin security index initialization with `securityadmin` and the private
  admin client certificate, including verification of users, roles and absence
  of demo administration;
- negative access tests proving the writer cannot read/search/use alerting and
  the analyst cannot write, administer or read credentials;
- full combined capacity and load testing with the messenger, monitoring and
  OpenSearch workload on one VPS (the bounded 384m heap profile is a lab
  configuration, not a capacity guarantee or high-availability acceptance);
- backup, restore and rollback of SIEM indices, configuration and Secrets.

Operators still need separate reviewed execution steps, private material
handling, verification of namespace prerequisites, storage class,
`vm.max_map_count`, TLS trust and host sizing. Until those are performed and
verified, collector activation remains blocked and the profile is not
production ready.
