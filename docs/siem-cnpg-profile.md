# Compact SIEM profile for CloudNativePG

The explicit, unactivated CloudNativePG variants are
`deployments/k8s/siem-single-vps-cnpg` and
`deployments/k8s/siem-single-vps-cnpg-preview`. They preserve the compact
OpenSearch and collector resource limits, dedicated TLS identities, strict
schema, retention and alert gates. No production installation is performed
by rendering or planning these overlays.

The collector input and pod-only metadata RBAC cover the four exact
`vault-cnpg-{auth,chat,media,calls}` namespaces, `cnpg-system`, monitoring
and kube-system, in addition to the application and edge namespaces.
Preview input/RBAC exists only in the explicit preview sibling. Patroni
and CNPG profiles cannot be combined. Only the exact verified Kubernetes
API endpoints, DNS and OpenSearch TLS service are permitted in the staged
collector egress policy; credentials/CA signing keys are not in the
collector manifests.

The normalizer requires the matching CNPG namespace, cluster, instance name,
role, pod role and container metadata, and the exact operator label/name.
Replacement instance ordinals are accepted only with the verified matching
identity. Native PostgreSQL JSON envelopes contribute the bounded
`error_severity` from the nested record; statements, raw messages, nested
metadata and credentials never enter the exported schema. Operator severity
comes from its bounded level field. Malformed but correctly identified
records produce bounded UNKNOWN metadata; conflicting identity is dropped.

The staged planner requires a trusted local API Service/Endpoints/single
Ready Node observation for the metadata egress policy. It keeps the collector
stage blocked until all six security prerequisites are verified. No
production activation, backup/restore lifecycle or single-host capacity
guarantee is implied by these source checks. Those are separate live gates.

## Explicit snapshot-enabled siblings

`deployments/k8s/siem-single-vps-cnpg-backup` and
`deployments/k8s/siem-single-vps-cnpg-backup-preview` add only one dedicated
bounded RWO repository PVC and one writable mount on the nonroot OpenSearch
container. The exact reviewed TLS/security configuration adds the one
`path.repo` root `/var/backups/vault-chat/siem`. The pure planner requires
`cnpg=True, backup=True` and validates the expected PVC size (default 10Gi),
identity, RWO mode, fsGroup, mount and exact configuration digest; collector
RBAC, egress, storage and activation gates are otherwise unchanged. The PVC
is ordered before Service and StatefulSet in the OpenSearch stage. Neither
variant is a default or an active production deployment. Disk headroom, real
snapshot/restore and retention measurements remain separate gates. See
[SIEM backup lifecycle](siem-cnpg-backup-lifecycle.md).
