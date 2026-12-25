# Disposable Patroni HA kind lab

`tests/ops/patroni_ha_acceptance.py` runs a disposable Patroni/PostgreSQL HA
drill in a temporary kind cluster. It does not change production manifests.

## Modes and isolation

- Default invocation runs only the `chat` domain, preserving the original
  `vault-ha-lab` namespace and `chat-postgres-ha` scope/service names.
- `--all-domains` runs `auth`, `chat`, `media`, and `calls` at the same time.
  Each domain gets its own namespace, generated credentials, Patroni scope,
  Services, StatefulSet/PVCs, and namespaced RBAC. The canonical
  `patroni-chat.yaml` manifest is rendered through an allowlisted token
  substitution; all four clusters remain live while their primary-node failure
  drills run one after another.

Before any drill, every selected domain must be steady with one primary, two
replicas, synchronous replication, and the primary published by its Service.
Each drill preserves pre/post CRUD, strict-sync, new-primary, endpoint, RTO,
zero-lost-row, former-primary replay, and post-recovery-write checks. Because
all domains share the same three logical kind nodes, killing a node affects
every domain; after each rejoin, all selected domains are checked again for one
primary and intact acknowledged synthetic data.

## Logical nodes and resource caveat

The three database "nodes" are kind containers on one host, not separate
physical machines, availability zones, or a production cluster. Network and
host failure isolation are therefore not equivalent to physical HA. With
`--all-domains`, four Patroni clusters (12 PostgreSQL/Patroni pods) share
three kind nodes and can be expensive for a laptop or small lab host; provide
enough CPU, memory, and storage for four simultaneous 3-member clusters.

In the three-control-plane lab the runner also requires two ready CoreDNS
replicas on distinct owned nodes using mandatory hostname anti-affinity.
The default preferred affinity can co-locate both DNS pods before the other
control planes join, causing service DNS to fail when that node is lost.
The lab checks DNS distribution before the drill and after each recovery.

## Safety and cleanup

The runner requires an explicit absolute `unix:///` rootless Docker host, or
the separate `--isolated-vm` guard for a marked disposable QEMU or KVM guest. It
verifies the cluster container ownership and node identity before mutating the
lab, and deletes only its own ownership-verified kind cluster during cleanup.
Use only on a disposable lab environment, never against production or remote
Docker hosts.

The failover deadline includes a confirmed write via the client Service.
A brief transport/DNS failure may be retried within that same deadline; the
fixed synthetic row ID and exact whole-table verification make an ambiguous
commit retry safe without overwriting conflicting data or hiding row loss.
