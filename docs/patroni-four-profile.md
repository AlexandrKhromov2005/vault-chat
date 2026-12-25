# Four independent PostgreSQL clusters (unactivated draft)

This opt-in source-only plan is separate from the current K3s deployment
and the distributed disposable HA lab. It never writes a marker, provisions
Secrets, applies objects, changes application URLs, starts a broker or
modifies existing volumes. A reviewed local renderer must supply an
explicitly verified digest-pinned image and the actual IPv4 Pod CIDR and
private Kubernetes API endpoint/port. The plan only admits RFC1918 IPv4
networks; IPv6 needs a separate tested configuration.

Each of Auth, Chat, Media and Calls has its own Namespace, DCS Role and
ServiceAccount, unique administrator/replication/rewind Secret reference,
selectorless primary-only Service, headless peer Service, and three
StatefulSet members with retained, distinct PVCs. The same compact starting
parameters used in the isolated capacity diagnostics (16 MiB shared buffers,
20 connections and strict synchronous mode with one synchronous standby)
are explicit. A primary must not acknowledge a commit without the required
synchronous standby. This is component failover on one physical host, not
protection against a host/datacenter outage. The initial storage request of
1 GiB per PVC is a lab starting point, not production sizing; size data,
WAL, backups and storage reserve from measurements before installation.

NetworkPolicy denies ingress and egress by default in each DB namespace.
Only same-cluster Patroni peers may reach TCP 5432/8008; same-domain runtime
and migration Pods may reach only the current primary on TCP 5432. DCS access
is limited to the exact supplied API address and port; DNS is scoped to
CoreDNS. A headless Service uses the literal Kubernetes string "None",
not JSON null. Actual Kubernetes API service DNAT, policy enforcement and
primary label updates must be tested on a disposable K3s cluster. The
existing application's egress policies and DB URLs are not changed by the
staging List. A separate opt-in `build_app_egress()` function emits precisely
four additive rules for same-domain app and migration Pods to the current
primary; these remain unused until the future verified cutover. Exporter
and backup endpoint routing remain integration work.
Patroni REST is not exposed as a Service. Peer REST authentication/TLS and
operational credential/rotation policy require separate validation.

## Gates before activation

1. Build a verified, dependency-locked Patroni image from pinned inputs;
   validate the image identity, generated manifest and CNI policy on an
   isolated K3s cluster (including cross-domain and REST deny cases).
2. Generate distinct private domain Secrets without logging credentials;
   provision domain DB owner/runtime roles with no superuser, CREATEROLE or
   CREATEDB. Use the preprovisioned migration mode and domain-scoped grants.
3. Rehearse transfer of all four actual application schemas and records,
   tenant/role isolation, old PVC preservation, primary-aware backups,
   restore and rollback. Validate all four app services, messages, media,
   calls, NATS, SIEM and metrics together; run representative load, measure
   available RAM, CPU/load, latency and resource margins. No stand-alone
   capacity sample proves production readiness.
4. Trigger the loss of each actual primary in turn on the disposable
   cluster; check no split brain, acknowledged records, continuing writes
   with the remaining synchronous standby, rejoin and new writes.
5. Full CI on the exact accepted tree and operator-controlled deployment
   after backup/restore and rollback are verified. Preserve the current
   topology if any gate fails.

The one-host resource-only experiment on 2 vCPU/3915 MiB with twelve
Patroni members, NATS and SIEM observed only 99 MiB minimum available RAM.
Old disposable DB Pods were stopped while their PVCs were retained, app
connections were not migrated, and this result is not a load or production
acceptance. A larger single-host profile requires its own measurements.

K3s applies egress policy after Service DNAT; require both verified API
Service /32:port and the distinct backend /32:port. No broad host or cluster
subnet allowance. Verify both values read-only from the target cluster.

A single VPS can report a globally routed address as the Kubernetes Node
InternalIP. Do not blanket-allow public CIDRs: require exact trusted API
Service, Endpoints and one Ready Node observation; allow only the endpoint
that matches its InternalIP and exact TCP port. Pure rendering does not
authenticate the observations, and no such address is stored in source.
