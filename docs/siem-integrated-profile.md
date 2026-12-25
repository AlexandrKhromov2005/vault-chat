# Integrated single-VPS SIEM coverage

The explicit integrated compact overlays extend the collector input and
pod-metadata Roles only to the four Patroni namespaces, the monitoring
namespace and kube-system, in addition to the existing messenger and edge
namespaces (optional preview RBAC remains separate). No workload namespace
is created by the overlay. Raw paths are fixed and bounded; no untrusted
namespace, Secret or cluster-wide metadata permission is admitted.

The staged planner requires trusted local API Service/Endpoints/single Ready
Node observations for the integrated collector's deny-by-default ingress and
egress. Only OpenSearch TLS TCP 9200, kube-dns TCP/UDP 53, and the exact
Kubernetes API Service/backend /32 and ports are allowed, including post-DNAT
on a single K3s node. A public node InternalIP is not a general Internet
allow. The collector does not need external destinations.

The normalizer derives Patroni domain from the exact namespace, ordinal Pod
name and container, verifies metadata when provided, and recognizes known
native log prefixes. Monitoring and K3s sources have explicit service and
Pod-name allowlists. It exports only the existing strict schema (time,
service, bounded severity/event/outcome, approved IDs/status); never raw
text, headers, message contents, passwords, tokens or nested metadata.
Unparsed logs yield bounded UNKNOWN/malformed metadata, not invented severity.
Host K3s journal input is retained. New infrastructure records require
matching pod/namespace metadata and labels available to the normalizer;
legacy app metadata behavior is unchanged. The metadata is not exported.
The integrated tail inputs explicitly use stat-based polling instead of
inotify, while retaining independent offset databases and fixed paths.
This prevents the observed collector startup failure on the one-node
fixture with 128 inotify instances shared by K3s/containerd. CPU cost and
actual collection are measured in the integrated workload drill.

This opt-in render is not production installation. The existing security
initialization, authenticated RBAC, TLS, retention, template and alert
monitor gates still apply before collector activation. Actual source
coverage and backpressure/retention under load, the portable backup/restore
lifecycle and operator orchestration remain separately verified requirements.
