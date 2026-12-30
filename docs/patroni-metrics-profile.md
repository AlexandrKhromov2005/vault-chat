# Staged four-domain Patroni metrics profile

The separate source-only renderer wraps the reviewed Patroni profile with one
pinned PostgreSQL exporter per member (12 total). Each exporter authenticates
over loopback to its replicated domain-local `vaultmetrics` role, using a
distinct existing monitor credential, projected from a Secret in that
domain's namespace. The role and application privilege checks must be
performed before applying the profile. It is not a superuser, owner, or
application reader. No Secret values are rendered.

Prometheus reaches only TCP 9187 on these exact Pod selectors from the
existing monitoring workload. Each ordinal has a stable DNS scrape target;
the endpoint selecting the current primary is not used for metrics. The
existing metric/database/label allowlist is retained, and role topology
requires all three targets and SQL exporters healthy, exactly one primary,
and two standbys; absent series are failures. This alone does not assert
synchronous replication or measure lag.

The opt-in monitoring patch replaces only the four singleton jobs and their
obsolete TCP probes/presence rules, keeping NATS, Redis, MinIO and all other
targets. Native exporter health replaces TCP access to PostgreSQL from the
monitoring namespace. The running deployment and Grafana are not changed by
this source module; live exporter and Prometheus acceptance, backup/restore
and representative-load checks remain mandatory before activation.

The monitoring workload renderer has an explicit `patroni=True` option
(default remains unchanged). It replaces old singleton-only alerts and
restricts expected members by stable ordinal labels so transient legacy
time series cannot trigger false topology alerts after a cutover. Exactly
one healthy series per ordinal is required, not just an aggregate count.
Grafana keeps existing panels; PostgreSQL connection/transaction statistics
select current primaries and the role panel uses job/member legends.
