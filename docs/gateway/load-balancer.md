# Two Gateway replicas behind HAProxy

The VPS runs two Gateway replicas, `gateway` and `gateway-2`, behind HAProxy
(`deployments/haproxy/haproxy.cfg`). The replicas share rate-limit buckets and
realtime events through Redis, so either one can serve any client, and stopping
one does not stop the service. Both replicas run on the same host, so a host
failure still stops everything.

## Decision

- HAProxy 3.2 works at layer 4 (`mode tcp`) and passes TLS through. The replicas
  keep terminating TLS 1.3 with the certificate they already have. HAProxy holds
  no key and never sees plaintext.
- HAProxy prefixes each connection with a
  [PROXY protocol v2](proxy-protocol.md) header naming the client. Without it,
  every client would share the balancer's address and its rate-limit buckets.
- `balance leastconn`: WebSockets are long-lived, so the replica with fewer
  open connections gets the next one.
- Two named services, rather than `deploy.replicas`, give each replica a stable
  name for HAProxy, its own metrics address for Prometheus and its own
  operations (`compose stop gateway-2`).

Layer 7 balancing was rejected: HAProxy would hold the certificate and
forward plaintext, and Gateway would have to trust `X-Forwarded-For`.

## Trust boundaries

- Client → HAProxy: the only published port (`0.0.0.0:443` → HAProxy `8443`).
  The client controls everything it sends, including forwarding headers. They
  reach Gateway inside TLS, and Gateway ignores them.
- HAProxy → replicas: the internal network `balancer` (`172.31.240.80/28`, no
  route outside, no IPv6), with HAProxy at a fixed `172.31.240.82`. The
  replicas get addresses from `172.31.240.88/29` (`.89`–`.94`), so a replica
  recreated while HAProxy is down cannot take HAProxy's. The replicas trust
  PROXY headers from that address only (`GATEWAY_TRUSTED_PROXIES`), and from
  their own loopback for their healthcheck. Every other peer is closed on
  accept, including Auth, Chat, Media and Calls on the shared `rpc` network.
- The replicas no longer join `edge`. A client cannot reach them, and they
  have no internet route; Gateway makes no outbound HTTP calls.
- Replica → Redis, Auth, Chat, Media, Calls: unchanged. Both replicas use the
  same Gateway mTLS identity and secrets.

## Resource budgets

- HAProxy: 128 MB limit and `maxconn 250` in total. Production HAProxy has no
  stats socket, admin API or Lua.
  - A connection can hold two 16 KB HAProxy buffers and the kernel buffers of
    both sockets in all four directions, which count against the container.
    Uncapped, the receive buffer towards a replica grew to about 900 KB, and
    one address holding 640 connections exhausted 128 MB (review of #235).
    All four socket directions are capped: `tune.rcvbuf.client 65536` and
    `tune.sndbuf.client 65536` on the client side, `tune.rcvbuf.server 16384`
    and `tune.sndbuf.server 16384` on the replica side. The kernel doubles
    them, so the four kernel buffers are at most 320 KiB; with the two HAProxy
    buffers a connection costs at most 352 KiB. At `maxconn` 250 that is at
    most 86 MiB, plus about 12 MiB at idle, leaving about 30 MiB below the
    128 MiB limit, more than the required 16 MiB headroom. Earlier, with only
    the response-direction pair (`tune.rcvbuf.server` and
    `tune.sndbuf.client`), 400 connections peaked at 89 MB on the acceptance
    stack, but a request-direction flood killed the worker. These caps and
    `maxconn` are expected to stay within the arithmetic above; the
    acceptance stack measures the peak.
  - 64 KB towards a client allow about 1 MB/s per connection at 60 ms of
    round trip; a 10 MiB download takes about 10 s there.
  - Per client address: at most 100 open connections and 300 new ones in
    10 s (`stick-table`, `tcp-request connection reject`), closed on accept
    before TLS. Users behind one NAT share these. The published port is IPv4
    only, so the table holds IPv4 addresses (20 000 of them, expiring after
    60 s idle).
  - `maxconn` is 250. The chat load generator opens about 240 connections
    from one address (120 WebSockets and 120 per-user REST transports), so
    its overlay removes only the pre-TLS per-IP reject line (see Acceptance);
    `maxconn`, socket buffers, TLS/PROXY handling and every other line stay
    identical, so results remain comparable with earlier runs. In production
    the per-address cap still applies, and three addresses at their limit of
    100 can fill `maxconn`; new clients then wait in the kernel's accept
    queue until connections close ([ddos.md](../ddos.md)). HAProxy stays up
    and serves again as soon as they leave.
- Each replica keeps the limits of the single Gateway: 256 MB and
  `GATEWAY_WS_MAX_CONNECTIONS` per instance.
  `GATEWAY_WS_MAX_CONNECTIONS_PER_USER` is also per instance, so a user can
  hold up to twice as many sockets as before.
- Memory limits of long-running containers: 4128 MB before this change, 4512 MB
  after it. On the 4 GB VPS they were already a ceiling, not a reservation.
  The measured use is small: on the acceptance stack before the
  request-direction caps, after its test, HAProxy used 12.5 MiB and a replica
  8.8 MiB. The second replica adds that much, not its limit. Two replicas also
  share the VPS's two vCPUs; capacity under load is not measured (see Not
  covered).
- Timeouts:
  - connect: 3 s;
  - client and server inactivity: 90 s, more than the 30 s WebSocket ping and
    the request timeouts;
  - half-closed connection: 10 s.
  Gateway's own limits (header 5 s, body size, request timeout) still apply
  behind HAProxy.

## Failure behavior

- **Health:**
  - HAProxy checks `GET /health` on each replica every 10 s, over TLS with a
    PROXY `LOCAL` header; every 2 s while a replica changes state and every
    5 s while it is down.
  - Two failures take a replica out of rotation; two successes bring it back.
    A stopped replica refuses new connections at once, and they are retried
    on the other one, so the interval only delays noticing a replica that
    accepts but does not answer.
  - Gateway logs every request, its checks too, and keeps 3 × 10 MB of logs.
    With HAProxy checking every 2 s and the container's own healthcheck every
    15 s, that is about 49 000 lines a day at 320 bytes, which fill the logs
    in about two days without traffic; every 10 s, about 14 000 lines, or
    six to seven days.
  - `/ready` is not used: it fails when Auth, Chat, Media or Calls fails, and
    would remove both replicas at once.
- **Stopping or restarting a replica:**
  - The replica stops accepting connections and closes its WebSockets.
  - Its clients reconnect, through HAProxy, to the other replica and fetch what
    they missed with `GET /api/v1/rooms/{id}/messages?after=<sequence>`.
  - A new connection that reaches the stopping replica is refused and retried
    on the other one (`retries 2`, `option redispatch`).
- **Both replicas down:** HAProxy accepts connections and closes them.
- **HAProxy down:** the service is unavailable. `restart: unless-stopped`
  restarts it, and open connections are cut.
- **Redis down:** the policy of [rate-limits.md](rate-limits.md) applies on
  both replicas: credential routes answer `503`, other API routes fail open.
  The process-local quotas that stay in force (credentials, refresh, WebSocket
  connections) are per replica, so a client spread over both gets up to
  twice each of them. Realtime delivery between replicas stops until Redis
  returns, and clients catch up by sequence.
- **Misconfiguration:**
  - A Gateway image without PROXY support would reject every connection.
    `scripts/vps.sh up`, `update`, `install` and `restore` refuse such an image
    first (`check_gateway_image`).
  - A HAProxy configuration that does not parse fails `xmake deployment`.

## Operations

- `scripts/vps.sh status` lists both replicas and HAProxy.
  `scripts/vps.sh update` and `mtls` check `/ready` on each replica through its
  loopback.
- `scripts/vps.sh mtls status` shows the one `gateway` leaf certificate that
  both replicas mount; `mtls rotate` stops and recreates both replicas.
- Certificate renewal (`tls.sh`) restarts `gateway`, waits until it is healthy,
  then restarts `gateway-2`. If the first replica does not become healthy, the
  second keeps serving with the old certificate, and the hook fails.
- `scripts/vps.sh update` recreates both replicas together, as before: an
  update is not zero-downtime.
- **Stopping one replica by hand:** `docker compose ... stop gateway-2`; start it
  again with `... start gateway-2`.
- **Logs:** HAProxy logs one line per accepted connection (client address
  and port, replica, timings). Gateway logs the client address of every
  request; with the checks every 10 s and no traffic its logs last six to
  seven days, less with traffic.
- **Monitoring:** Prometheus scrapes both replicas in the `gateway` job, at
  `172.31.240.26` and `172.31.240.27` (`GATEWAY_2_METRICS_IPV4_ADDRESS`).
  `ServiceMetricsUnavailable` fires per replica, and the dashboards label
  each replica by its `instance`. The `gateway-ready` probe of the public
  address goes through HAProxy, so it passes while one replica is out of
  rotation: a replica that HAProxy took out but whose process still answers
  its metrics raises no alert (see Not covered).
- **Pre-TLS per-IP admission visibility:** a reject from
  `tcp-request connection reject` is closed on accept before TLS. It has no
  dedicated HAProxy log line or stats signal, and no exporter, stats socket
  or per-client metric cardinality is added. Operators can observe only
  generic capacity and health signals (HAProxy and Gateway health, `maxconn`
  pressure and accept queueing, Gateway request logs and metrics) and
  client-visible TCP resets before TLS. The `stick-table` is keyed by IPv4
  address, so users behind one shared NAT consume the same 100-open and
  300-new-in-10 s budget and can reject each other; a reset does not identify
  a single user or an attacker. Safe response: treat resets after a burst
  from one shared address as possible admission rejection, keep clients
  reconnecting with backoff and jitter, confirm health and capacity from the
  existing signals, and do not restart HAProxy or disable admission. Block a
  confirmed abusive source in `DOCKER-USER` as in [ddos.md](../ddos.md); any
  production threshold change needs a reviewed config change and the memory
  arithmetic above.

## Acceptance

`xmake deployment` checks the Compose policy without a running stack:

- only HAProxy publishes a port;
- the two replicas are identical and on the expected networks;
- the trusted prefix is HAProxy's address;
- the healthcheck reaches the replica itself;
- the HAProxy image is pinned and runs read-only without capabilities;
- the configuration parses with that image.

`tests/ops` covers the operations:

- renewal restarts the replicas one at a time and stops at an unhealthy one;
- an old Gateway image is refused before `.env.vps` changes;
- the balancer subnet is reserved from the monitoring networks.

`PYTHONDONTWRITEBYTECODE=1 python3 tests/compose/balancer_acceptance.py` runs
the stack itself. It builds the images, starts the VPS Compose file with
`tests/compose/balancer_stack.yml` and synthetic secrets, and removes
everything afterwards. It is not part of `xmake ci`: it builds five images and
takes about 15 minutes. The disposable acceptance container also loads
`tests/compose/balancer_pinned.cfg`, which adds a private admin-level runtime
stats socket at `/tmp/haproxy-acceptance.sock` (mode 600) in a tmpfs; the
production configuration has no stats socket. It checks:

0. **Exhaustion:** clients on `edge` open TLS connections through HAProxy,
   send four pipelined requests for the largest static file on each and read
   nothing. During each scenario, the live `public` frontend `scur` is read
   from the acceptance-only runtime stats socket and checked not to exceed the
   configured `maxconn`. Client-reported `held` counts can include sockets
   HAProxy has already closed after TLS completed, so they are diagnostic only
   and never used as the live connection count.
   - One address holds at most 100 connections; the live `public` frontend
     `scur` stays within `maxconn`; HAProxy is not restarted and serves a
     client on another address meanwhile.
   - Ten addresses fill `maxconn` within the memory limit (peak reported from
     the container's `memory.peak`); the live `public` frontend `scur` stays
     within the configured `maxconn`, HAProxy is not restarted and serves
     again once they leave.
   - One address keeps sending pipelined requests without reading and is
     admitted at most 100 connections; the live `public` frontend `scur` stays
     within `maxconn`; the container's `memory.peak` stays at least 16 MiB
     below its 128 MiB limit, HAProxy is not restarted, and another client is
     served both during and after the flood.
   - Before the caps, one address held 2 000 connections and HAProxy was
     killed for memory twice.

1. **Bypass:**
   - from `edge`, a client cannot reach a replica;
   - from `balancer` and `rpc`, a peer that sends a valid PROXY header claiming
     another address is closed before TLS completes.
2. **Client address:** requests with forged `X-Forwarded-For`, `Forwarded` and
   `X-Real-IP` go through HAProxy and through frontends pinned to each replica.
   Each replica logs the address that HAProxy logged for the client, never the
   balancer's or a forged one.
3. **Shared bucket:** 40 requests alternating between the replicas drain one
   per-user bucket of 20. About 20 are admitted, and both replicas reject the
   rest; separate buckets would admit all 40.
4. **Delivery across replicas:** a message sent through `gateway` reaches a
   WebSocket on `gateway-2`.
5. **Stopping `gateway-2`:**
   - its WebSocket closes;
   - requests through HAProxy keep succeeding during the stop;
   - the client reconnects through HAProxy and catches up on the messages it
     missed, with no sequence gap;
   - live delivery resumes on `gateway`.
6. **Redis stopped:** login answers `503`, and an authenticated API request
   still succeeds.

The chat load acceptance (`tests/load/chat_load.py`) generates a load-only
copy of `deployments/haproxy/haproxy.cfg` in its temporary `LOAD_DIR`. It
removes exactly the one production
`tcp-request connection reject if { sc0_conn_cur gt 100 } || { sc0_conn_rate gt 300 }`
line and byte-preserves every other line, failing if that line is missing,
changed or duplicated. `maxconn`, all socket buffers, TLS/PROXY handling,
stick-table accounting, logging and the production file stay unchanged. The
exception is needed because the single generator opens about 240 connections
from one address (120 WebSockets and 120 per-user REST transports), above the
production per-address admission cap. It is safe only for that disposable
stand: besides HAProxy, only `loadgen` joins `edge` (Gateway replicas stay on
the internal `balancer` network), and only `loadgen` reads the metrics on
`load-metrics`; HAProxy's only published entry is an ephemeral loopback port;
production has no switch or request header that bypasses the cap; and the
acceptance above proves the public per-IP cap on the unmodified production
configuration. Results are comparable with earlier runs because only that
admission line differs for the synthetic source; production keeps the per-IP
limit unchanged.

## Not covered

- Calls and coturn are not started on the acceptance stack; their path through
  HAProxy is the same TCP passthrough.
- The chat load test (`tests/load/chat_load.py`) still measures one replica:
  its overlay disables `gateway-2`. Capacity with two replicas is not measured.
- An alert for a replica that HAProxy took out of rotation while its process
  still answers its metrics. Production HAProxy has no stats endpoint to
  scrape; its log shows the state change.
- Dedicated detection of pre-TLS per-IP rejects: they have no separate
  HAProxy log line, counter, stats socket or exporter, and no per-client
  metric cardinality is added. See Operations for the generic observability,
  shared-NAT limitation and safe response.
- A second host or a floating address; HAProxy itself is a single point of
  failure on the single VPS.
