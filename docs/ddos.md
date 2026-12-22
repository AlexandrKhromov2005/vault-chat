# Denial of service boundaries

What protects Vault Chat from denial of service and what does not (#183). The
project runs on one VPS: Gateway terminates TLS itself on port 443, and coturn
listens on 3478 and the relay ports 50000–50099 with host networking
([deployment.md](deployment.md)).

## Assumption: no external protection

No protection outside the VPS is assumed. Whether the hosting provider filters
attacks on the network is **not known**; until an operator confirms it (see
[Required check before production](#required-check-before-production)), the
design treats it as absent. A CDN or proxy service is not used: the project
has no domain, its certificate is issued for the IP address, and Gateway must
see the client address itself.

Consequence: an attack that fills the VPS link is lost upstream, before any
packet reaches the host. Nothing on the VPS (firewall, HAProxy, rate limits)
sees it. Against such an attack the plan is detection and recovery on another
address, not filtering. Everything that fits through the link must be absorbed
by the host without unbounded queues or memory growth.

## Attack classes

| Class | Examples | What bounds it here | Beyond that |
|---|---|---|---|
| Volumetric | UDP floods, reflection and amplification, any traffic above the link capacity | Nothing on the host | The service is unavailable while it lasts; [response](#response) |
| Protocol, L4 | SYN floods, many idle TCP connections | Kernel SYN cookies (Linux default, to be confirmed on the VPS); no connection cap in Gateway ([gaps](#known-gaps)) | Above host capacity: volumetric |
| Protocol, TLS and HTTP | TLS handshake floods, slow headers, slow bodies, idle keep-alive, HTTP/2 stream abuse | Gateway timeouts: headers 5 s, request 10 s, read and write 15 s, idle 60 s; file transfers 5 min and 30 s without progress; HTTP/2: 32 streams per connection | Handshakes cost CPU before any rate limit; bounded only by CPU |
| Application, per source | Login guessing, request floods, upload and WebSocket floods from one address | Per-address and per-user token buckets ([rate-limits.md](gateway/rate-limits.md)), per-user WebSocket and upload caps | A source with many addresses: next row |
| Application, distributed | Many addresses, each within its own budget | Global per-process budgets (below): requests are refused or wait only in the WAF's bounded queues | Legitimate users are refused or delayed too while the budgets are full |

### Budgets that hold for any number of sources

These do not depend on the client address. A distributed attack fills them;
it cannot make a process allocate beyond them.

| Resource | Budget | When full |
|---|---|---|
| Password hashing (Argon2id, 64 MiB each) | 2 operations per Auth process, no queue | `503` |
| WebSocket connections | 10 000 per Gateway, of which 1 000 not yet authenticated (5 s to authenticate) | `503` with `Retry-After: 5` before the upgrade |
| Requests in flight | 32 per HTTP/2 connection; with the 250 connections HAProxy admits, 8 000 per Gateway replica | further streams are refused (`REFUSED_STREAM`); browsers and OkHttp keep within the limit and queue the rest |
| Uploads | 8 per Gateway, 2 per user; 16 in Media, each buffered up to 10 MiB | `503` when the Gateway slots are full, `429` per user or when Media is full |
| Active calls | 200 | `503` with `Retry-After: 5` |
| Image previews | 2 jobs at a time from the database queue, a decoder container with 1 CPU and 16 PIDs | 10 s per task; the file stays downloadable without a preview |
| WAF inspection ([waf.md](gateway/waf.md)) | Per source: 32 admitted requests, 2 common places plus a FIFO lane, 100 ms/s inspection; global `max(512, 64 × slots)` waiters; half the cores at once, one shared 1 s lane+slot deadline | source cap or budget `429` with `Retry-After`; global cap full or deadline `503` with `Retry-After: 1` |
| Request bodies | 1 MiB JSON, 16 KiB calls, 10 MiB files | `413` |
| Unread request bodies | 256 KiB per HTTP/2 connection, such as while a request waits for the WAF; 62.5 MiB per Gateway replica with the 250 connections HAProxy admits | the client waits for HTTP/2 flow control; an upload runs at up to 256 KiB a round trip, 2.5 MiB/s at 100 ms |
| Memory | `mem_limit` on every container ([check-deployment.sh](../scripts/check-deployment.sh)); Gateway also has `GOMEMLIMIT` at 192 MiB of its 256, so Go collects garbage harder near the limit | the container is killed and restarted |

The per-address buckets still apply to each source. The WAF ([#239](https://github.com/AlexandrKhromov2005/vault-chat/pull/239))
runs before them, with its own inspection time per address (`429`: about a
tenth of a core for requests shaped against the rules) and bounded fair
admission: at most 32 admitted requests per source, two common queue places
plus a per-source lane, and a global cap of `max(512, 64 × slots)` waiters;
all waits share one 1 s deadline. Excess is refused or queued only within
those bounds, never in an unbounded queue.

### Costs that one connection can cause

- A WebSocket connection checks its session in Auth once a second and
  validates its token for every relayed event ([load/chat.md](load/chat.md)
  names this the bottleneck). Many idle authenticated connections therefore
  load Auth, not only Gateway.
- `GET /ready` is unauthenticated, has no rate limit and calls the health
  checks of four services within 2 s.
- Downloads and previews have no concurrency limit of their own; only the
  per-address and per-user buckets apply, with 5 minutes per transfer.
- coturn has no quota: an authenticated user can allocate relays up to the
  100 relay ports and their bandwidth is not capped.

## Known gaps

To be closed in focused changes under #183, each with a regression that fails
first:

1. **No connection cap in Gateway itself.** With two replicas behind HAProxy
   ([#235](https://github.com/AlexandrKhromov2005/vault-chat/pull/235)),
   HAProxy limits each address to 100 open connections and 300 new ones in
   10 s, and all of them to 250 within its memory
   ([load-balancer.md](gateway/load-balancer.md)). Three addresses at their
   limit fill that; TLS handshakes still cost the replicas CPU before any rate
   limit.
2. **coturn quotas:** `user-quota`, `total-quota` and `max-bps`.
3. **No CPU limit on containers.** Gateway or Auth under load can take the
   CPU of the databases. Only memory is limited.
4. **Rate limit buckets can be evicted.** They share a 64 MiB Redis with
   `allkeys-lru`; under memory pressure buckets disappear, which refills them.
5. **No alert for an attack.** Existing alerts cover 5xx, CPU and memory, not
   a surge of `429`, full WebSocket slots or saturated network interfaces.
6. **Calls quotas shared keys with the general ones** (#255, fix pending).

## Required check before production

An operator records, with the date of the check:

| Item | Value |
|---|---|
| Hosting provider and plan | not recorded |
| Link capacity of the VPS | not recorded |
| Network filtering by the provider: present, enabled by default, layers covered (L3/L4 only?) | not recorded |
| What the provider does with an attacked address (filtering, null route, suspension) | not recorded |
| How to request mitigation, and its cost | not recorded |
| `net.ipv4.tcp_syncookies` on the VPS | not recorded |

A null route also takes the service down: it protects the provider's network,
not the service. Until the table is filled, external volumetric protection is
an open operational item. The application limits above do not replace it.

## Response

### Detection

- Gateway: `vault_http_requests_total` by status (a rise of `429` or `503`),
  `vault_websocket_connections` close to its limit.
- Auth: `503` for logins means its two hashing slots are full, or Redis is
  down (credential routes fail closed).
- Host (node exporter): network receive close to the link capacity, CPU.
- Outside view: the service does not answer while host metrics look quiet
  means the link is full before the host.

### Application attack (traffic reaches the host)

1. Identify the sources: Gateway logs carry the client address of every
   request; with HAProxy, its connection log does too.
2. Block them before Gateway. The published port is managed by Docker, so UFW
   rules do not apply to it ([deployment.md](deployment.md)); use the
   `DOCKER-USER` chain, for example
   `iptables -I DOCKER-USER -s 203.0.113.0/24 -j DROP`. Record every rule and
   remove it after the attack.
3. If the sources are too many, lower the limits for the duration
   (`GATEWAY_RATE_LIMIT_PER_MINUTE`, `GATEWAY_RATE_LIMIT_BURST`,
   `GATEWAY_WS_MAX_CONNECTIONS` and others, see
   [rate-limits.md](gateway/rate-limits.md) and
   [chat/realtime.md](chat/realtime.md)) and recreate Gateway. Existing
   WebSocket clients reconnect and catch up.
4. Nothing needs draining afterwards: every budget above refuses excess work,
   the WAF's common queue and source lanes are bounded and expire within 1 s,
   and no unbounded queue exists. Restore the default limits and remove the
   block rules.

### Volumetric attack (the link is full)

1. Contact the provider with the time and the target address; ask whether
   mitigation is available.
2. If the address stays unusable, move to a new VPS with a new address:
   restore the latest backup there (`scripts/vps.sh restore`, [deployment.md](deployment.md)),
   issue the IP certificate for the new address, and point the clients to it.
   The old address must not be reused while it is attacked. The recovery time
   is bounded by the backup restore (#185) and by updating the clients.

## Acceptance

Committed: `PYTHONDONTWRITEBYTECODE=1 python3 tests/compose/flood_acceptance.py [scenario ...]`
(not part of `xmake ci`; it builds and starts the VPS stack). HAProxy and both
Gateway replicas run as on the VPS, with two cores each, so one WAF
inspection slot. The scenarios run in turn against one replica; in each it
must not be restarted, must keep 64 MiB of its 256 MiB free and must serve
a usual client afterwards.

`flood`: three addresses open 80 connections each to one replica through
HAProxy and send 250 HTTP/2 streams on every connection at once: 60 000
requests. Measured on one replica, with the WAF ([waf.md](gateway/waf.md)) in
front of the router:

| Gateway | Runs | Peak memory | Result |
|---|---|---|---|
| Go default, 250 streams per connection | 1 | 256 MiB, its limit | 17 000 of the 60 000 requests are never answered |
| 32 streams per connection | 17 | 94 to 232 MiB | every request is answered or refused; above 180 MiB in 3 runs, one fails the 64 MiB check |
| 32 streams and `GOMEMLIMIT` 192 MiB | 16 | 93 to 186 MiB | every request is answered or refused; all pass, the highest 6 MiB inside the check |

The peak depends on when Go collects garbage, so one run proves little.
`GOMEMLIMIT` is a soft limit: Go collects harder as its memory nears 192 MiB
instead of letting the heap double. It equals what the check allows, so a
peak that reaches it fails the check. Before the WAF, the same flood took a
replica with 32 streams per connection to 207 MiB, and 187 MiB with
`GOMEMLIMIT`.

The WAF scenarios ([waf.md](gateway/waf.md)), with `GOMEMLIMIT`:

| Scenario | Also requires | Measured |
|---|---|---|
| `sources`: 40 addresses send 2 connections of 250 streams at once, more than the WAF queue holds | every request answered or refused | 20 000 of 20 000 |
| `slot`: 8 addresses send requests shaped against the rules, 200 a second each with 32 unanswered at most, to keep the one slot busy | a usual client from another address gets 95 % of its pages, p95 under 500 ms | 98 of 98, p95 66 ms |
| `bodies`: 8 addresses with 31 connections, as many as HAProxy lets through, send one POST of 1 MiB on each while the requests wait for the slot | every request answered or refused | peak 153 and 164 MiB; 186 and 191 MiB with the Go default of 1 MiB unread body per connection |

`TestOneConnectionBuffersAtMost256KiBOfUnreadBodies` (`cmd/gateway`) checks
the budget of one connection exactly: with the Go default the server took
1024 KiB of unread body on one connection, now 256 KiB. In the stack the
default stayed just inside the 64 MiB that must be free.

The rest is planned as committed scenarios on a disposable stack, without volumetric
traffic: a test client acting as the trusted balancer sends PROXY headers with
addresses from documentation ranges to emulate distributed sources; concurrent
logins, uploads and WebSocket connections; slow headers, bodies and readers;
Redis stopped under load. Each scenario checks status codes, memory and CPU of
the services, and that a client from another address keeps working.

## Not covered

- Attacks larger than the link: outside the host by definition (above).
- Attacks on coturn's UDP ports beyond the missing quotas: the same link
  boundary applies.
- Cost of TLS handshakes: no measurement yet of how many handshakes per second
  one Gateway accepts.
