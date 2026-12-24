# Web application firewall

Gateway screens every request, except its probes, with a selection of the
OWASP Core Rule Set (CRS) before routing, authentication, rate limits, CORS
and handlers (`internal/gateway/waf`, #186). It runs inside Gateway because
HAProxy passes TLS through in `mode tcp` and never sees HTTP
([proxy-protocol.md](proxy-protocol.md)).

## Decision

- Engine: [Coraza](https://github.com/corazawaf/coraza) v3.8.1, a Go
  implementation of the ModSecurity rule language. Rules: CRS 4.25.0 from
  `github.com/corazawaf/coraza-coreruleset/v4`, embedded in the binary. Both
  are pinned in `go.mod`; an update changes them in a reviewed commit.
- Paranoia level 1 with anomaly scoring: a critical match scores 5, a warning
  3; a request that reaches 5 is blocked (rule 949110).
- Only the request line, query string and headers are inspected
  (`SecRequestBodyAccess Off`). Message, upload and call signal bodies are
  passed on unread. Chat messages contain arbitrary text. The services pass
  request values to PostgreSQL as query parameters (no SQL is assembled with
  string formatting), run no shell with them, and the web client inserts
  text as text, without `innerHTML`, under a CSP without inline scripts.
  Body rules would mostly flag users talking about SQL.
- Mode `GATEWAY_WAF`: `block` (default) or `detect`. There is no `off`.

### Rule files

`internal/gateway/waf/rules.conf` includes only:

| CRS file | What it stops here |
|---|---|
| 911 Method enforcement | Methods outside the API: only `GET HEAD POST OPTIONS PUT PATCH DELETE` |
| 913 Scanner detection | Known scanner user agents (Nikto, sqlmap and others) |
| 920 Protocol enforcement | Invalid request lines and headers, null bytes, bodies on `GET`, body types other than `application/json` and `multipart/form-data` |
| 921 Protocol attack | Header injection and request splitting through CRLF, smuggling patterns |
| 930 Local file inclusion | Path traversal and requests for files such as `.env` or `.git/config`, in the path and in arguments |
| 949 Blocking evaluation | The anomaly score decision |

Rules of `rules.conf` itself, checked before the CRS:

| Rule | What it stops |
|---|---|
| 200004 | More than 64 arguments. Coraza drops the arguments past `SecArgumentsLimit` and only sets `ARGUMENTS_LIMIT_REACHED`, which the CRS does not check, so an attack after enough empty arguments went uninspected. The clients send a few. |
| 200006 | An `Expect` header other than `100-continue` |

Not included: SQL injection (942), XSS (941), RCE (932), PHP (933), Java
(944), RFI (931), session fixation (943), multipart (922, needs body access)
and every response rule (95x). The API arguments are opaque cursors, numbers
and the user search query; the selected rules cover what can be done with
them without flagging names and text.

### Exclusions

- **Rule 920350** (Host is a numeric IP address) is removed: the VPS is
  reached by `PUBLIC_IP`, so every legitimate request would score 3.
- **`Expect: 100-continue`** is allowed: curl sends it with bodies over
  1 MiB, so the documented upload ([media/files.md](../media/files.md))
  failed. `tx.restricted_headers_basic` (rule 900250) is the CRS 4.25
  default without `/expect/`; rule 200006 rejects any other expectation, and
  `net/http` answers those with `417` before the firewall over HTTP/1.1.
- **Probes.** `GET /health` and `GET /ready` (and `HEAD`) are routed before
  the firewall. HAProxy checks over HTTP/1.0 without a `Host` header, which
  the protocol rules score, and liveness must not depend on a false
  positive. The probe handlers read nothing from the request. Other methods
  and paths, such as `POST /health` or `/health/x`, are inspected.

## Trust boundaries

- Client → Gateway: everything but the probes passes the firewall first,
  including the WebSocket upgrade, the web client files and unknown paths.
  A rejected request takes no rate limit token and reaches no handler.
  Only the inspection budgets below apply before the firewall.
- The client address the rules see is the connection's, or HAProxy's PROXY
  header address ([proxy-protocol.md](proxy-protocol.md)). No rule here
  depends on it.
- Not inspected: request bodies, WebSocket messages after the upgrade, and
  responses. The services validate those themselves.

## Resource budgets

### Cost of one inspection

The cost depends on the shape of the headers more than on their size.
`MaxHeaderBytes` is 8 KiB, which `net/http` extends by 4 KiB (HTTP/2:
the same limit on the decoded header list); larger headers get `431`
without reaching the firewall (`cmd/gateway/main_test.go`). The Go default
of 1 MiB would allow about 90 ms per request.

Measured locally with other jobs running, one core,
`go test ./internal/gateway/waf -bench 'Shapes|APIRequest' -benchtime 500x`,
11 KiB of the given shape:

| Request | Cost | Result |
|---|---|---|
| Typical API request (1 KiB of headers) | 0.25–0.55 ms, 62 KB allocated | passes |
| One 11 KiB header | 1.2–1.4 ms | passes |
| 11 KiB of query arguments, empty or named | 0.2–0.55 ms | `403` (rule 200004, before the CRS) |
| 64 long arguments | 0.25 ms | `403` (200004) |
| Percent-encoded path | 3.1–3.7 ms | passes |
| Percent-encoded query value | 4.2–4.4 ms | passes |
| Double-encoded query value | 5.3 ms | passes |
| About 1 400 small headers | 4.7–5.1 ms, 2.3 MB allocated | passes |
| About 1 400 cookies in one header | 5.3–6.0 ms, 1.7 MB allocated | passes |

| | Cost |
|---|---|
| Rules in memory | about 2 MiB of heap, loaded once in about 10 ms |
| Gateway binary | 33.6 → 42.9 MB |

So a request shaped against the rules costs about 20 times a usual one.
Over HTTP/2, HPACK resends a header of up to about 4 KiB as an index of a
few bytes, so such requests are nearly free for the client. The bytes a
client sends are therefore no bound; inspection time is.

### Inspection budgets

The firewall runs before routing, authentication, every service rate limit and
CORS, so it has budgets of its own (`internal/gateway/waf/waf.go`). All apply
in `block` and `detect` mode.

| Budget | Value | When used up |
|---|---|---|
| Per source inspection time (client address, IPv6 by /64, as for the rate limits) | One token per request and one more per further millisecond of wall-clock inspection; 100 ms of inspection a second and 500 ms saved up | `429 rate_limited` with `Retry-After`, without inspection; checked before waiting and again after waiting |
| Admitted requests per source | 32 at once, counting waiting and inspecting requests | immediate `429 rate_limited` with `Retry-After: 1` |
| Common queue places per source | 2, counting waiting and running requests | further requests of that source wait in its own FIFO lane |
| Waiting requests globally | `max(512, 64 × slots)` across common places and source lanes | prompt `503 unavailable` with `Retry-After: 1` |
| Inspections at once (`slots`) | half the cores (`GOMAXPROCS`), at least 1; the 2-vCPU VPS has one | one shared 1 s deadline for the lane and slot wait, then `503 unavailable` with `Retry-After: 1` |
| Sources tracked | 65 536; a bucket is dropped only once full again and without reservations | a new source gets `429` while the table is full |

Each admitted request reserves one token while it waits. Reservations keep
concurrent requests from spending the same token. After the wait the firewall
checks the bucket again against all outstanding reservations and committed
debt (`Ready`): if another same-source request spent the budget while this one
waited, it gets `429 rate_limited` with `Retry-After` before inspection. The
cost is the wall-clock time of inspection (at least one token), so CPU
contention can make a request cost more. `Commit` charges that cost. `Release`
on cancellation, timeout or a post-wait `429` only drops the reservation and
never changes committed debt or refill state.

What this bounds:

- One source: 100 usual requests a second and 500 ms of inspection saved up,
  or about 100 ms of inspection a second (a tenth of a core) with shaped
  requests; at most 32 requests are admitted at once. It has two places in
  the common slot queue and waits in its own FIFO lane beyond that, so it
  cannot push unrelated sources behind a long burst. Every stream of an
  HTTP/2 connection counts. A page load of the web client is about 30
  requests.
- Any number of sources: at most half the cores inspect; WebSocket
  connections and handlers keep the rest. Established WebSocket connections
  are not inspected again and keep working. The common slot queue is FIFO
  across sources; at most `max(512, 64 × slots)` requests wait in common
  places or source lanes, and each source has at most 32 admitted requests
  (two places and a lane of up to 30). Memory for waiting requests, source
  lanes and reservations is therefore bounded; no queue grows without a cap.
  About ten sources per slot sending shaped requests fill the slots; excess
  waits within the bounded queues or gets `429`/`503` ([ddos.md](../ddos.md)).

Several users behind one NAT address share these budgets, including requests
carrying a valid bearer token: inspection runs before authentication and CORS,
and a valid token cannot refund inspection time or a place in the queue. One
busy or malicious client behind that address can therefore make others on the
same address get `429` or `503` before their own limits apply. The token is
per request rather than per measured time below 1 ms, so scheduling and
garbage collection noise in a usual inspection costs nothing.

A transaction ends before the request is passed on, so long uploads and
WebSocket connections hold no firewall state. Nothing is written to disk:
the audit log is off and bodies are not buffered. Coraza still checks at
startup that it can create a file in the temporary directory, so the
otherwise read-only Gateway container has a 1 MiB tmpfs at `/tmp`
(`docker-compose.yml`, `docker-compose.vps.yml`, checked by
`xmake deployment`). The `no_fs_access` build tag would remove the check, but
it switches Coraza to other code paths than the tests run.

### HTTP server bounds

The Gateway HTTP server caps request-line and header bytes at 8 KiB (plus
`net/http`'s 4 KiB slack), 32 concurrently active HTTP/2 streams per
connection, and 256 KiB of unread request body buffered per HTTP/2 connection.
Headers over the cap get `431`. Standard HTTP/2 clients wait for a stream slot
when the limit is reached, and flow control pauses unread bodies; ordinary API
and web requests stay small and compatible.

These are per-connection transport limits, not request-rate or WAF budgets: they
do not cap total connections or HTTP/1.1 keep-alive requests. The container
memory limit remains authoritative; deployments set `GOMEMLIMIT` to 192 MiB with
a 256 MiB container limit as a soft GC target, checked by
`scripts/check-deployment.sh`.

## Failure behavior

- Unknown `GATEWAY_WAF` value: configuration error, Gateway does not start.
- Rules that fail to load, or no writable temporary directory: Gateway does
  not start.
- Inspection error: the request is rejected in both modes, since it was not
  inspected. Coraza does not report one with body access off.
- Source admission cap (32 requests) or inspection budget used up: `429` with
  `{"error":{"code":"rate_limited","message":"too many requests"}}` and
  `Retry-After` (`Retry-After: 1` for the admission cap, otherwise seconds to
  refill), without inspection. The cap is checked before waiting. The budget
  is checked before waiting and again after waiting, when committed debt from
  another request can refuse the waiter with `429` and release its reservation
  and slot. Not logged: a flood would flood the log.
- Global waiter cap full, or no place and inspection slot within the shared
  1 s deadline, or cancellation: `503` with
  `{"error":{"code":"unavailable","message":"server busy, retry later"}}` and
  `Retry-After: 1`. If cancellation wins the race with a grant, the waiter
  leaves its common place or lane and releases its reservation without
  changing committed debt or refill state. If the grant wins, the request owns
  the slot and proceeds to inspection. Not logged.
- WAF `403`, `429` and `503` answers come before routing, authentication,
  rate limits and CORS; a browser sees `429`/`503` as a network error.
- Blocked request: `403` with
  `{"error":{"code":"request_rejected","message":"request rejected by the web application firewall"}}`,
  the request id and the security headers.
- Every match is logged at `WARN` as `waf matched request` with the mode,
  whether it was blocked, the rule ids, the method, the path and the request
  id. Matched data, query strings and headers are never logged: they can
  contain tokens and passwords.

## Operations

- A false positive shows up as `403 request_rejected` and a `waf matched
  request` line with its rule ids. To keep serving while it is analyzed, set
  `GATEWAY_WAF=detect` and recreate Gateway; requests are then only logged.
  Fix the rule selection or add an exclusion in `rules.conf` with a test,
  and return to `block`.
- Updating Coraza or the CRS: bump the modules in `go.mod`, run the tests of
  `internal/gateway/waf` (legitimate requests of both clients and the attack
  fixtures) and the benchmarks, and update this document.

## Acceptance

- `internal/gateway/waf/waf_test.go`, through a real HTTP server with raw
  requests:
  - legitimate requests of the web and Android clients pass and match no
    rule: login, refresh, logout, page cursors, history, a Cyrillic and a
    quoted user search, messages, message edits, a message search, members,
    sessions, push tokens, browser and Android multipart uploads, a chunked
    body, downloads with `Range`, previews, the WebSocket upgrade, a CORS
    preflight, call signals, `/` and every file of the web client. Bodies
    contain SQL, paths and markup on purpose;
  - a 1 MiB upload reaches the handler byte for byte;
  - eleven attacks are rejected with `403` before the handler, each by the
    rule it exists for: two scanners, traversal in the query and
    double-encoded in the path, `.env`, `.git/config`, a null byte, an XML
    body, an unsupported method (`TRACE`), CRLF header injection and a body
    on `GET`;
  - an argument after 1 000 empty ones is rejected; 64 arguments pass, 65
    get `403` by rule 200004;
  - a 2 MiB curl upload with `Expect: 100-continue` reaches the handler;
    other expectations get `417` from `net/http` and `403` by rule 200006;
  - one source sending shaped requests gets `429` while another still
    passes, and then gets `429` for a usual request too; 100 usual requests
    of one source pass; the same budget holds in `detect` mode;
  - with every slot taken a request gets `503` after the wait, and one that
    finds a slot within the wait is inspected;
  - over HTTP/2, requests of both clients pass, attacks are rejected, and
    the streams of one connection share the source budget;
  - `detect` passes and logs the same attacks;
  - the log has no query, header or cookie value;
  - unknown modes are refused.
- `internal/gateway/waf/waf_resource_limits_test.go`:
  - over a real TLS HTTP/2 server, 32 concurrent same-source streams on one
    connection wait while a slot is held, the 33rd promptly gets
    `429 rate_limited` with `Retry-After: 1`, cancellation lets a replacement
    enter, and the remaining streams and final request succeed over HTTP/2;
  - two common places plus lane waiters of one source: cancellation of the
    lane head, a lane middle waiter and a common waiter promotes the next lane
    waiter in order; the global cap refuses excess until a waiter leaves, the
    final request succeeds and waiter counters return to zero;
  - real timers and contexts repeatedly race grants, cancellations and
    timeouts under `-race`; the final request succeeds and waiter counters
    return to zero.
- `internal/gateway/waf/waf_review_blockers_test.go`:
  - canonical aliases of one source cannot fill the common slot queue ahead
    of another source (at most two places), for IPv4-mapped and IPv6 /64
    aliases;
  - a waiter is rechecked after waiting and gets `429` before inspection when
    another inspection created debt; a burst cannot overshoot its budget;
    releasing a timed-out or cancelled waiter does not erase committed debt
    and does not release twice;
  - the global waiter cap refuses excess promptly with `503 unavailable` and
    `Retry-After: 1`; cancellation, timeout and panic cleanup release waiters
    and slots.
- `internal/gateway/router/waf_test.go`: rejections happen before the rate
  limiter and every handler, including WebSocket, calls, static files and
  unknown routes; the API still works; probes over HTTP/1.0 without Host
  pass, other methods and paths on them do not; every method CORS offers
  to browsers passes the firewall.
- `internal/shared/ratelimit`: `Charge` takes a cost known after admission,
  keeps a bucket between minus and plus the burst and creates none;
  `Reserve`/`Ready`/`Commit`/`Release` bound concurrent admission, account
  for outstanding reservations after waiting, keep refill monotonic, keep
  reserved buckets during cleanup, settle once, preserve committed debt on
  release and are safe on zero-value reservations.
- `internal/gateway/waf` benchmarks: the shapes of the cost table.
- `internal/shared/config`: default `block`, `detect`, typos refused.
- `cmd/gateway/main_test.go`: headers over the cap get `431` and never reach
  the handler.
- `scripts/check-deployment.sh`: the read-only Gateway of both Compose files
  has its `/tmp`.
- Full VPS stack (`tests/ops/failure_drills.py`, `tests/load/chat_load.py`):
  read-only Gateway with the WAF in `block` mode, the clients' REST and
  WebSocket traffic.

## Strict request quota demonstration

An optional profile enforces at most **10 admitted requests in a rolling 60
seconds**, shared by all Gateway replicas. Configure both
`GATEWAY_WAF_STRICT_REDIS_ADDR` and `GATEWAY_WAF_STRICT_REDIS_PASSWORD` with
a dedicated authenticated Redis instance and `GATEWAY_WAF=block`. Both
variables empty preserve the existing WAF and production routing.

The dedicated Redis must use `maxmemory-policy noeviction`, a positive
`maxmemory` byte limit (0 means unlimited and is rejected), persistent
storage, `appendonly yes` and `appendfsync always`. Gateway validates these
with `CONFIG GET` before opening listeners, within a short startup deadline.
Zero, missing or malformed configuration replies fail closed; errors and logs
omit the Redis address and raw configuration values. The normal evicting
cache/rate limiter is not a valid backend. Isolate the Redis service, restrict
access to the Gateway replicas, and do not expose its port publicly. Redis
clock stability and persistence matter: a catastrophic loss of quota state or
a forward wall-clock step cannot preserve previous admissions. Do not equate
this isolated profile with production HA.

The quota counts requests after the optional IP ACL and before CRS, API rate limiting and routing, with
no refunds. It uses the TCP client identity (validated PROXY v2 in the
balanced deployment), not HTTP forwarding headers. IPv4-mapped addresses
are canonicalized; IPv6 is grouped by /64. Only exact literal GET/HEAD
`/health` and `/ready` probes bypass the quota. Every other request,
including static files, unknown paths and WebSocket upgrades, counts.
The 11th request gets `429` plus `Retry-After`; Redis failure or invalid
state gets `503` and never fails open. Logs record the decision and status
without headers or message content. This strict policy may limit a browser
page's assets; enable it only for the deliberately scoped demonstration.

Reproduce the dedicated Redis + two real Gateway listeners on Linux with
an explicitly selected disposable rootless Docker daemon:

`tests/ops/waf_strict_acceptance.sh --docker-host unix:///path/to/isolated-rootless.sock`

The runner creates a unique authenticated Redis volume, binds a random
loopback port, sends only synthetic local requests through actual PROXY v2
listeners, checks both CRS rule IDs (913100, 930100), verifies the real
60-second reset, checks that an unbounded `maxmemory 0` configuration on that
disposable Redis is rejected and restores its original limit, and removes only
its owned containers/volumes.

## Not covered

- Bodies and WebSocket messages, by design (above).
- Many sources together can fill the inspection slots; new requests then wait
  within the bounded queues and get `503` when the global waiter cap or shared
  1 s deadline is reached. Volumetric and distributed attacks:
  [ddos.md](../ddos.md), #183.
- Metrics of blocked requests and of budget answers; the log lines carry
  the rule ids of blocked requests.
- Windows: Coraza joins the `Include` paths with `filepath.Join`, which
  `io/fs` refuses, so the firewall does not load there. Run the tests of
  `internal/gateway/waf` and the router in Linux or WSL.
