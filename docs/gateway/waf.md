# Web application firewall

Gateway screens every request, except its probes, with a selection of the
OWASP Core Rule Set (CRS) before routing, rate limits and handlers
(`internal/gateway/waf`, #186). It runs inside Gateway because HAProxy
passes TLS through in `mode tcp` and never sees HTTP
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
| 911 Method enforcement | Methods outside the API: only `GET HEAD POST OPTIONS PUT DELETE` |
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

The firewall runs before every rate limit, so it has budgets of its own
(`internal/gateway/waf/waf.go`). Both apply in `block` and `detect` mode.

| Budget | Value | When used up |
|---|---|---|
| Per source (client address, IPv6 by /64, as for the rate limits) | One token per request and one more per further millisecond of inspection; 100 tokens a second, 500 saved up. Checked again when the request gets its slot | `429 rate_limited` with `Retry-After`, without inspection |
| Inspections at once | half the cores (`GOMAXPROCS`), at least 1: one on the VPS with 2 vCPU | a request waits up to 1 s for a slot, then `503 unavailable` with `Retry-After: 1` |
| Waiting requests | 1 024 in all, 64 of one source; a freed slot goes to the sources in turn | more of one source: `429` at once; all 1 024 waiting: a source with a shorter line takes the place of the newest request of the longest line, which gets `503` |
| Sources tracked | 65 536, a bucket is dropped only once full again | a new source gets `429` while the table is full |

What this bounds:

- One source: 100 usual requests a second and 500 at once, or about
  100 ms of inspection a second (a tenth of a core) with shaped requests,
  after a burst of 500 ms. Every stream of an HTTP/2 connection counts.
  A page load of the web client is about 30 requests; its 35 modules may
  wait at once. Its requests that waited together are not all inspected
  on one token each: a request that gets its slot after the others spent
  the budget gets `429`, so a source overspends by at most the inspections
  already in the slots.
- Any number of sources: at most half the cores inspect; WebSocket
  connections and handlers keep the rest. Established WebSocket
  connections are not inspected again and keep working. Sources sending
  shaped requests keep the slots busy, but a request of another source
  waits one inspection per source with requests waiting, not their whole
  lines. With one slot and eight sources sending 10 KiB of cookies, a usual
  request of another user waited 47 ms (p95), 1 s when all requests shared
  one queue (`TestFewSourcesDoNotStarveAnotherUser`). By estimate it gets
  `503` once more sources wait than one second of their inspections
  serves: about 150 sources per slot sending shaped requests
  ([ddos.md](../ddos.md)).
- Memory: a waiting request holds its headers, stream and goroutine, about
  11 KiB over HTTP/2 with a 4 KiB header, so 1 024 of them take about
  12 MiB of the 256 MiB of Gateway, more with headers up to their limit.
  5 000 requests sent at once from ten sources over HTTP/2 grew the heap
  by 6 MiB, 50 MiB before the bound (`TestWaitingRequestsAreBounded`).

Each Gateway replica has its own budgets, slots and queue. HAProxy spreads
the connections of a source over both replicas, so a source gets up to
twice the budget of one ([load-balancer.md](load-balancer.md)).

Several users behind one NAT address share its budget and its 64 places
in the queue. Unlike the per-address rate limit
([rate-limits.md](rate-limits.md)), a valid access token does not give the
token back: the firewall runs before authentication. One client behind the
address that sends about 20 shaped requests a second, about 300 bytes a
second over HTTP/2, keeps its neighbours at `429` for about half of their
requests. A separate budget for authenticated requests is not built.

The token is per request rather than per measured time below 1 ms, so
scheduling and garbage collection noise in a usual inspection costs
nothing.

A transaction ends before the request is passed on, so long uploads and
WebSocket connections hold no firewall state. Nothing is written to disk:
the audit log is off and bodies are not buffered. Coraza still checks at
startup that it can create a file in the temporary directory, so the
otherwise read-only Gateway container has a 1 MiB tmpfs at `/tmp`
(`docker-compose.yml`, `docker-compose.vps.yml`, checked by
`xmake deployment`). The `no_fs_access` build tag would remove the check, but
it switches Coraza to other code paths than the tests run.

## Failure behavior

- Unknown `GATEWAY_WAF` value: configuration error, Gateway does not start.
- Rules that fail to load, or no writable temporary directory: Gateway does
  not start.
- Inspection error: the request is rejected in both modes, since it was not
  inspected. Coraza does not report one with body access off.
- Source budget used up: `429` with
  `{"error":{"code":"rate_limited","message":"too many requests"}}` and
  `Retry-After`, without inspection. Not logged: a flood would flood the log.
  The same when the budget ran out while the request waited, or when 64
  requests of the source already wait; the source gets its token back.
- No free slot within 1 s, or the place in a full queue taken by a source
  with a shorter line: `503` with
  `{"error":{"code":"unavailable","message":"server busy, retry later"}}` and
  `Retry-After: 1`; the source gets its token back. Not logged.
- These answers come before CORS, like `403`: a browser sees them as a
  network error.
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
    quoted user search, messages, a message search, members, sessions, push
    tokens, browser and Android multipart uploads, a chunked body, downloads
    with `Range`, previews, the WebSocket upgrade, a CORS preflight, call
    signals, `/` and every file of the web client. Bodies contain SQL, paths
    and markup on purpose;
  - a 1 MiB upload reaches the handler byte for byte;
  - eleven attacks are rejected with `403` before the handler, each by the
    rule it exists for: two scanners, traversal in the query and
    double-encoded in the path, `.env`, `.git/config`, a null byte, an XML
    body, `PATCH`, CRLF header injection and a body on `GET`;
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
- `internal/gateway/router/waf_test.go`: rejections happen before the rate
  limiter and every handler, including WebSocket, calls, static files and
  unknown routes; the API still works; probes over HTTP/1.0 without Host
  pass, other methods and paths on them do not; every method CORS offers
  to browsers passes the firewall.
- `internal/shared/ratelimit`: `Charge` takes a cost known after admission,
  keeps a bucket between minus and plus the burst and creates none.
- `internal/gateway/waf` benchmarks: the shapes of the cost table.
- `internal/shared/config`: default `block`, `detect`, typos refused.
- `cmd/gateway/main_test.go`: headers over the cap get `431` and never reach
  the handler.
- `scripts/check-deployment.sh`: the read-only Gateway of both Compose files
  has its `/tmp`.
- Full VPS stack (`tests/ops/failure_drills.py`, `tests/load/chat_load.py`):
  read-only Gateway with the WAF in `block` mode, the clients' REST and
  WebSocket traffic.

## Not covered

- Bodies and WebSocket messages, by design (above).
- Many sources together can fill the inspection slots; new requests then
  wait and get `503`. Volumetric and distributed attacks: [ddos.md](../ddos.md), #183.
- Metrics of blocked requests and of budget answers; the log lines carry
  the rule ids of blocked requests.
- Windows: Coraza joins the `Include` paths with `filepath.Join`, which
  `io/fs` refuses, so the firewall does not load there. Run the tests of
  `internal/gateway/waf` and the router in Linux or WSL.
