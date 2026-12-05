# Client addresses behind a load balancer

Gateway identifies clients by address for its rate limits and logs
([rate-limits.md](rate-limits.md)). Today it terminates TLS itself and takes the
address from the TCP connection. Two replicas behind a load balancer (#180)
would see only the balancer's address: every client would share one bucket, and
the logs would name the balancer. This change lets Gateway learn the client
address from a trusted balancer without trusting anything a client sends.

## Decision

- The balancer works at layer 4 (HAProxy `mode tcp`) and passes TLS through
  unchanged. It opens each connection to Gateway with a
  [PROXY protocol version 2](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt)
  header that carries the client's address (`send-proxy-v2`).
- `GATEWAY_PROXY_PROTOCOL=v2` makes the header mandatory on every connection.
  `GATEWAY_TRUSTED_PROXIES` lists the balancer addresses (comma-separated IPs or
  CIDR prefixes) that may send it. The default, `off`, keeps the present
  behaviour: the TCP peer is the client.
- `X-Forwarded-For`, `Forwarded`, `X-Real-IP` and similar headers are never
  trusted, in either mode. With TLS passed through, the balancer cannot add them,
  so no header can be trusted from anyone.
- A connection that passes is used exactly like a direct one: its
  `RemoteAddr` is the client's, so rate-limit keys (IPv4, IPv6 /64), logs and
  metrics need no change.

Layer 7 balancing with `X-Forwarded-For` was rejected: it adds a plaintext hop
or a second TLS termination, and the trusted-hop parsing of a header list is a
recurring source of spoofing bugs. The WAF (#186) therefore runs inside Gateway,
where the decrypted request is visible; it is a separate change.

## Trust boundaries

- Client → balancer → Gateway: the client controls the TLS payload, including
  any forwarding headers, which are ignored. It cannot inject a PROXY header:
  the balancer writes its own header before any client byte, and Gateway reads
  exactly one header at the start of the connection.
- Untrusted peer → Gateway: in `v2` mode a connection whose TCP peer is not in
  `GATEWAY_TRUSTED_PROXIES` is closed on accept, before any byte is read. A
  client that reaches Gateway directly, bypassing the balancer, is refused even
  if it sends a well-formed header.
- Trusted balancer → Gateway: Gateway believes the source address in the
  header. Anyone who can connect from a trusted address can therefore choose
  their rate-limit key. The trusted prefixes must name only the balancer, on a
  network that clients cannot join. `0.0.0.0/0` and `::/0` are refused.

## Accepted headers

Only the binary version 2 header, with:

- command `PROXY` over TCP (`INET`/`INET6` with `STREAM`): the source address
  becomes the client's address. An unspecified source address is refused;
  IPv4-mapped IPv6 is treated as IPv4 by the rate-limit keys, as before.
- command `LOCAL` (the balancer's own health checks): the TCP peer stays the
  address. Such requests are charged to the balancer's bucket.

A replica's container healthcheck reaches only its own replica: it dials
loopback, announces `LOCAL` and verifies the certificate of the public name,
for which loopback must be among the trusted prefixes:

```sh
healthcheck -http https://PUBLIC_IP/health -connect 127.0.0.1:8080 -proxy-v2-local
```

Loopback inside the container is reachable only by the container's own
processes, so trusting it lets no client choose its address.

Anything else is refused: the text version 1 header, other versions or
commands, `UNSPEC`, UDP and Unix families, addresses that do not fit the
declared length, and a declared length over 512 bytes. Extensions (TLVs) after
the addresses are skipped, within the 512 bytes.

## Resource budgets

- No extra goroutine or buffer per connection: the header is read in the
  connection's own goroutine on first use, at most 16 + 512 bytes, without
  buffering anything that follows it.
- The header must arrive within 5 s, the same budget as `ReadHeaderTimeout`.
  Only trusted balancers get as far as reading; the balancer sends the header
  immediately, so a slow header means a broken balancer.
- The accept loop never reads or waits on a connection; rejecting an untrusted
  peer costs one `close`.
- At most 16 trusted prefixes.

## Failure behavior

- Configuration errors stop Gateway at start: `v2` without trusted prefixes,
  trusted prefixes in `off` mode, an unparsable or catch-all prefix, more than
  16 prefixes or an unknown mode.
- A refused connection is closed without a response and without serving any
  request; its reads and writes fail. It is counted in
  `vault_gateway_proxy_rejected_total{reason}` with reason `untrusted_peer`,
  `invalid_header` or `timeout`. It is not logged per connection, so a scan
  cannot flood the logs.
- If the balancer and Gateway disagree about the mode, every connection fails
  visibly (a TLS handshake error or `invalid_header`), rather than silently
  charging every client to one address.

## Acceptance tests

`internal/gateway/proxyproto` and `internal/shared/config`:

1. A trusted peer with a valid IPv4 or IPv6 header: the handler sees the
   client's address; the rate-limit key is the client's (IPv6 by /64).
2. Forged `X-Forwarded-For`, `Forwarded` and `X-Real-IP` through a trusted
   balancer and directly: the key stays the header's or peer's address.
3. An untrusted peer with a valid header: closed, the handler is never reached.
4. A trusted peer without a header (a client speaking TLS or HTTP directly):
   closed, no request served.
5. Malformed headers (each refused form above, truncated headers, lengths
   too short for their family or over the limit): closed.
6. A trusted peer that sends nothing: closed after the timeout, while other
   connections are served meanwhile.
7. `LOCAL`: the peer's address is used.
8. Many concurrent connections through the listener each keep their own
   address.
9. Configuration: defaults, valid lists and each refused configuration.
10. A fuzz target: the parser never panics and never accepts more than the
    limit.

Through a real balancer: `tests/compose/balancer_acceptance.py` sends the same
forged headers through HAProxy and to each replica, refuses a valid header
from any other peer, and drains one Redis bucket through both replicas
([load-balancer.md](load-balancer.md)).

## Not covered

- The VPS deployment runs `v2` behind HAProxy; network isolation and the
  balancer configuration are described in [load-balancer.md](load-balancer.md).
- WAF rules and DDoS protection are separate (#186, #183).
