# IP access control lists

Gateway can allow or deny requests by the client address before the WAF, rate
limits, CORS and handlers (`internal/gateway/ipacl`, #366). The policy is
loaded once at startup. Leaving all three environment variables unset disables
it, preserving the previous behaviour.

## Configuration

| Variable | Meaning |
|---|---|
| `GATEWAY_IP_ACL_DEFAULT` | Default action when no entry matches: exactly `allow` or `deny`. |
| `GATEWAY_IP_ACL_ALLOW` | Comma-separated IPv4/IPv6 addresses or strict CIDR prefixes always allowed except when denied. |
| `GATEWAY_IP_ACL_DENY` | Comma-separated IPv4/IPv6 addresses or strict CIDR prefixes always denied. |

There are no defaults for these variables. All three empty disables the IP ACL.
If any list is set, `GATEWAY_IP_ACL_DEFAULT` must be `allow` or `deny`; an empty
or misspelled default stops Gateway at startup.

Each list is limited to 16384 bytes and 256 entries. Entries are trimmed and
must be canonical IP addresses or strict CIDR prefixes: IPv4-mapped IPv6
entries are converted to IPv4, mapped prefixes shorter than `/96`, host bits,
zones and host:port values are rejected. Invalid configuration stops startup,
and error messages identify the list and entry index without echoing the raw
value.

Examples use documentation addresses from RFC 5737 and RFC 3849:

```sh
GATEWAY_IP_ACL_DEFAULT=deny
GATEWAY_IP_ACL_ALLOW=192.0.2.10,2001:db8::/32
GATEWAY_IP_ACL_DENY=192.0.2.55,2001:db8:dead::/48
```

Allow everyone except one office subnet:

```sh
GATEWAY_IP_ACL_DEFAULT=allow
GATEWAY_IP_ACL_DENY=198.51.100.0/24
```

## Semantics

- A denied address is rejected even if another rule allows it. `DENY` entries
  overlap and override `ALLOW` entries; matching otherwise falls back to the
  default action.
- Only `GET` and `HEAD` requests to the exact paths `/health` and `/ready`
  bypass the IP ACL. Encoded paths, traversal paths and lookalikes such as
  `/healthz`, `/ready.env`, `/health/x` or `/api/v1/health` are not exempt.
  REST, API, static web files and the WebSocket route are never exempt.
- Malformed `RemoteAddr` values are denied whenever the policy is enabled.
- A denied request gets `403` with a generic error:
  `{"error":{"code":"ip_acl_denied","message":"request denied by IP access control list"}}`.
  It still carries the request id and security headers, and never reaches the
  WAF, rate limiter or handler.
- Every deny is logged at `WARN` as `IP ACL deny` with the request id and status 403. Headers,
  paths, bodies and tokens are not included in the event.
- `HEAD` uses the existing `GET` route semantics for probes.

## Trust boundaries and proxy protocol

The decision uses `Request.RemoteAddr` only. `X-Forwarded-For`, `Forwarded`,
`X-Real-IP` and similar client headers are ignored. Behind a trusted
layer-4 balancer, Gateway accepts validated PROXY protocol v2 headers when
`GATEWAY_PROXY_PROTOCOL=v2` and `GATEWAY_TRUSTED_PROXIES` are configured, so
`RemoteAddr` is the announced client address
([proxy-protocol.md](proxy-protocol.md)). Direct connections and untrusted
peers cannot select their address through headers.

The probes are exempt even when the configured policy would deny the caller,
matching the WAF probe treatment ([waf.md](waf.md)); liveness and readiness
checks must not depend on client ACL state. All other requests, including
websocket upgrades and static assets, are filtered before every other
request-processing boundary.

## Kubernetes configuration

The VPS overlay reads the optional same-namespace ConfigMap `gateway-ip-acl`
(keys `default`, `allow`, `deny`). If it does not exist, the policy remains
disabled. Define all relevant keys in the deployment's managed configuration;
validate the allow list against the actual ingress client IPs before applying
it. A change requires a controlled Gateway rollout, then a positive and
negative traffic check. The Compose VPS overlay reads the same three
environment variables; neither profile enables the ACL by default.

## Failure and operations

- Invalid configuration (`GATEWAY_IP_ACL_DEFAULT` missing or invalid, malformed
  addresses/prefixes, zones, host bits, oversized lists or too many entries)
  stops Gateway before it opens listener sockets.
- Configuration is read only at startup. Changing these variables requires a
  Gateway restart; use the deployment's normal recreate/restart workflow.
- Deny responses are generic so callers learn no policy details; startup errors
  do not include raw address values.
- Denials before the WAF consume no WAF or rate-limit budget.

## Acceptance

- `internal/gateway/ipacl/policy_test.go`: disabled empty configuration,
  allow/deny precedence, mapped IPv6, malformed remotes, redacted errors,
  max-entry and 16384-byte limits with excessive whitespace.
- `internal/gateway/router/ipacl_test.go`: disabled default, overlapping deny,
  ignored forwarding headers, rejection before WAF/limiter/handlers for REST,
  static and WebSocket requests, allowed listed remote, exact GET/HEAD probes,
  malformed remote addresses, lookalike/encoded/traversal paths, and safe WARN
  logging.
- `internal/shared/config/gateway_test.go`: raw IP ACL environment values and
  no defaults.
