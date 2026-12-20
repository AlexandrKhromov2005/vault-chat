# Presence

Members of a room see which other members are online and, for those who are
not, roughly when they were last seen. The decision and its alternatives are
in [ADR 0018](adr/0018-presence.md).

## What counts as online

A user is online while they have at least one authenticated WebSocket
connection ([real-time events](chat/realtime.md)) on any Gateway instance. A
connection counts from the moment its subscription is confirmed, just before
`ready`, until it closes for any reason: the client closing it, a lost
network, an unanswered ping, an expired token, logout or revocation of its
session, or the instance stopping. REST requests alone do not make a user
online. Several devices and instances combine: the user goes offline when the
last connection anywhere closes.

There are two states, `online` and `offline`. `away` is not implemented: the
client sends no activity frames, and a background client that keeps its
socket open is online. Clients must treat an unknown `status` as `offline`.

`last_seen` is reported only for an offline user: the time of their last
disconnection, or of the last refresh of an instance that was killed, rounded
down to the minute. It is kept for 30 days; older, evicted or never recorded
times are left out.

## Reading presence

```
GET /api/v1/rooms/{room_id}/presence?cursor=<user_id>&limit=<1..100>
```

```json
{"presence":[{"user_id":"…","status":"online"},
             {"user_id":"…","status":"offline","last_seen":"2026-12-20T10:15:00Z"},
             {"user_id":"…","status":"offline"}],
 "next_cursor":"…"}
```

The page has the same members, order, `cursor` and `limit` (default 50) as
`GET /api/v1/rooms/{room_id}/members`. Gateway asks Chat for the page with the
caller's token and reads presence only for the users Chat returns, so a
caller sees presence only of the members of rooms they belong to.

| Answer | When |
|---|---|
| `200` | The caller is a member; the page as above |
| `400 invalid_argument` | `room_id` is not a canonical lowercase UUID, or the query is not a valid member page |
| `404 not_found` | The room does not exist, or the caller is not or no longer a member; Redis is not read |
| `503 unavailable` | Chat or Redis is unreachable; presence is unknown, not offline |

Presence is served in plain and encrypted rooms alike: it is metadata about
connections that the server holds anyway, not message content.

There are no presence events. A client reads the presence of the room it
shows when it opens the room, then every 30–60 seconds while the room stays
on screen and the app is in the foreground, and again after its WebSocket
reconnects. After a `503` it keeps showing presence as unknown and tries
again at the next scheduled poll, not at once. Each poll counts against the
per-user rate limit of the Gateway (120 requests per minute by default).

## How it is stored

Each Gateway process picks a random instance ID at start and keeps, in the
Redis that also holds rate limits and events:

| Key | Type | Content | Lifetime |
|---|---|---|---|
| `presence:<user_id>` | ZSET | Member: instance ID; score: deadline of that record in Unix milliseconds | Key expires 90 s after the last write that kept the user online |
| `last_seen:<user_id>` | String | Unix seconds, rounded down to the minute | 30 days |

A user is online while their set has a member whose deadline is ahead.
Every 30 seconds an instance rewrites the records of all users connected to
it with a deadline 90 seconds ahead, prunes expired members of other
instances and extends the key. The first connection of a user on an instance
and their last disconnection there are written at once, not at the next
refresh. On SIGTERM, after its WebSockets have closed, the instance removes
its members within 2 seconds. A killed instance leaves its members behind;
they stop counting at their deadline and expire with the key. Instances need
clocks synchronized well within 60 seconds.

Connecting and disconnecting never wait for Redis: they update a per-instance
count and queue the user's latest state, which one background goroutine
writes. The queue holds at most `GATEWAY_WS_MAX_CONNECTIONS` users; a change
beyond that is dropped and counted, and the next refresh or the deadline
corrects it. A failed write is logged at most once per refresh interval and
not retried. While Redis is down, presence reads answer `503`; WebSockets
work as before (live events still need Redis Pub/Sub). After Redis returns,
or loses its data, the next refresh restores the users connected to each
instance; nothing is pushed to other users.

| Budget | Value |
|---|---|
| Users per read | 100, one pipeline, 1 s |
| Users per write batch | 256, 2 s |
| Refresh interval / record TTL | 30 s / 90 s |
| `last_seen` precision / retention | 1 minute / 30 days |

## Metrics

Gateway exports, without user or instance IDs:

| Metric | Meaning |
|---|---|
| `vault_presence_users` | Users with a WebSocket connection on this instance |
| `vault_presence_writes_total{result}` | Write batches to Redis, `ok` or `error` |
| `vault_presence_dropped_total` | Changes dropped because the queue was full |
| `vault_presence_lookups_total{result}` | Presence reads, `ok` or `error` |
