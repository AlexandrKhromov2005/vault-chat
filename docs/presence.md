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

Presence shows every co-member when a user connects and disconnects; that is
its purpose. Rounding `last_seen` hides only the exact time of a past
disconnection that nobody was watching. It does not hide the rhythm of
connections from a member who polls: each poll shows the current state, so
someone polling often sees transitions to within their polling interval.
What bounds this is the presence quota below, which holds every user to 12
reads per minute on average, and that presence is shown only to members of
a shared room. Several accounts in the same room multiply the rate; there is
no setting to hide presence yet (ADR 0018, out of scope).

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
per-user rate limit of the Gateway (120 requests per minute by default) and
against a presence quota of its own per user,
`GATEWAY_PRESENCE_RATE_LIMIT_PER_MINUTE` and `_BURST` (12 and 12 by
default): enough for two devices, each showing a room of up to 300 members
(three pages), every 30 seconds. Over it the answer is `429` with
`Retry-After`.

## How it is stored

Each Gateway process picks a random instance ID at start and keeps, in the
Redis that also holds rate limits and events (`allkeys-lru` on the VPS, so
presence keys may be evicted like any other and are rewritten by the next
refresh):

| Key | Type | Content | Lifetime |
|---|---|---|---|
| `presence:<user_id>` | ZSET | Member: instance ID; score: deadline of that record in Unix milliseconds | Key expires 97 s after the last write that kept the user online |
| `last_seen:<user_id>` | String | Unix seconds, rounded down to the minute | 30 days |

A user is online while their set has a member whose deadline is ahead.
Every 30 seconds an instance rewrites the records of all users connected to
it with a deadline 97 seconds ahead, prunes expired members of other
instances and extends the key. The 97 s lease is three 30 s intervals plus the
2 s write timeout of the third refresh and a 5 s scheduling margin, so two
missed refreshes still leave a full write budget for the third. The first
connection of a user on an instance and their last disconnection there are
written at once, not at the next refresh. Every write is one MULTI/EXEC
transaction: a connection lost in its middle applies nothing, so a member is
never stored in a key without its TTL. Redis does not roll back a transaction whose single command fails at
execution; the tracker then treats the whole batch as failed and keeps its
users for removal on shutdown. On SIGTERM, after its WebSockets have closed,
the instance removes its member for every user it may have written and not
removed since, including users whose removal was still under way or had
failed, within 2 seconds. A
killed instance leaves its members behind; they stop counting at their
deadline and expire with the key. Instances need clocks synchronized well
within 67 seconds (the TTL minus one refresh interval).

Connecting and disconnecting never wait for Redis: they update a per-instance
count and queue the user's latest state, which one background goroutine
writes. The queue holds at most `GATEWAY_WS_MAX_CONNECTIONS` users; a change
beyond that is dropped and counted, and the next refresh or the deadline
corrects it. Disconnections are written first, in batches of their own: a
failed batch of connections is corrected by the next refresh, a lost
disconnection only by its deadline. A failed write is logged at most once
per refresh interval and not retried. While Redis is down, presence reads
answer `503`; WebSockets work as before (live events still need Redis
Pub/Sub). After Redis returns, or loses its data, the next refresh restores
the users connected to each instance; nothing is pushed to other users.

| Budget | Value |
|---|---|
| Users per read | 100, one pipeline, at most 1 s |
| Users per write batch | 256, one transaction, at most 2 s |
| Redis client (shared with rate limits) | 250 ms read and write timeouts, 500 ms to get a connection, no retries |
| Removal at stop | 2 s, after the 15 s WebSocket shutdown, inside the 20 s stop grace period |
| Presence reads per user | 12 per minute, burst 12, besides the general quota |
| Refresh interval / record TTL | 30 s / 97 s |
| `last_seen` precision / retention | 1 minute / 30 days |

The 1 s and 2 s limits are ceilings for the whole read or batch. A healthy
Redis answers in milliseconds; a hung one is cut off by the client's 250 ms
timeouts first.

## Metrics

Gateway exports, without user or instance IDs:

| Metric | Meaning |
|---|---|
| `vault_presence_users` | Users with a WebSocket connection on this instance |
| `vault_presence_writes_total{result}` | Write batches to Redis, `ok` or `error` |
| `vault_presence_dropped_total` | Changes dropped because the queue was full |
| `vault_presence_lookups_total{result}` | Presence reads, `ok` or `error` |
