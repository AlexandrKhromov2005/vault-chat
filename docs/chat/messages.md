# Messages and attachments

Chat stores immutable text messages in its own database. Both gRPC methods
authenticate through Auth and check room membership in PostgreSQL. Gateway
forwards the verified access token; a caller cannot supply a sender ID.
Absent rooms and rooms the caller has not joined both return `404` / `NOT_FOUND`,
including when their history is empty. Public channels still require invitation.

## Send and retry

`POST /api/v1/rooms/{room_id}/messages` requires an access token and JSON:

```json
{"client_message_id":"cccf3cdd-53a1-45cd-aa8e-f2b4a8c3e293","text":"Hello\nworld"}
```

The client generates a nonzero UUID once and keeps it for retries. The server
returns `200` with `message_id`, `room_id`, `sender_id`, `client_message_id`,
`text`, `sequence` and `created_at`. A retry by the same sender in the same room returns
the original ID and timestamp. Changing the text under that key returns `409`
(`ALREADY_EXISTS` in gRPC); another sender or room has a separate key namespace.
Membership is checked again on every retry.

Text must be valid UTF-8, contain non-whitespace content and be at most 4096
Unicode code points / 16384 bytes. Newline and tab are allowed; other Unicode
control characters are rejected. Text is preserved without trimming or Unicode
normalization. Clients must render it as text rather than executable HTML.
The exact text `Encrypted message. Update Vault Chat.` is reserved for the
encrypted-message placeholder and is rejected as invalid text (`400`) in a plain
room, so plaintext cannot pose as an encrypted message.

## Attachments

An optional `attachment_ids` array accepts up to five distinct Media file UUIDs.
Each file must be complete, uploaded by the sender and belong to the same room.
Text may be empty with attachments; otherwise the text rules above apply.
Retries compare both text and the ordered attachment list. References are
included in REST, history, catch-up and WebSocket messages; empty arrays are
omitted from JSON. See [Media](../media/files.md) for upload and download routes.

## History

`GET /api/v1/rooms/{room_id}/messages?limit=50` returns:

```json
{"messages":[],"next_cursor":""}
```

Messages are newest first. Request the next older page with the returned
`next_cursor` in `cursor`. The default limit is 50, explicit limits are 1–100.
An empty next cursor means that the page reached the end at the time of the read.
Duplicate query parameters, unknown parameters and noncanonical cursors/limits
return `400`. The gRPC equivalent is `ListMessages`; a zero limit selects 50.

Cursors are positive decimal sequence numbers local to a room, exclusive of the
last returned message. They are positions, not credentials or a snapshot token.
New sends after the first page do not displace older pages; fetch the first page
again to see new messages. Changing rooms starts a separate history.

In rooms whose `encryption_mode` is not `plain` (including `e2ee_v1` and unknown
modes), the Web client renders each history item's dedicated encrypted/unavailable
state instead of message text. It never displays the stored E2EE placeholder or
`encrypted_envelope` as decrypted content. In a plain room it renders every text
as ordinary message text; the server does not accept the exact placeholder
there (see the text rules above).

## Message search

`POST /api/v1/rooms/{room_id}/messages/search` searches immutable text in one
plain room and returns `{"messages":[],"next_cursor":""}`. The JSON body holds
`query`, required `mode` (`prefix` or `phrase`), optional `cursor` and optional
`limit`; unknown fields and modes are rejected. POST keeps the query out of URLs
and the response carries `Cache-Control: no-store`. The gRPC equivalent is
`SearchMessages`.

Search is plain-text backend only. The query is valid UTF-8, non-empty, at most
128 Unicode code points and at most 8 whitespace-separated terms. Controls other
than newline and tab are rejected, as are punctuation-only terms. Prefix mode
requires every term to prefix a whole normalized token and all terms to occur
in the message. Phrase mode matches an exact normalized consecutive phrase using
PostgreSQL's `simple` configuration; there is no stemming or relevance score.
Attachment IDs and filenames, sender and room names, encrypted envelopes and the
E2EE placeholder are never searched.

Results are newest first by room `sequence`, with the same exclusive positive
sequence cursor as history. `limit` defaults to 20 and accepts 1–50. A page
contains a lookahead read so the final page has an empty `next_cursor`. Every
page repeats membership authorization in one repeatable-read read-only
snapshot; absent rooms and nonmembers return `404` / `NOT_FOUND`, including a
member removed after an earlier page. E2EE rooms return `409`
(`FAILED_PRECONDITION`) and never fall back to searching placeholder or
ciphertext.

The search path is bounded independently of sends and history: at most four
concurrent searches per Chat service instance, a 2-second overall search
context preserving earlier deadlines, and a 1500 ms local PostgreSQL statement
timeout. It takes no room row locks and does not wait for a search index. A GIN
index over `to_tsvector('simple', text)` supports the predicate, and there is no
fallback scan when the predicate cannot use it. Sends and history remain
synchronous and acquire no search slots.

The Web client searches from the open plain room with an explicit `prefix` or
`phrase` selector, renders sender, time and text as plain text, and loads further
pages with the returned `next_cursor`. Selecting a result fetches its context
with `GET /api/v1/rooms/{room_id}/messages?limit=50&after={sequence-1}`,
highlights the target in the timeline and keeps older history reachable with
`cursor={sequence}`. Search is hidden and disabled for E2EE and unknown room
modes, and changing rooms or signing out clears results and drops late
responses.

The Android client exposes the same plain-room search from the open room's top
bar, with explicit `prefix`/`phrase` controls and pages of 20 results. Results
are held only in memory, never written to the timeline merely to resolve sender
names, and render sender, time and text as plain text. Names come from the
existing synced profiles; the caller's own sender label is localized. One
search job runs per screen: a new query, closing search or leaving the screen
cancels it, and late answers for an older query or room are dropped. Selecting a
result loads one context page with `after={sequence-1}` and `limit=50`, replaces
the stored block for that room from the target (leaving the outbox and other
rooms intact), highlights and scrolls to the target, and keeps older history
reachable with `cursor={sequence}`; later catch-up continues after the newest
returned message. E2EE and unknown modes expose no enabled search action and
send no search request. Local E2EE search remains #201.

## Catch-up after a position

`sequence` numbers the committed messages of a room 1, 2, 3, ... without
gaps: a failed write rolls its number back and a retry reuses the original
message. A client that has seen sequence `n` fetches what it missed with:

```
GET /api/v1/rooms/{room_id}/messages?after=n&limit=100
```

The page holds messages with a greater sequence, oldest first. A nonempty
`next_cursor` is the `after` value of the next page; an empty one means the
client has reached the newest message at the time of the read. `after=0`
starts at the first message. `after` must be `0` or a canonical positive
decimal and cannot be combined with `cursor`, even an empty one. Membership is
checked on every page, so a removed member gets `404` like a nonmember. The
gRPC equivalent is the `after` field of `ListMessages`; the Chat service
rejects a noncanonical `after` ("invalid catch-up position") and a nonempty
`cursor` together with `after` with `INVALID_ARGUMENT`. Gateway additionally
rejects a `cursor` parameter next to `after` even when it is empty, which gRPC
cannot distinguish from an absent cursor.

## Reactions

A current member reacts to any message of a plain room with one key of a fixed
set ([ADR 0015](../adr/0015-message-reactions.md)): `thumbs_up`, `thumbs_down`,
`heart`, `laugh`, `surprised`, `sad`, `fire`, `party`. Clients render the
glyphs; unknown keys in responses and events must be skipped.

```
PUT    /api/v1/rooms/{room_id}/messages/{message_id}/reactions/{reaction}
DELETE /api/v1/rooms/{room_id}/messages/{message_id}/reactions/{reaction}
```

Both are idempotent and answer `200` with the message's aggregate:

```json
{"message_id":"...","reactions":[{"reaction":"heart","count":2,"me":true}],"reactions_version":5}
```

`reactions` lists only positive counts in the order of the set above; `me` is
the caller's own reaction. `reactions_version` grows by one with every change
of the message's reactions; a repeat changes nothing and keeps it. A user may
put several different reactions on one message, each at most once. Absent
rooms, nonmembers, former members and messages of another room get `404`; an
unknown key `400`; an E2EE room `409`, because a server-readable reaction would
disclose what MLS protects. Reactions of former members remain.

History, catch-up and search carry `reactions` and `reactions_version` on every
message that has them; both are omitted while a message never had a reaction.
A change is announced as `reaction.updated` ([Real-time events](realtime.md)).

## Edits and deletion

The sender edits the text of a message of a plain room, and deletes it; in a
channel the owner deletes any message too ([ADR 0016](../adr/0016-message-edits-and-deletion.md)).

```
PATCH  /api/v1/rooms/{room_id}/messages/{message_id}   {"text":"...","revision":3}
DELETE /api/v1/rooms/{room_id}/messages/{message_id}
```

Both answer `200` with the message as history shows it. Every message has a
`revision`: 0 as sent, one more with every edit and the deletion.
`revision`, `edited_at` and `deleted_at` are omitted while unset.

An edit carries the revision the client saw. It changes only the text, under
the send rules; empty text is allowed only when the message has attachments,
which an edit keeps. The edit window is 48 hours from `created_at` by the
database clock. Text equal to the current text is a repeat: `200` without a
change, whatever the revision, so a retry after a lost answer succeeds. Other
text from another revision is `409 conflict`: the message changed elsewhere,
and the client rereads it and decides again rather than overwriting.

Deletion leaves a tombstone in the same place: `message_id`, `sequence`,
`sender_id`, `client_message_id` and `created_at` stay; the text becomes
empty, attachment references and reactions go, and `deleted_at` is set. Who
deleted it is kept for audit and not exposed. A repeat answers the tombstone.
Deletion has no window and no revision; it wins over a concurrent edit. Files
stay in Media, available to current members of the room by their known ID as
before; former members lose access with their membership.

| Case | Answer |
|---|---|
| Absent room, nonmember, former member, message of another room | `404 not_found` |
| Another sender's message: any edit, a deletion by anyone but the channel owner | `403 permission_denied` |
| Edit of a deleted message, closed edit window, E2EE room | `409 failed_precondition` |
| Edit from a revision that is no longer current | `409 conflict` |
| Invalid text (including the E2EE placeholder), missing or negative `revision` | `400` |

E2EE rooms refuse both operations until edits are carried by MLS (#197).
History and catch-up carry tombstones and revisions; search matches the
current text and never finds a deleted message. A reaction on a deleted
message is `409 failed_precondition`. A retry of a send with the same
`client_message_id` answers the current state of an edited or deleted
message without comparing content. No prior text is stored.

A change is announced as `message.updated` ([Real-time events](realtime.md));
it sends no push notification and does not move the room in the room list.

## Threads

A member replies to a message of a plain room in a thread one level deep
([ADR 0017](../adr/0017-message-threads.md)). A reply is an ordinary message
of the room with `thread_root_id`; it is sent with the usual `POST` and that
extra field:

```json
{"client_message_id":"...","text":"Agreed","thread_root_id":"<root message_id>"}
```

The reply takes the next room `sequence`, so history, catch-up, search,
attachments, text limits, edits, deletion and reactions treat it like any
other message. The retry key is unchanged; a retry with the same root answers
the stored reply even if the root was deleted since, and a retry with another
root or none is `409 already_exists` whatever the revision. `thread_root_id`
never changes.

The root must be a message of the same room that is neither a reply nor
deleted. Every message without `thread_root_id` can be a root; a thread starts
with its first reply. The root carries `reply_count`, the number of replies
ever posted to it (deleted replies included, so it never decreases),
`last_reply_sequence` and `last_reply_at`. They change in the transaction of
the reply and are omitted while there are none. A client derives the count it
shows from these fields and the replies it knows, as described in
[Real-time events](realtime.md).

```
GET /api/v1/rooms/{room_id}/messages/{message_id}/replies?limit=50
```

answers the root and one page of its replies:

```json
{"root":{"message_id":"...","reply_count":2,"last_reply_sequence":9,"...":"..."},
 "messages":[{"message_id":"...","thread_root_id":"...","sequence":9,"...":"..."}],"next_cursor":"8"}
```

The query is that of history: without `after` replies are newest first and
`cursor` pages to older ones; with `after` they are oldest first after a
position. Positions are room sequences, so a client catches an open thread
up after the last reply it has. Membership, the root and the page are read in
one snapshot. A deleted root is answered as its tombstone with its aggregate,
and its replies stay readable; deleted replies appear as tombstones.

| Case | Answer |
|---|---|
| Absent room, nonmember, former member, absent root, root of another room | `404 not_found` |
| Reply to a reply, reading the thread of a reply | `409 failed_precondition` |
| Reply to a deleted root | `409 failed_precondition` |
| E2EE room, sending or reading | `409 failed_precondition` |
| Retry key used for another thread or for the main flow | `409 already_exists` |

E2EE rooms refuse threads because the thread relation would sit outside the
authenticated envelope. History and catch-up keep returning replies in their
places: a client that knows threads shows them under their root and the root
with its aggregate in the room's flow, while older clients show replies as
ordinary messages. A reply moves the room in the room list and wakes devices
like any message.

### Web threads

In a plain room, choose **Ответить** or the reply count to open a thread.
The composer addresses the displayed root. Returning to the room restores
its own draft. Drafts are in memory until the room closes. Sending a reply
uses the same text and attachment limits as sending to the room. A deleted
root keeps its replies readable and disables the composer.

The Web client loads 50 replies at a time. Sparse thread pages never move
room cursors. The root count includes distinct known replies beyond the
server snapshot, so a replay after reconnect contributes only once. If a
root predates loaded history, a link opens the discussion from its replies.

## Consistency

Sends take a room row lock and commit the message and sequence together.
This prevents a cursor from skipping a lower-sequence message whose transaction
has not yet committed. Failed writes roll back the sequence; retries do not
advance it. Each history page checks membership and reads messages in one SQL
snapshot. The unique `(room_id, sequence)` index supports history pagination.
The room lock serializes sends to one room; this is a deliberate initial
throughput tradeoff, not a guarantee of large-channel scalability.

Every write of a room — a send, a membership change, a reaction, an edit or a
deletion — locks the room row `FOR UPDATE`, so the writes of one room form one
queue in arrival order and the recipients of a change are exactly the members
at its commit. A shared room lock would let new reactions join the current
holders ahead of a waiting send, which could then wait without bound while
members keep reacting. A reaction then locks the message's reaction state row,
which numbers the changes of one message with `reactions_version`.

An edit or deletion reads membership in a fresh statement after the room lock
and then locks the message row `FOR UPDATE`. A deletion erases reactions
without a reaction landing between the erase and the commit, and a later
reaction finds the tombstone. Edits of one message are compared with its
revision under the lock.

A reply is a send: it takes the room lock `FOR UPDATE`, then locks its root
row, checks that it is a top-level undeleted message of the room, and counts
the reply into it before the commit. Edits, deletions and reactions take the
room `FOR KEY SHARE` and therefore wait for it, so a root deleted meanwhile is
seen by a reply that waited, and a deletion never interleaves with the count.
A composite foreign key `(room_id, thread_root_id)` keeps every reply in the
room of its root. A thread page reads membership, the root and the replies in
one repeatable-read read-only snapshot without locks, using a partial index on
`(thread_root_id, sequence)`.

A new message is announced
through Redis Pub/Sub and delivered over WebSocket, see
[Real-time events](realtime.md); no NATS event is published.
