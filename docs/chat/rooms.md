# Chat room foundation

This increment defines `chat.v1.ChatService`, Chat's PostgreSQL schema and the
internal room service, authenticated gRPC server (`cmd/chat`) and REST routes
through Gateway.
Ownership transfer and public discovery are subsequent increments.

## Identity boundary

The internal service accepts a trusted actor ID. The gRPC handler requires one
`authorization: Bearer <access token>` metadata value, validates it through Auth
and derives the actor from that response. Client actor fields and user-ID headers
are not trusted. Gateway forwards the verified access token; Chat validates it
again so calling Chat directly cannot bypass authentication.

Before creating a dialog or adding a member, Chat resolves the target through
Auth's authenticated `GetUser` RPC. That API returns only ID and username; UUID
validation alone never establishes account existence. Auth failure prevents the
room operation. Request ID propagates through Gateway → Chat → Auth.

Clients find a peer's ID through Auth's `SearchUsers` RPC (Gateway
`GET /api/v1/users?query=`): a case-insensitive username prefix search that
returns the same public fields, excludes the caller, and caps a page at 50.
Chat does not call it; the chosen ID is still resolved with `GetUser`.

Chat owns its own database. User IDs are opaque external references, with no
foreign keys or queries to Auth's tables. Database credentials must restrict each
service to its own database. Apply `migrations.ChatFS` with directory `chat` to the
Chat database, never to the Auth database. `cmd/migrate` applies these migrations in
a separate job. Runtime services have no schema/role
creation privileges. Compose provides a separate `chat-postgres` instance on port 5433. Chat
uses `CHAT_DATABASE_URL`; its unary requests are bounded by
`CHAT_REQUEST_TIMEOUT` (10 seconds by default), including Auth and PostgreSQL.
An earlier caller deadline takes precedence. Local development RPC supports the optional
[mTLS overlay](../mtls.md); VPS requires mTLS by default.

## Room rules

- A direct dialog contains two distinct nonzero user UUIDs and is always private.
  Both participants have equal rights; there is no owner and no operation for
  adding a third participant. Repeated creation in either order returns the same
  room, including concurrent creation. Every operation returning a dialog reports
  both participants, including the caller, in `participant_ids` in UUID order.
  Channels leave it empty; their roster is not part of room metadata.
- Storage records an immutable `encryption_mode` (`plain` or reserved `e2ee_v1`)
  and scopes direct-pair uniqueness by that mode. `Room.encryption_mode` exposes
  the authoritative value as `ROOM_ENCRYPTION_MODE_PLAIN` or
  `ROOM_ENCRYPTION_MODE_E2EE_V1`; `UNSPECIFIED` is reserved for older servers.
  Existing `GetOrCreateDirect` and `CreateChannel` create only `plain` rooms.
  Separate internal gRPC methods `GetOrCreateEncryptedDirect` and
  `CreateEncryptedChannel` create `e2ee_v1` rooms without an optional legacy flag,
  so an old server fails closed with `UNIMPLEMENTED`. They preserve the same Auth
  identity checks, validation, membership and error mapping. Existing Gateway room
  responses expose `encryption_mode` as `plain`, `e2ee_v1` or `unknown`; a missing
  field is the legacy plain contract. The web compatibility shim disables message
  submission, uploads, attachment downloads and Calls for E2EE or unknown modes.
  Android stores the mode with a Room migration 8→9 and disables attach, queueing
  plaintext and starting Calls for the same modes. The ViewModel checks the current
  stored mode before acting, the outbox transaction rejects non-plain rooms and
  the sender rechecks the mode before upload or send. Explicit E2EE creation uses
  `POST /api/v1/rooms/encrypted/direct` and `POST /api/v1/rooms/encrypted/channels`;
  legacy routes never accept a mode flag or silently downgrade. There is still no
  client encryption feature gate or production MLS session storage.
- A channel has one owner, enrolled atomically during creation. Names contain
  1–80 Unicode code points and at most 320 bytes, without control characters or
  surrounding whitespace; they need not be unique. The owner can add members
  idempotently in any channel; in a plain channel a moderator may add ordinary
  members. Adding an existing owner does not change ownership. Membership
  changes are described in [Members](#members) and
  [room RBAC](room-rbac.md).
- Both public and private channels currently require invitation. `private=false`
  reserves discoverability semantics for a later increment, not anonymous access.
- Reading a nonexistent room or a room without membership returns the same
  `ErrNotFound`. Management by a nonmember also returns `ErrNotFound`; an existing
  member without owner rights gets `ErrForbidden`. A direct dialog cannot be
  managed as a channel.
- The repository checks membership and management rights itself; a transport
  cannot authorize a write using a separate, potentially stale membership read.

## Members

All member operations authenticate the caller like other room operations.
Absent rooms and rooms without the caller's membership return `404`
(`NOT_FOUND`).

- `GET /api/v1/rooms/{room_id}/members?limit=50` (`ListMembers`) returns
  `{"members":[{"user_id":"…","joined_at":"…","role":"member"}],"next_cursor":""}`
  to any member, ordered by user ID; `role` is `owner`, `moderator` or `member`
  and older responses may omit it. A direct dialog lists both participants. Paging
  follows the room list rules: default 50, explicit limits 1–100, and the
  cursor is the canonical UUID of the last returned member.
- `DELETE /api/v1/rooms/{room_id}/members/{user_id}` (`RemoveMember`) is
  channel-only and owner-only; other members get `403`, as do direct dialogs.
  Removing a user who is not a member returns `204`, so retries are idempotent.
  The target is not resolved through Auth, so deleted accounts can be removed.
- `DELETE /api/v1/rooms/{room_id}/members/me` (`LeaveRoom`) removes the
  caller from a channel. Direct dialogs cannot be left (`403`). After leaving,
  the caller is a nonmember, so repeating the request returns `404`.

The channel owner can neither leave nor be removed: `409 failed_precondition`
(`FAILED_PRECONDITION` in gRPC). A channel without an owner could never be
managed again; leaving will become possible together with ownership transfer.
`FAILED_PRECONDITION` rather than `PERMISSION_DENIED` reflects that the request
depends on the room's state, not on the caller's rights.

Removal and leaving lock the room row and check the caller's membership and
ownership in the same transaction, like enrollment, so they serialize with
sends and other membership changes. Writes check membership only after the
room lock is held, in a separate statement with a fresh snapshot: a send or
membership change that waited behind a removal sees the removal and fails as a
nonmember, and one that waited behind an invitation sees the new member. Reads
check membership in the same statement as the data they return. A removed
member loses access to metadata, history, sending
and the roster as soon as the change commits, and the room disappears from
their list. A former member can be invited again and then sees the whole
history. The first invitation also grants the complete room history, including
messages and attachments from before the user joined; enrollment time is not a
history visibility boundary.

## Room list

`GET /api/v1/rooms?limit=50` (`ListRooms` in gRPC) returns the caller's rooms:

```json
{"rooms":[{"room_id":"…","kind":"direct","private":true,"created_at":"…",
  "participant_ids":["…","…"],"last_message_at":"…"}],"next_cursor":""}
```

Each item is the room object returned by the other room routes plus
`last_message_at`, the time of the room's latest message, absent when the room
has no messages. Only rooms with the caller's membership are listed.

Rooms are ordered by activity, newest first, then by room ID descending.
Activity is the later of the latest message and the caller's own enrollment.
A channel the caller was just invited to therefore appears at the top even if
it has been quiet for a long time; for other rooms activity starts at creation.
The default limit is 50, explicit limits are 1–100. Request the next page with
the returned `next_cursor` in `cursor`; an empty next cursor means that the
page reached the end at the time of the read. Duplicate or unknown query
parameters and noncanonical cursors or limits return `400`.

Cursors are keyset positions `<activity Unix microseconds>_<room UUID>`,
exclusive of the last returned room. Clients must treat them as opaque; they are
not credentials and every page is filtered by the caller's current membership.
A room with new activity after the first page moves to the top and is not shown
again on later pages, while rooms that were not touched are neither skipped nor
repeated. Fetch the first page again to see newly active rooms.

The latest message is found through the room's message sequence and the unique
`(room_id, sequence)` index, so no activity column is maintained. Each page
sorts all of the caller's memberships; this is adequate for the expected number
of rooms per user and can be replaced by a maintained activity index later.

## Verification

Unit and fuzz tests do not need infrastructure. PostgreSQL integration tests use
`VAULT_CHAT_TEST_CHAT_DATABASE_URL`, a separate disposable Chat database. They
truncate Chat tables; do not point this variable at production data. Auth tests
continue using `VAULT_CHAT_TEST_DATABASE_URL`.

```sh
go test -race ./internal/chat/...
VAULT_CHAT_TEST_CHAT_DATABASE_URL='postgres://review:review@localhost:55435/chat_review?sslmode=disable' \
  go test -race ./tests/integration -run '^TestChat'
```

The migrations create a unique sorted UUID pair and encryption mode for direct
dialogs, a trigger rejecting mode changes, and a membership primary key. A down
migration refuses to discard the mode boundary while E2EE rooms exist. The only
enrollment operations in the repository create both direct participants, create
the channel owner, or add members as an owner. There is no arbitrary membership
write exposed by the service.
