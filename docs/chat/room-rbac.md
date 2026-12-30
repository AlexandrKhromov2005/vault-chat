# Room RBAC: plain-channel member roles

This increment adds an upper-layer member role API on top of the existing
storage-backed role checks. Ownership remains derived from `rooms.owner_id`;
the only stored roles are `member` and `moderator`.

## Trust boundary and scope

- The actor is always derived from the verified bearer token in the Chat gRPC
  handler (`authorization: Bearer <access token>` through Auth's
  `ValidateToken`). No request body, path, header or protobuf field can supply
  an actor ID.
- The target user ID, room ID and role are validated by the service layer.
  Actor, room and target must be canonical nonzero UUIDs. The role string must
  be exactly `member` or `moderator` (case-sensitive); `owner` cannot be
  assigned. An invalid role returns `INVALID_ARGUMENT`.
- Role management applies only to plain channels (`kind='channel'`,
  `encryption_mode='plain'`). Direct dialogs and E2EE channels deny role
  changes. In E2EE channels a stored value is never elevated into visible
  moderator rights; the roster reports `member` for nonowners, and the owner
  is still derived from `rooms.owner_id`.
- The owner is the single management authority for roles and removals. A
  plain-channel moderator may add ordinary members, but cannot change roles,
  remove members, or grant moderator rights. Ownership cannot be assigned,
  transferred, removed or left through this increment (`FAILED_PRECONDITION`
  for owner removal/leave).
- Role changes lock the room row and authorize and write in one transaction.
  Storage checks membership and plain-channel ownership under that lock, so a
  concurrent removal, role change or send serializes with it. Repeating the
  same role is an effective no-op (`changed=false`).

## Actor, role, action and resource table

| Actor (verified token) | Role / condition | Action | Resource / scope | Result |
| --- | --- | --- | --- | --- |
| Channel owner | Derived from `rooms.owner_id`; plain channel | `SetMemberRole` | Existing member in that room | Allowed; `member` or `moderator` only; returns `changed` |
| Channel owner | Derived from `rooms.owner_id`; plain channel | `AddMember` | Plain channel | Allowed; adds an ordinary `member` idempotently |
| Channel owner | Derived from `rooms.owner_id`; any channel | `AddMember`, `RemoveMember` | Channel | Allowed; nonmember removal is idempotent |
| Plain-channel moderator | Stored `role='moderator'` in a plain channel | `AddMember` | Plain channel | Allowed for an ordinary new member; does not grant management rights |
| Plain-channel moderator | Stored `role='moderator'` | `SetMemberRole`, `RemoveMember` | Channel | Denied (`PERMISSION_DENIED`) |
| Ordinary member | Stored `role='member'` | `SetMemberRole`, `RemoveMember`, `AddMember` | Channel | Denied (`PERMISSION_DENIED` for management; member add is owner/moderator only) |
| Nonmember / absent room | No membership or room does not exist | Any room operation | Room | `NOT_FOUND` (hides room existence) |
| Any actor | No valid bearer identity | Any protected RPC / REST route | Room | `UNAUTHENTICATED` (gRPC) / `401` (Gateway) |
| E2EE channel member | Any stored internal value | `SetMemberRole` | E2EE channel | Denied (`PERMISSION_DENIED`); moderator role has no effect |
| Direct dialog participant | Dialog participant | `SetMemberRole`, `RemoveMember`, `LeaveRoom` | Direct room | Denied (`PERMISSION_DENIED`) |

## Storage migration and default privilege

Migration `0011_room_member_roles` adds `room_members.role` as
`TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'moderator'))`.
Existing memberships therefore receive the ordinary `member` role: the
migration grants no default moderator or owner privilege. Ownership continues
to come only from `rooms.owner_id`, not from `room_members.role`. The down
migration drops the column and returns to owner-only membership management.

The roster (`ListMembers` / `GET /api/v1/rooms/{room_id}/members`) reports the
effective role as `owner`, `moderator` or `member` (direct participants and
nonowner E2EE channel members report `member`). The gRPC `Member` message adds
`string role = 3` for backwards compatibility; older responses omit the field
and Gateway omits the JSON `role` key when empty. Existing fields and routes
are unchanged.

## Audit

After a committed, effective role change (`changed=true`), Chat logs one INFO
event:

- message: `room member role changed`
- canonical `actor_id`, `room_id`, `target_id`
- `role` (`member` or `moderator`)
- `outcome`: `success`
- `request_id` when the request context carries one

No log event is emitted for an idempotent no-op (`changed=false`) or a failed
request. The event deliberately contains no access tokens, usernames, room
names or message bodies.

## Representative REST examples (synthetic data)

All identifiers below are synthetic examples; replace with real UUIDs from
Auth. Every request requires `Authorization: Bearer <access token>` on the
existing protected Gateway pipeline.

Promote an existing member to moderator:

```http
PUT /api/v1/rooms/11111111-1111-4111-8111-111111111111/members/22222222-2222-4222-8222-222222222222/role
Content-Type: application/json
Authorization: Bearer <access token>

{"role":"moderator"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"changed":true}
```

Repeat the same request idempotently:

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"changed":false}
```

Return the member to the ordinary role:

```http
PUT /api/v1/rooms/11111111-1111-4111-8111-111111111111/members/22222222-2222-4222-8222-222222222222/role
Content-Type: application/json

{"role":"member"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"changed":true}
```

Invalid role (`owner`, wrong case, missing or unknown fields) is rejected with
a generic `400`:

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{"error":{"code":"invalid_argument","message":"invalid member role"}}
```

Roster responses include the role, while older servers without the field still
parse because it is omitted when empty:

```http
GET /api/v1/rooms/11111111-1111-4111-8111-111111111111/members
```

```json
{"members":[
  {"user_id":"11111111-1111-4111-8111-111111111111","joined_at":"2026-10-15T09:00:00Z","role":"owner"},
  {"user_id":"22222222-2222-4222-8222-222222222222","joined_at":"2026-10-15T09:05:00Z","role":"moderator"}
],"next_cursor":""}
```

The gRPC RPC is `SetMemberRole(SetMemberRoleRequest{room_id,user_id,role})`
returning `SetMemberRoleResponse{changed}`. It is internal to Chat/Gateway;
there is no caller actor field in the protobuf.
