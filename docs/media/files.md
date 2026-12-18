# Private room attachments

Media owns a PostgreSQL metadata database and a private S3 bucket. Auth verifies
access tokens; Chat authorizes the current room member. Neither client-supplied
actor IDs nor knowledge of a file UUID grant access.

## HTTP API

1. Upload one multipart field named `file` to
   `POST /api/v1/rooms/{room_id}/files` with a bearer token. A complete upload
   returns `201` and `file_id`, `room_id`, `owner_id`, `filename`, `content_type`,
   `size`, `created_at`. Do not retry an ambiguous upload automatically: upload
   itself has no idempotency key.
2. Send `attachment_ids: ["<file_id>"]` alongside `client_message_id` and optional
   `text` to the existing message endpoint. Up to five distinct files are allowed;
   each must belong to this room and have been uploaded by the sender. Empty text
   is allowed with attachments; whitespace-only text is rejected.
3. Read metadata at `GET /api/v1/files/{file_id}` and bytes at
   `GET /api/v1/files/{file_id}/content`. Every new request checks current
   membership. Removing a member blocks subsequent downloads; an already started
   download is not revoked midway.
4. For PNG/JPEG, read the asynchronous `p320` render at
   `GET /api/v1/files/{file_id}/preview`. It returns a private baseline JPEG,
   at most 320 pixels per side and 256 KiB, or `404` while no render is ready.
   The same live membership check applies; the original remains unchanged.

Media accepts only plain rooms (`PLAIN` and legacy `UNSPECIFIED`) until #200.
E2EE (`E2EE_V1`) and unknown/future room modes are rejected server-side with
`FAILED_PRECONDITION` (`409` over HTTP) before reading an upload body or creating
pending/ready metadata, an object, or a `preview_jobs` row. Metadata, download
and preview requests also fail closed, and malformed room responses are never
treated as plain. Plain-room upload, download and preview behavior is unchanged.
This does not add encrypted attachment support or a production rollout.

For example, after obtaining a token and room ID:

```sh
curl --fail -H "Authorization: Bearer $TOKEN" \
  -F 'file=@notes.txt' "http://localhost:8080/api/v1/rooms/$ROOM_ID/files"
```

Files are immutable. Message retries compare exact text and the ordered list of
attachment IDs; changing either returns `409`. References survive history,
catch-up and `message.created` WebSocket events. Text-only JSON responses omit
`attachment_ids` for compatibility. Media downtime blocks new attachment sends,
while ordinary text messages remain available.

## Bounds and storage lifecycle

The maximum file size is 10 MiB. Metadata names are nonempty valid UTF-8 other
than `.`, at most 255 bytes, without leading/trailing whitespace, path
separators, colons, control/format characters (including bidi), or a trailing
dot; object keys are server-generated UUIDs. The allowlist uses content bytes:
PNG, JPEG, PDF and UTF-8 plain text.
Images require a valid header and at most 40 million pixels. Active HTML/SVG roots
are rejected. Signature/header validation is not antivirus scanning or full file
sanitization; clients must not render untrusted files inline.

Names returned by upload, metadata and download always have an extension
matching the detected type: `.png`, `.jpg`/`.jpeg`, `.pdf` or `.txt`. A mismatched
extension gets the safe extension appended (for example `manual.js.txt`). Unsafe
or overly long legacy names become `attachment.<extension>`. This also protects
previously stored files without rewriting their immutable records; the browser
client receives the safe name through metadata as well as Content-Disposition.

Downloads set `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`
and `Cache-Control: private, no-store`. No public or presigned object URL is
returned. A bucket policy makes Media startup fail; the dedicated development
bucket is provisioned private by a separate S3 initialization job. Media uses a
bucket-scoped user with object read/write/delete and bucket metadata permissions;
it cannot create other buckets or administer users. For another S3 provider, configure private ACLs and
public-access blocking at the provider as well.

Media buffers at most 10 MiB of content per upload, permits 16 concurrent uploads,
uses 64 KiB data frames. HTTP and streaming RPC transfers have a five-minute
total budget and require progress within 30 seconds. The short storage commit
inside Media remains bounded by 30 seconds. Gateway permits eight uploads
per instance, at most two per authenticated user (`429` for that user's excess),
and applies its usual authentication, IP/user rate limits, CORS and
a separate file transfer budget; JSON retains its 10-second budget. Only the upload route has the larger body
allowance; ordinary JSON keeps its existing limit. Oversized files return `413`;
invalid/unsupported files and extra multipart parts return `400`.

Before writing a blob, Media inserts a pending row. It publishes the row only
after S3 succeeds and Chat confirms membership again. Pending rows are invisible.
On known failures Media attempts to clean up both stores, but cleanup is not
guaranteed: a failed discard may leave a pending row and blob for the periodic
sweep to retry. Uncertain publication outcomes keep the blob so a committed row
cannot point at deleted content. A worker runs every five minutes, reclaiming at
most 100 pending uploads older than an hour. Completed
files are retained, including files not yet attached to a message. Quotas,
retention, deletion and malware scanning remain future work.

Image publication also atomically enqueues a `p320` preview job. With
`MEDIA_PREVIEW_GRPC_ADDRS` unset, rendering stays disabled. Set it to at most two
mTLS preview worker endpoints to enable two bounded scheduler slots, retries,
missing-job sweeps and immutable-object garbage collection. Rendering failures
never remove or replace the original file. Queue size and oldest-job age are
exported by Media metrics. The HTTP endpoint and web placeholder are available
when the preview overlay is enabled; without a ready render the endpoint is 404.

## Development stack

Compose starts four applications, three independent PostgreSQL instances, Redis
and S3. Chat dials Media lazily, so startup dependencies do not form a cycle:
Chat starts before Media; Gateway waits for Media. Local `go run` addresses and
credentials are listed in `.env.example`. To run Media against Compose's database,
run it inside Compose; its PostgreSQL port is not published.

`Dockerfile.minio` builds official source commit
[`7aac2a2c5b7c`](https://github.com/minio/minio/tree/7aac2a2c5b7c) via a pinned
Go module version and includes its AGPL license. This is a development fixture:
[community MinIO is source-only and no longer maintained](https://github.com/minio/minio#readme).
A maintained S3 provider is required before production. The local S3 endpoint
uses plaintext. Local development RPC supports the optional [mTLS overlay](../mtls.md);
VPS requires mTLS by default.

## Verification

```sh
go test -race ./...
VAULT_CHAT_TEST_MEDIA_DATABASE_URL='<dedicated postgres URL>' \
VAULT_CHAT_TEST_MEDIA_S3_ENDPOINT=127.0.0.1:9000 \
  go test -race ./internal/media/storage
VAULT_CHAT_COMPOSE_GATEWAY_URL=http://127.0.0.1:8080 \
  go test -tags compose -count=1 ./tests/compose
PYTHONDONTWRITEBYTECODE=1 python3 tests/compose/preview_stack_acceptance.py
```

The S3 integration fixture uses `minioadmin` development credentials. The Compose
scenario covers upload, attachment-only send, retries, WebSocket, history,
download, outsider denial, foreign room/uploader rejection, removal of a member,
unsupported content and files above the limit.
