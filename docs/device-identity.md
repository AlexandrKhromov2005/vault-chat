# Device identity enrollment

This backend slice implements authenticated Ed25519 device identity enrollment,
owner-only lookup and permanent revocation in Auth, its database, the Auth gRPC
API and Gateway REST. The Web Account Security identity flow and Android device
identity flow (local crypto/storage, REST orchestration and Compose UI) are
described below; they are client slices for #199, not a rollout of product E2EE
or client encryption. MLS state, KeyPackages, message encryption,
verified-device claims and production activation remain outside these
slices; the shared Rust core exports canonical DeviceLink/DeviceList decoding
and the explicit trust state machine described below. Web and Android protected trust
storage and distribution orchestration are described in a dedicated section.

## Canonical statement

A device proves possession of its Ed25519 private key by signing exactly one
canonical, domain-separated statement:

```text
"vault-device-enroll-v1"
|| field(audience)
|| field(user_uuid)
|| field(device_uuid)
|| field("ed25519")
|| field(challenge[32])
|| field(public_key[32])

field(b) = uint32_be(len(b)) || b
```

- `audience` is the fixed server/JWT audience `vault-chat-auth`, the same issuer
  identity enforced for Auth JWTs. It is not accepted from the request.
- `user_uuid` and `device_uuid` are canonical lowercase hyphenated UUID strings
  (36 ASCII bytes each).
- The algorithm marker is always the fixed ASCII string `ed25519` (7 bytes).
  Requests have no algorithm field and cannot select another algorithm.
- `challenge` is the raw 32-byte random challenge returned by challenge issuance.
- `public_key` is the raw 32-byte Ed25519 public key. Auth rejects non-canonical
  point encodings and small-order points before signature verification; the
  standard `ed25519.Verify` alone does not provide that enrollment invariant.
- The signature is the standard 64-byte Ed25519 signature verified by Go
  `crypto/ed25519`.
- Inputs are bounded; the canonical statement is bounded to 2048 bytes, the
  audience to 512 bytes and access tokens on these routes to 2048 bytes. Gateway
  enforces the token bound before forwarding it to Auth for validation.

Private keys never leave the device and are never sent to or stored by Auth,
Gateway, logs or backups. Only the public key is stored.

## Flow and storage

1. `POST /api/v1/devices/enrollment/challenge` (gRPC
   `BeginDeviceEnrollment`) authenticates the access token and active login
   session, validates the device UUID and 32-byte public key, and returns a
   random 32-byte challenge with its expiry and the fixed audience. Auth stores
   only `SHA-256(challenge)` in `device_enrollment_challenges`, bound to
   `user_id`, the login session family (`session_id`), `device_id`,
   `public_key` and `audience`. The challenge expires after five minutes. There
   is at most one outstanding challenge per `(session_id, device_id)`; issuing
   a new one replaces the previous challenge. Expired challenges for the user
   are pruned on issuance.
2. `POST /api/v1/devices/enrollment/complete` (gRPC
   `CompleteDeviceEnrollment`) authenticates the same session family, verifies
   the standard Ed25519 signature over the statement, and atomically validates
   and consumes the hashed challenge matching every binding. Inside the
   per-user session lock, it also re-checks the live session, enforces conflicts,
   limit and revocation, and inserts the device record.
3. `GET /api/v1/devices/{device_id}` (gRPC `GetDevice`) returns one record owned
   by the caller, including revocation state. Foreign devices are
   indistinguishable from absent ones (`404`).
4. `DELETE /api/v1/devices/{device_id}` (gRPC `RevokeDevice`) permanently
   revokes one record owned by the caller and deletes outstanding challenges for
   that device. Repeating revocation of the owner's device is idempotent.

`devices` has primary key `(user_id, device_id)` and a global unique constraint on
`public_key`: one Ed25519 identity key cannot be enrolled under multiple device
IDs or accounts, including after revocation. A database trigger rejects changes
to owner, device UUID, algorithm, public key, enrolling session or creation time
and rejects un-revoking or changing an existing revocation timestamp. A revoked
record remains reserved for the lifetime of its user record and cannot be
re-enrolled by retry or a new challenge; deleting the user still cascades to the
user's records. `enrolled_session_id` is historical audit metadata without a
session FK, so session deletion cannot erase an identity. The Auth runtime role
has `SELECT`, `INSERT` and `UPDATE` but not `DELETE` on `devices`; it can revoke
through the repository but cannot directly delete a tombstone.

### Idempotency and concurrency

- A completion for an existing active `(user, device)` with the identical public
  key and a valid signature is idempotent and returns the existing record
  without consuming another challenge.
- A different public key for an existing device returns `AlreadyExists` /
  `409` (`already_exists`), and a revoked record returns
  `FailedPrecondition` / `409` (`failed_precondition`) before any key change.
- A new device must present an unexpired, unconsumed challenge matching user,
  session, device, key and audience; all other failures return the same generic
  invalid-proof error (`FailedPrecondition` / `409`), including replay, expiry
  and wrong binding.
- All completion, challenge issuance and revocation transactions take the
  existing per-user session advisory lock (`auth.sessions:<user_uuid>`), which
  also serializes logout, revoke-all and push-token changes. Concurrent identical
  completions produce one row; concurrent conflicting keys produce exactly one
  winner and one conflict; concurrent revocations are idempotent.
- At most 16 non-revoked devices are allowed per user. Revoked records remain but
  do not count toward the active limit.

## Trust boundaries and resource budgets

| Boundary | Rule |
|---|---|
| Gateway → Auth | Gateway rejects bearer tokens over 2048 bytes before validation, limits enrollment request bodies to 8 KiB and forwards the authenticated raw token. It only decodes strict standard base64 and rejects empty/invalid fields before Auth. Auth remains authoritative for identity, session, signature and state. |
| Client → Auth | Every field is untrusted. Device UUIDs are canonicalized nonzero UUIDs, public key/challenge/signature lengths are exact, and the algorithm is fixed. No request field selects an algorithm or audience. |
| Auth → DB | Challenge lookup/consumption, active-device counting, insert and revocation are transactional under one per-user lock; uniqueness and immutability constraints back up application checks. Raw challenges are never persisted or logged. |
| Responses/logs | Challenge, key and signature values are not logged; errors are fixed public messages. Device endpoints set `Cache-Control: no-store`. |

Failure behavior:

- Missing, invalid, expired or revoked access token: `Unauthenticated` / `401`.
- Malformed UUID, base64, key, challenge or signature length: `InvalidArgument` /
  `400`; oversized JSON body: `413`.
- Invalid signature, wrong user/session/device/challenge/audience, expiry or
  replay: `FailedPrecondition` / `409`, with no device or challenge side effect.
- Conflicting key: `AlreadyExists` / `409`; revoked device or 16-device limit:
  `FailedPrecondition` / `409`.
- Absent or foreign-owned device for get/revoke: `NotFound` / `404`.
- Auth not configured for device storage: `Unavailable` / `503`.
- Database outage: wrapped internal error (`Internal` / `500`), never a domain
  error such as not-found, conflict or invalid proof.

## Web Account Security identity flow

The browser client has a focused Account Security flow for one
server/account/browser profile. A dedicated same-origin module Worker owns key
generation, signing and IndexedDB access; the page receives only public values,
the fixed 64-byte signature and explicit protocol states. The private Ed25519
key is stored as a non-extractable `CryptoKey` and is never exported, sent to
the page or network, logged, put in Web Storage or included in errors. The UI
shows the public key's SHA-256 fingerprint and explicit unsupported, local,
registered and error states, calling it an encryption identity rather than a
verified device or encrypted messages. The Gateway CSP adds
`worker-src 'self'` without `unsafe-eval`.

Every setup, retry, reconcile and forget operation acquires an origin-wide Web
Lock keyed by server/account. A new local key and device metadata are committed
in one IndexedDB transaction before any server request; retries reuse the same
device ID/key with fresh challenges. A lost completion response reconciles
through `GetDevice`; conflicts, revocation, corrupt or missing local keys never
silently rotate under the same device ID. Forget deletes the local key and
retains only a public tombstone before calling `DELETE`; a network failure is
shown as revocation pending and is retried only by an explicit operation.
Requests use the API transport's bounded timeout, Worker messages are capped at
4 KiB, and there is no background or unbounded retry. These are properties of
the current browser profile, not claims about copied browser profiles,
hardware-backed keys, MLS state, KeyPackages, message encryption, device
link/list, Android or production rollout.

## Android device identity crypto, storage, REST and UI

The Android slice implements canonical Ed25519 keys and signatures, persistent
local storage, REST orchestration through `SessionDeviceIdentityApi` and
`DeviceIdentityManager`, and a focused Compose screen opened from the rooms
account menu. It does not implement MLS, KeyPackages, encrypted messages,
DeviceLink/DeviceList, verified-device claims or production rollout, and the
screen's identity is not a claim that a device is verified or that messages are
encrypted.

Android's supported API range starts at 26 and does not provide a portable,
direct Android Keystore Ed25519 API across that range. The implementation
therefore uses the pinned `org.bouncycastle:bcprov-jdk18on:1.87` lightweight
Ed25519 classes without registering a JCA provider. A random 32-byte seed is
kept in an encrypted file, **not** in a hardware-backed Ed25519 private-key
object. The wrapping key is a separate per-server/account AES-256-GCM key in
Android Keystore, using the existing `KeystoreSessionCipher` primitive. This
distinction must remain explicit: the Ed25519 seed is encrypted at rest, but is
not claimed to be non-extractable hardware Ed25519 key material.

Each account has one file of at most 4096 bytes under
`noBackupFilesDir/device-identity`; its name and Keystore alias are derived
from a domain-separated SHA-256 hash of server and account. The strict JSON
contains public metadata and `encrypted_seed`. The AAD binds the format
version, canonical server, user/device UUIDs, raw public key, SHA-256
fingerprint, state and enrollment timestamp. The manifest already sets
`allowBackup="false"` and excludes all app data from cloud backup and device
transfer.

- Creation generates a random nonzero device UUID and seed and atomically
  persists them before returning. Reload or repeated creation returns the same
  identity. The derived public key must match the metadata on every read.
- A temporary file is flushed, fsynced and atomically renamed. Sixty-four
  process-wide Mutex stripes and a nonblocking OS file lock serialize owners;
  cross-process contention is a transient storage error, never a second key.
- `local` becomes `registered` by re-encrypting the same seed under the new
  authenticated state. Signing always uses the fixed enrollment statement and
  audience. Corrupt, truncated, oversized, wrong-account, wrong-AAD or
  unreadable-key storage fails closed and is never deleted or silently rotated.
- Forget first replaces the seed with an authenticated empty-plaintext
  `revocation_pending` tombstone, before any network revocation. Only after a
  successful owner revoke may cleanup delete the file and then its wrapping
  alias. If alias destruction fails after file deletion, an explicit repeat
  finishes cleanup without requiring the erased seed.
- Secret seeds are excluded from public identity values, `toString`, errors and
  logs. Temporary seed arrays are cleared where practical; this is not a claim
  that the JVM or native library can erase every historical copy.

### REST orchestration and UI

`AppContainer.deviceIdentity(signedIn)` wires
`DeviceIdentityStorage.forAccount(context, canonicalServer, userId)` to
`SessionDeviceIdentityApi(sessionManager, signedIn)` and `DeviceIdentityManager`
for that exact `SessionState.SignedIn`; operations fail once that session object
is no longer current. `DeviceIdentityOperations` is the small interface
implemented by `DeviceIdentityManager` and by UI test fakes.

`DeviceIdentityViewModel` uses the session-scoped `viewModelScope` and runs only
explicit operations: initial reconcile/refresh, setup, retry, reconcile and
forget. There is no background polling, automatic retry or silent key rotation.
Failures map to fixed public errors without displaying or logging public keys,
seeds or raw server messages; the local public metadata is re-read so the
existing fingerprint stays visible.

The Compose screen is reachable from the rooms screen account menu and uses the
existing navigation/back pattern. It shows none, local, registered,
`revocation_pending`, loading, busy and error states in Russian; explains that
this is an encryption identity only, not a verified device or encrypted
messages; displays the full SHA-256 fingerprint as selectable grouped text;
offers setup/retry, reconcile and forget as appropriate; disables conflicting
setup/forget actions; requires confirmation before forgetting; treats pending
revocation as an explicit retry; and keeps local identity/fingerprint metadata
visible when reconcile or network operations fail. These remain properties of
this app/account profile, not claims about copied backups, hardware-backed
Ed25519 keys or production rollout.

## Device trust core exports

The shared Rust core exports the canonical DeviceLink/DeviceList wire helpers
and the explicit trust state machine through UniFFI and WASM:
`decodeDeviceLink` / `decode_device_link_wasm`, `decodeDeviceList` /
`decode_device_list_wasm`, `trustBootstrap` / `trust_bootstrap_wasm`,
`trustAcceptAdd` / `trust_accept_add_wasm`, and
`trustAcceptRevokeOrUpdate` / `trust_accept_revoke_or_update_wasm`.
`trust_accept_update` is intentionally not exported; callers choose Add or
Revoke/Update explicitly.

Decoding validates canonical wire and signatures but is not trust and does not
create or update trust state. The first trust state is explicit local input to
`trust_bootstrap`, never TOFU from a server response; server wire is untrusted
until accepted locally, and the `now` parameter is caller-supplied local time.
Trust wrappers take and return opaque canonical JSON state text without parsing
or re-serializing it, and failures use a typed UniFFI-compatible error whose
Display is the fixed generic `invalid trust operation` without crypto or
storage details. The JSON state is serialization, not encryption: clients must
store it in protected storage and serialize updates per user with
compare-and-swap on the accepted version. The Rust core enforces its wire/JSON
input budgets after receiving values, so FFI callers must bound inputs before
copying strings across the binding boundary. Both clients use the same Rust state machine.

## Web protected DeviceTrust storage and distribution

The existing same-origin module Worker owns both the non-extractable enrollment
key and device-trust operations. Trust uses a separate IndexedDB database,
`vault-device-trust` schema 2, with `accepted` and `pending` stores. Records are
isolated by canonical server, signed-in account and subject user. Opening or
upgrading this database never rewrites the version-1 identity database or its
CryptoKey records.

- `GET` preview strictly validates bounded REST metadata and calls only WASM
  decode exports. Decode never writes accepted or pending state. Bootstrap is
  explicit local input; Add and Revoke/Update are separate explicit operations.
  There is no TOFU from a server response or inference of Add from link presence.
- Accepted state remains exact opaque canonical JSON. The Worker extracts only
  top-level user/version with lossless decimal scanning and never round-trips
  the state through JS numbers. The raw REST parser preserves u64 versions above
  `Number.MAX_SAFE_INTEGER`; direct string versions remain invalid. Unsigned
  publication JSON is assembled by appending signatures as text, preserving
  large timestamps and list versions.
- Accepted updates use the existing origin/account Web Lock plus an IndexedDB
  read/compare/write transaction on the exact base state/version. Concurrent
  transitions have one winner. Storage, malformed wire, wrong user/signature,
  rollback, skipped version, replay and revoked-signer failures leave accepted
  state unchanged. Local status remains available during a GET outage.
- Local Add publication generates signing payloads in WASM and signs them with
  the registered non-extractable WebCrypto identity inside the Worker. Peer
  signatures are validated by WASM assembly; private keys never cross the Worker
  boundary. The exact validated candidate and wires are durably staged in
  `pending` before `PUT /api/v1/devices/trust`; accepted state is not advanced by
  preparation.
- A successful matching PUT, or an exact-wire GET reconciliation after a lost
  response, atomically commits pending accepted state and clears pending. A
  different remote version/wire, conflict, malformed response or commit failure
  leaves pending for an explicit identical-byte retry. There is no background or
  unbounded retry. Publication above the largest exactly representable JS JSON
  integer is rejected explicitly rather than rounded; lossless reads and local
  acceptance still support the full Rust u64 range.

Resource limits are 64 KiB per decoded wire (131072 lowercase hex characters),
256 KiB per opaque state or unsigned JSON input, 614400 bytes per trust Worker
message/reply, and the existing 280-KiB REST body limit. Existing identity
messages retain their separate 4-KiB limit. Worker and HTTP timeouts are bounded.

The Worker lazily loads only same-origin `/app/e2ee/vault_e2ee.js` and its WASM;
missing or mismatched assets disable trust operations without breaking identity
enrollment. Generated artifacts are ignored. Run
`scripts/dev/test-web-device-trust.sh` with pinned Rust 1.94.0 and wasm-pack
0.15.1 to build them, run real WASM/Chrome acceptance, and copy the browser
assets into `web/static/app/e2ee/` before building a Gateway that serves trust.
The Gateway CSP permits only narrow `wasm-unsafe-eval` for this compilation, not
broad `unsafe-eval`. Same-origin asset integrity is part of the trusted web
deployment, not protection against a compromised server. Android trust storage,
MLS membership, encrypted-message outbox and production rollout remain outside
this slice.

## Android protected DeviceTrust storage and distribution

Treat Gateway data as untrusted. A captured signed-in session scopes each API
call. GET checks the subject and version against decoded List/Link metadata
and makes no storage changes. Only explicit bootstrap from an independently
trusted state, Add or Revoke/Update can change local trust. The generated
UniFFI binding passes opaque state to Rust without converting its integers to
floating point. REST versions are positive signed 64-bit integers. Local state
and time use unsigned 64-bit values.

One file under `noBackupFilesDir/device-trust` holds the accepted record and
optional pending Add. AES-GCM associated data binds the format, canonical
server, account and subject. The Keystore alias is separate from identity
and session keys. A fixed set of 64 mutexes and a nonblocking file lock
protect full-snapshot compare-and-swap. A synced temporary file replaces
the ciphertext atomically. Missing keys, tampering and lock contention fail
closed. No corrupt record is silently replaced. This provides no protection
against restoring a complete older valid file or deleting app storage.

Publication uses only a matching registered local identity and supplied peer
signatures. Rust builds the signing payloads, verifies the assembled bytes
and computes the next state before any network write. The identity store signs
inside its lock. It never gives the manager the seed. A successful PUT must
match the saved subject, version and both wires. A broken connection allows
one matching GET. Conflicts, mismatches and failed writes retain pending bytes
for explicit retry. Unresolved conflicts require investigation. There is no
automatic trust reset or background publication.

Budgets are 64 KiB per decoded wire, 256 KiB per state or unsigned JSON input,
786560 bytes per encrypted file and 30 seconds for a preview or a PUT with its
optional reconciliation. The shared Gateway response cap is 1 MiB. A session
change prevents further requests and is checked before local replacement.
The separate [Android acceptance instructions](../android/README.md#device-trust)
cover the real Rust vectors, concurrent stores, malformed data, unavailable
storage, retries, Retrofit and the instrumented Keystore smoke test.

## Acceptance tests

Unit and fuzz tests cover canonical statement encoding and domain separation,
standard Ed25519 verification, rejection of a forged small-order identity proof,
malformed/oversized input and request fields, token rejection before Gateway
forwards them, unauthenticated access, token ordering before input, dependency
error mapping, and service/handler/gateway authorization and error statuses.

PostgreSQL integration tests in `tests/integration/auth_device_repository_test.go`
cover raw-challenge non-storage and hashing, challenge TTL, cross-user,
cross-session, cross-device, cross-key, cross-audience and wrong-challenge
bindings, replay and single-outstanding replacement, expired-challenge pruning,
idempotent retry, conflicting keys, permanent revocation and database
immutability trigger, session-deletion preservation, the 16-device limit,
concurrent identical completions observed queued on the advisory lock,
concurrent conflicting keys, concurrent revocation, runtime-role DML and denied
tombstone deletion, and database-outage error preservation for every write/read
operation.

Device trust distribution integration tests additionally cover opaque List/Link
wire budgets, version-1 bootstrap, identical retries, monotonic updates,
rollback/skip rejection, direct-DML INSERT/UPDATE guards, per-user isolation,
concurrent identical and conflicting publications, runtime-role deletion denial,
and database outages. Auth does not verify these opaque blobs; client Rust core
verification remains mandatory. Internal gRPC Publish binds state to the access
token owner, while Get allows any authenticated caller to read a canonical target
user UUID. Fixed status mappings cover invalid input, conflict, not found,
unauthenticated and unavailable outcomes. Gateway exposes
`PUT /api/v1/devices/trust` and `GET /api/v1/users/{user_id}/device-trust` with
strict lowercase even-length hex, a 280-KiB body cap and 64-KiB wire caps.
The Web Worker and orchestration tests cover protected accepted/pending storage,
per-server/account/subject isolation, exact opaque u64 state, concurrent CAS,
explicit Add/Revoke, preview-without-trust, external WebCrypto signatures,
pending publication, response loss, conflicting/different remote state and
commit failure with identical retry. Rust core and WASM/Kotlin binding tests
cover deterministic Link/List vectors, exact canonical bootstrap/Add/Revoke
state including challenge tombstones, and rollback, replay, wrong signature/user,
malformed and oversized rejections with fixed generic trust errors.
Web Node tests also retain the fixed Go/Web enrollment statement vector,
same-key retries, concurrent lock serialization, wrong/revoked keys, corrupt
storage, bounded messages, forget-before-revoke and Account Security states.

`scripts/dev/test-web-device-trust.sh` builds the ignored Node/browser WASM
packages, runs Rust and real-WASM Worker/publication acceptance, then runs the
browser runner below. The acceptance files are committed but are separate from
the self-contained default `web/test/*.test.mjs` suite, so a clean core CI
checkout does not depend on generated artifacts.

`PYTHONDONTWRITEBYTECODE=1 python3 web/test/device_identity_browser_acceptance.py`
additionally runs the production Worker, IndexedDB, Web Locks and WebCrypto in
headless Chrome/Chromium. The optional runner requires the Python
`websocket-client` package and uses a private browser profile. By default it
uses a loopback fixture and synthetic API; it verifies the Worker signature in
the browser, concurrent setup sharing one identity, response-loss
reconciliation, idempotent retry and forget/revoke. It also runs the production
Worker with real browser WASM through preview, explicit bootstrap/Add/Revoke and
accepted-state reload on committed vectors. No external service or real
credential is used.

When `VAULT_CHAT_WEB_GATEWAY_URL` and `VAULT_CHAT_WEB_INVITE_DATABASE_URL` are
set, the same runner requires both endpoints to be loopback and loads the
production modules from that Gateway. It registers a unique synthetic user with
an operator-issued test invitation, runs concurrent setup through the real
Auth/Gateway/PostgreSQL path, drops the first successful completion response at
the client wrapper, verifies same-key reconciliation and persisted revocation,
then logs out. It also publishes opaque trust state through the real REST/gRPC
path, checks identical retry, changed-retry and skipped-version conflicts,
round-trips a version-2 Link/List and confirms device revocation does not rewrite
that state. `tests/compose/device_identity_stack_acceptance.py` supplies
disposable fixtures and runs this Gateway mode with one resource-bounded stack.
Tokens, invitations and database credentials are not printed.

Android JVM/Robolectric tests use synthetic data, private temporary directories
and a real JCE AES-GCM cipher standing in for Android Keystore. They cover the
same fixed Go/Web statement vector, the RFC 8032 empty-message signature vector,
strict input/base64 validation, same-key restart, metadata/ciphertext/AAD tamper,
permanent versus transient storage failures, concurrent creation, registered
transitions and authenticated forget/revocation-pending cleanup. ViewModel and
Compose tests use a fake `DeviceIdentityOperations` to cover setup success and
error, refresh error preserving local metadata/fingerprint, forget pending and
success, state rendering/actions, forget confirmation and disabled conflicting
setup actions. These tests do not prove an on-device Android Keystore or real
Gateway enrollment acceptance.
The committed `EncryptedFileDeviceIdentityStoreInstrumentedTest` runs the real
AndroidKeyStore wrapping cipher with a unique synthetic account, restart,
signature, tamper/AAD and forget lifecycle, cleaning only its own directory and
alias. Run it on a disposable emulator with:

```bash
./gradlew :app:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=io.github.alexandrkhromov2005.vaultchat.core.device.EncryptedFileDeviceIdentityStoreInstrumentedTest
```

A successful instrumented run supplies on-device Android Keystore evidence.
The browser runner's Gateway mode supplies Web full-stack enrollment evidence;
Android enrollment still uses a fake remote in JVM tests and requires its own
full-stack scenario before that claim is made.

These client slices do not close #199 and do not wire MLS, KeyPackages or
message encryption into product flows, verified devices or production rollout.
Web trust has a Worker/API interface but no broad Account Security redesign;
Android trust is exposed through a session-bound manager without a new UI.
