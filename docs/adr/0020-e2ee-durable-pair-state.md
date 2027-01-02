# ADR 0020: durable room-bound pair MLS state

Status: PROPOSED

Date: 2026-12-24

This is a design proposal only. It does not change code, exports, Android
adapters, transport, server behavior, UI, or E2EE activation. Nothing described
here is implemented, deployed, or audited.

## Context

ADR 0012 defines the MLS room context, device trust, and the requirement that
private MLS state, ratchets, and epoch secrets not enter backups or browser
sync. ADR 0019 fixes the native room-bound pair envelope and its canonical
74-byte AAD. The current native `TrustedPairSession` owns an in-memory
`OpenMlsRustCrypto` provider and `MlsGroup`, keeps an opaque externally held
signer, and restores a sealed KeyPackage record through the native codec. Its
state, ratchet, and replay windows are deliberately not durable across process
restarts.

The Android side has useful building blocks but not durable pair state:

- `KeyPackageJournal` keeps pending sealed KeyPackages in a no-backup SQLite
  file, with a process mutex and an OS file lock, `DELETE` rollback journal,
  `synchronous=FULL`, immutable terminal tombstones, and best-effort
  `secure_delete`.
- `TrustStore` stores an authenticated encrypted trust snapshot and uses
  compare-and-write.
- `DeviceIdentityStorage` and `KeyPackageWrappingKeyStore` keep identity seeds
  and wrapping keys under platform-owned storage, with fixed rejection behavior
  and best-effort buffer wiping.
- Current pair join Android code deliberately consumes the journal row before
  calling the native join. A failed native join therefore leaves a tombstone.
- Current pair sessions and receiver objects are in-memory only. They have no
  durable group state, no atomic outbox/inbox, no durable join acknowledgement,
  and no cross-process ownership of a pair state row.

Current native/UniFFI `TrustedPairSession` tests are in-memory synthetic tests,
not production activation, durable lifecycle evidence, or proof that additional
native APIs exist. Durable storage must not weaken the existing fail-closed
behavior. It must not move the identity signing key into Rust, expose arbitrary
state import/export, accept a legacy non-room-bound session, or put private
state on the server.

## Scope

This proposal covers one room-bound direct pair: exactly two members, one
explicit room, one explicit MLS group, the pinned ciphersuite
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, the strict room-context
extension and required capability, and canonical version-1 text envelopes. It
adds no membership/epoch transition engine, multi-device orchestration,
attachments, Web/WASM storage, server API, transport, product UI, or production
activation.

Out of scope are key backup/recovery bundles, browser sync, arbitrary state
transfer, legacy pair migration, hardware-backed rollback counters, and claims
of physical memory or flash erasure. Initial recovery is a new pair attempt
with a new KeyPackage, new group ID, and explicit user/device verification, not
restoration of old ratchet state. Scope or a committed record does not activate
application sending: ADR 0012 requires the post-Welcome Update Commit and
separately authenticated application leaf deadline described below, which remain
membership/epoch lifecycle prerequisites and are not part of this proposal's implementation.

## Decision

### State object and explicit scope

A durable record represents one pair state for an explicit canonical tuple:

- server identifier and account (`user_id`);
- self `device_id` and peer `user_id` plus peer `device_id`;
- explicit nonzero `room_id` and a separate explicit nonzero `group_id`;
- self and peer accepted device-trust versions and active public-key
  fingerprints;
- ciphersuite, room-context/format version, record schema version, and MLS
  state schema/version marker.

None of these fields may be derived from another by fallback. Room and group
remain independent explicit values. The storage path and key alias may be
derived from a hash of the canonical scope, but the full canonical scope is
stored and authenticated in the record so a hashed-path collision, moved file,
or cross-account/cross-room substitution fails closed. Nil, uppercase,
non-canonical, truncated, or unknown identifiers are rejected.

The record is stored under platform-owned, no-backup storage (for Android,
`noBackupFilesDir` with backup/device-transfer exclusion and `allowBackup`
retained false). The platform Keystore owns the wrapping key; the key is never
stored in the database, passed to UI, included in an export, or recreated
automatically when a state row exists without its key. A missing, replaced,
unreadable, or unauthenticated key fails closed.

To satisfy ADR 0012, the pending KeyPackage used for join is consumed
irreversibly and committed in its journal before native restore/join or any
Welcome processing. The KeyPackage journal and the pair-state store need not be
the same database or transaction: the pair install may follow only if it
verifies a durable linkage to the terminal consumed reference (including its
scope and digest), rejects reuse of that reference, and enforces a single pair
install with no competing install. An install without the committed terminal
reference, a second install from the same reference, or a rollback/reuse of the
consumed row is rejected. Pair state and its coupled outbox/inbox rows still
require one atomic transaction in one durable store. The proof-of-concept must
demonstrate this cross-store linkage and crash/restart lifecycle, or use a
same-store protocol with equal guarantees.

### Sealed record, metadata, and deterministic framing

The record consists of bounded canonical metadata and an opaque OpenMLS state
body. The outer format uses fixed-width big-endian fields, explicit lengths,
a single domain-separated version byte, no unordered maps, no duplicate or
unknown fields, and no trailing bytes. It carries at least:

- record schema version and domain label;
- full scope tuple and trust versions/fingerprints above;
- monotonic generation counter;
- pair lifecycle state (`active`, `join-ack-pending`, or bounded terminal
  tombstone/blocked state) and MLS epoch if verified;
- OpenMLS state-format marker and bounded state length;
- a fresh AEAD nonce and ciphertext/tag.

All metadata, including schema version, scope, generation, trust versions, and
record kind, is authenticated as AEAD associated data together with the
platform key's scope and key domain. Finally, AEAD associated data binds row
kind, full scope, row identifier, and generation/version so that a sealed state,
inbox, or outbox record cannot be substituted for another row or generation.

Deterministic metadata framing is distinct from randomized AEAD encryption. The
outer metadata encoder is deterministic for a given logical record's plaintext
header, using fixed-width big-endian fields, explicit lengths, canonical
ordering, no maps, and no trailing bytes. The AEAD nonce and ciphertext are
randomized per encryption, not derived from the deterministic framing: every
encryption uses a fresh nonce unique for its key, including after retries,
failures, crash recovery, or row replacement; nonce reuse is forbidden. State,
inbox, and outbox records use independent domain-separated keys under the
platform wrapping key, or a formally specified construction with disjoint nonce
spaces and per-key uniqueness. A retry of an already committed record reuses
only its exact committed ciphertext bytes and stored nonce; it never
re-encrypts that record or invents another nonce. The tag authenticates the
associated data plus nonce and ciphertext.

The OpenMLS state body is encrypted and authenticated; it is never returned to
Kotlin/UI and is not accepted from an external string, file, or API. The
proof-of-concept must establish whether the pinned OpenMLS 0.9.2 inner
serialization is canonical and stable. Until proven, the inner bytes are stored
and restored exactly as produced, not re-encoded or compared as a
re-serialization, and are version-pinned.

Outer metadata fields and length fields have hard bounds checked before outer
allocation or database insertion. The initial ceilings are provisional and must
be measured by the proof-of-concept: sealed pair state at most 1 MiB, plaintext
at most 16 KiB, ciphertext/envelope at most 64 KiB, and metadata at most 4 KiB.
Outer framing checks do not make inner OpenMLS bytes trusted or prove they are
safe to allocate: corrupted or unknown inner state is detected only after outer
AEAD authentication and bounded inner parsing/validation, whose allocation-safe
limits the proof-of-concept must establish or fail closed. Outbox, inbox, and
terminal tombstone rows have hard bounds both per pair and per account/overall
store (initially 32 outbox, 64 inbox, and 128 terminal tombstones per pair, plus
measured account/overall ceilings). Exceeding any bound rejects before mutation;
it never truncates, evicts unread inbox data, evicts terminal tombstones, or
falls back. There is no client message ID reuse. If bounded terminal retention
is exhausted, the pair blocks and requires either an explicit new group or an
independent durable sequence/retention mechanism that preserves replay defense
without ID reuse.

Unknown schema/OpenMLS versions, bad authentication tags, malformed outer
metadata, duplicate fields, non-canonical outer encodings, oversized outer
records, and missing or inconsistent rows fail closed. Inner unknown or
corrupted state is rejected only after outer authentication and bounded inner
validation, not claimed to be caught before allocation. There is no
reset-to-generation-zero, blind overwrite, arbitrary import/export, or legacy
non-room-bound fallback.

### External signer

The device identity signing key remains opaque and externally held by the
platform signer, as in the current `PairSessionSigner` contract. The durable
record contains only public identity binding and MLS state, not the device
seed or a serialized signer. Restore operations call the external signer for
the exact bounded MLS payload; the native core checks refused signing, payload
length, exactly 64 signature bytes, weak keys, and strict Ed25519 verification
against the bound trusted public key before any commit or release. A signer
failure or identity mismatch leaves committed state unchanged. The
proof-of-concept must confirm that the complete state export contains no
duplicate device signing seed and still works through the external signer
after restore.

### Trust validation and fail-closed rules

Every load, send, decrypt, migrate, and release operation requires the current
protected self and peer trust snapshots to match the record's bound versions,
active devices, and public-key fingerprints. A newer or older accepted version,
pending trust write, revoked or missing device, changed key at the same
version, unavailable/corrupt trust store, or a trust snapshot inconsistent with
the record blocks. There is no automatic trust rebind and no "warn and
continue." Stale or revoked trust leaves the pair blocked/terminal until an
explicit recovery produces a new pair.

Pre- and post-operation snapshot checks do not prevent all concurrent trust
races: the pair store and the separate trust store are not atomically committed
together. This proposal therefore defines a local trust linearization point at
plaintext release and network submission. Those boundaries must be mutually
coordinated with trust-store mutation through a defined lock/use contract: the
final trust check and the handoff of plaintext for release or of exact
committed bytes for network submission occur under a coordination primitive
shared with trust changes. Each release or submission then either observes
current bound trust and linearizes before any later trust change, or is blocked
because a trust change linearized first. The contract covers the
check-to-handoff boundary; network I/O need not occur under the storage lock,
and bytes or plaintext already released or submitted cannot be recalled. A
later trust change must block subsequent release/submission and move the pair
to blocked/terminal recovery.

Under stale trust, no plaintext may be released, no ciphertext may be
submitted, and no candidate state may be advanced. The only permitted durable
mutation for an already-committed row is recording the blocked terminal state;
that row can never release or send. A trust change racing candidate work or
commit may leave a newly committed row stale, but that row is blocked/terminal
and unusable. If the mutually coordinated lock/use contract with the trust
store cannot be implemented and proven in the platform integration, the
unresolved integration is a blocker and no stale-trust guarantee may be
claimed.

### Exclusive ownership and generation CAS

Each pair has one mutable owner at a time:

- an in-process mutex for the canonical pair scope;
- a nonblocking OS file lock under the no-backup directory for cross-process
  exclusion; inability to acquire it fails closed without signer calls or
  state mutation;
- a monotonically increasing durable generation counter in the same database.

The owner loads a committed snapshot at generation `G`, builds a candidate in
isolation, and commits only with a CAS transaction requiring the current row to
still be scope-matched and at generation `G` (and the expected sealed-record
digest). A successful transaction writes generation `G + 1` atomically. A
stale owner, a second process, or a handle whose snapshot changed fails the CAS
and must discard its candidate. Locks are not taken over by timeout or lease
stealing: a stalled owner may block progress; after process death the OS
releases the lock and the next owner reloads from the database. Network I/O is
not performed while holding the storage lock; the short trust/use coordination
at release or submission is separate and defined above.

The generation CAS protects against stale writers and torn local updates. It is
not an anti-rollback mechanism against restoring the whole database or whole
device snapshot (see below).

### Candidate processing and same-database transactions

Committed state is never advanced in place before durability. A process loads a
committed sealed snapshot into a fresh candidate provider, performs the
operation, verifies the result, serializes the candidate state, and seals the
new record. It then uses one database transaction to apply the generation CAS
and write all coupled rows. Only after the transaction is durably committed may
it swap in the new session, send network bytes, or expose plaintext. On any
error, cancellation, lock loss, or uncertain commit outcome it discards the
candidate, wipes temporary buffers best-effort, and reopens from storage under
the lock before deciding whether an operation committed. A storage failure can
therefore leave either the complete old state or the complete new state, never
a half-advanced ratchet or an orphaned coupled record.

### Lifecycle gating and non-activation

A valid scope, trust snapshot, committed pair record, successful Welcome, or
historical delivery ACK does not authorize application sending. Per ADR 0012,
the signed KeyPackage `Lifetime` applies to a KeyPackage-source leaf;
`skip_lifetime_validation` remains disabled and ordinary and last-resort
KeyPackage lifetime, eligibility, and one-time-use rules apply. After Welcome
the recipient must immediately issue an authenticated Update Commit. In pinned
OpenMLS 0.9.2, Update/Commit-source leaves do not carry a renewed signed
`Lifetime`; self-update with unchanged identity rotates the HPKE leaf and MLS
epoch, not an application expiry deadline. The synthetic native test
`recipient_post_welcome_self_update_preserves_room_bound_pair` demonstrates
this rotation and bilateral epoch transition in memory, not production admission.

The application removal deadline must be authenticated and durably bound to
the exact device, room, group, epoch and membership state. The initial deadline
must be no later than the verified original KeyPackage `not_after`; an Update
Commit or ACK cannot extend it automatically. Renewal rules require a separate
reviewed policy and tests. Preserve removal at the earlier of 30 days of
inactivity or 24 hours before the authenticated deadline, with sending blocked
until Remove+Commit when removal is due. An absent, unknown or expired deadline
or lifecycle transition must block sending. Durable application sends require a
verified bilateral epoch transition and current membership, trust and
authorization; a historical observation is not current permission. This proposal
adds no membership/epoch transition engine or application deadline implementation:
until these gates exist and are proven, application sending remains inactive.
The in-memory synthetic native test is not durability, restart or production
lifecycle evidence.

### Owner create and initial Welcome consume/ack

Pair creation by the owner must atomically commit the new pair state and the
exact outbound handshake artifacts (Commit, Welcome, and ratchet tree) before
any of them are sent. Retries send those exact committed bytes; generation of a
handshake is never repeated for a committed record.

For the joiner, ADR 0012's requirement that the ordinary KeyPackage is
consumed before Welcome processing is preserved; the prior candidate-first
replacement is rejected. The sequence is:

1. Read the immutable pending sealed KeyPackage row under scope/trust/eligibility
   checks and hold a protected bounded copy of its sealed bytes only in
   temporary memory.
2. In one journal transaction, change the row to its immutable terminal
   consumed tombstone, clearing wire and sealed bytes, and commit. Only after
   that commit may the candidate package be restored into a fresh native
   provider and the Welcome processed; malformed/failing Welcome, native
   restore/join failure, cancellation, or process crash never restores,
   retries, or reuses the package. No fallback or candidate-first retry is
   allowed.
3. After successful Welcome, room/group/leaf capability, AAD, roster, trust,
   and state validation, in one pair-store transaction insert the initial pair
   state at generation G and the `join-ack-pending` marker, verify the durable
   linkage to the terminal consumed reference, and reject missing linkage, a
   second install for that reference, or any competing pair install.
4. Commit before sending any join acknowledgement or allowing application sends
   or plaintext release.

A crash or failure after the journal consume commit but before the pair install
commit deliberately leaves only the consumed tombstone and no pair state or
acknowledgement; recovery requires a fresh KeyPackage, new group ID, and
explicit recovery, never reuse of the consumed package or replay of the same
Welcome. After the pair install commit, the Welcome and package are never
processed or consumed again. The acknowledgement is an idempotent, non-secret
delivery marker, not a cryptographic proof and not a source of trust or keys.
If the crash happens after install commit and before acknowledgement, only the
exact acknowledgement is retried; a permanently rejected/expired acknowledgement
blocks the pair and requires recovery. Application sends may be gated on
server acknowledgement if the server contract requires it, but no server
acknowledgement can authorize release of private state; lifecycle gating also
applies.

### Recovery

Recovery after KeyPackage consumption, pair commit, or a crash between them is
never a rollback to the pending package, a reused KeyPackage/Welcome, or a
legacy/in-memory session. Loss, corruption, stale/revoked trust, failed
acknowledgement, a crash after consumption before pair commit, or a rollback
suspicion requires an explicit new pair attempt: fresh KeyPackage publication,
new group ID, new Welcome/Add under ADR 0012's device-verification rules, and
no restoration of old ratchet or history. The server provides only normal
routing, public identity/trust records, opaque ciphertext, and non-secret
idempotency/acknowledgement state; it never holds MLS private state, ratchet
secrets, the device seed, the wrapping key, or plaintext, and cannot reconstruct
a lost client.

### Outbox: exact bytes, not a reused ratchet

A user plaintext is first held in protected storage, sealed at rest. On the
first encryption attempt the native core creates a candidate MLS message and
canonical envelope with the external signer. In one transaction with the
generation CAS it commits the new MLS state and an outbox row containing the
exact canonical envelope/ciphertext, client message ID, scope, and epoch/sender
metadata, with no unkeyed plaintext digest. The row's authenticated metadata
binds row kind, scope, id, generation, and key domain. No network call happens
before that commit.

If plaintext equality is needed for deduplication or conflict checks, it may be
computed only inside the authenticated sealed record or with a protected keyed
MAC under a domain-separated key. An unkeyed plaintext hash or digest in the
outbox or any other unprotected row is forbidden because it leaks dictionary
guesses.

After commit, retries always transmit the exact stored encrypted bytes with the
same client message ID. The signer and MLS send operation are never called again
for a retry of that row, and the stored ciphertext/nonce is never re-encrypted
or replaced with a new nonce, so a sender ratchet generation is never reused.
Network submission occurs at the local trust linearization point under the
coordinated lock/use contract; once submitted, bytes cannot be recalled. If the
process crashes before commit, no ciphertext left the device and the old state
and sealed plaintext remain; re-encryption later produces one new candidate
with a fresh nonce. If it crashes after commit, restart finds the outbox row
and retries its exact bytes. A lost response, storage failure while recording
success, or two dispatchers repeating the same committed bytes are resolved by
the server's idempotency contract for that ID, not by creating a new ciphertext.
A definitive conflict or failure leaves the row terminal or failed with a
bounded tombstone, without rolling the committed MLS generation back. A server
409 reporting the same client message ID with different ciphertext is a
protocol conflict, potentially indicating a stale/cloned owner; block the
pair pending explicit recovery rather than automatically continuing or
resending under a new ID. Other terminal delivery failures never reuse a
terminal ID or edit committed ciphertext. Delivery is at-least-once and
idempotent, not exactly once.

### Inbox: sealed before release

An incoming envelope is validated for scope, bounds, canonical AAD, sender,
epoch, trust, MLS authentication, and replay against a candidate state. Its
plaintext is held in a zeroizing temporary and is not returned to the caller.
In one transaction with the generation CAS, the store commits the new MLS
state and a sealed inbox row containing the authenticated metadata, exact
envelope/idempotency key, and plaintext sealed under the platform key. Only
after confirmed commit does it release plaintext from that committed sealed row
at the local trust linearization point under the mutually coordinated lock/use
contract; once released, plaintext cannot be recalled, and a later trust change
must block subsequent operations. Sealing the inbox protects stored data at
the platform boundary and supports restart/idempotency; it does not protect
against an attacker controlling the same app UID or a compromised endpoint
that can use its Keystore key.

A duplicate request with the same sender and client message ID and identical
committed bytes is answered from the stored inbox/tombstone without running
MLS processing again; the same ID with different bytes or metadata is a
conflict and fails closed. A crash or storage failure before commit advances
neither state nor inbox and releases no plaintext. A crash after commit leaves
a sealed inbox row recoverable without reprocessing MLS; delivery to UI may
repeat after a crash, so UI/application consumption must be idempotent by
message ID. Full inbox capacity, account/overall quota, exhausted bounded
terminal retention, or a failed transaction rejects before mutation and never
evicts unread data, terminal tombstones, or reuses a message ID; terminal
retention exhaustion blocks and requires an explicit new group or independent
durable sequence retention. Already displayed plaintext is outside
cryptographic revocation, as in ADR 0012.

## Crash consistency, rollback, and replay limits

SQLite with the existing durable discipline (rollback-journal `DELETE`,
`synchronous=FULL`, no unexpected WAL/SHM artifacts, strict schema checks, and
best-effort `secure_delete`) can make the local transaction atomic across
process crashes and ordinary storage failures. It cannot make a whole-device
snapshot rollback detectable. If an attacker can restore the complete database
and a still-usable platform key/device state, an older valid sealed record is
indistinguishable from current state: old Welcome/envelope replay or old sender
ratchet reuse may again be accepted. Generation CAS prevents a stale *writer*
against the current database, not rollback of the entire store. `noBackup` and a
Keystore-backed non-exportable key reduce accidental backup/transfer exposure;
they do not defeat privileged filesystem/device snapshots. Server sequence or
trust versions are not trusted anti-rollback anchors. An honest server may
reject stale epochs or conflicting IDs it has already observed, but a
malicious server can hide or replay those observations; this is neither
reliable rollback detection nor protection against ratchet reuse. If the threat model needs
detection of whole-device rollback, it needs a separate design with a trusted
monotonic anchor or explicit peer-visible recovery discipline. This proposal
does not claim that property.

Within a non-rolled-back store, MLS replay handling, durable inbox idempotency,
and no ID reuse prevent duplicate ratchet use; tombstones and bounded retention
must be sized with that limitation in mind. If bounded terminal retention is
exhausted, the pair blocks and requires explicit new-group recovery or an
independent durable sequence/retention mechanism; tombstones are never evicted
to make room. Physical zeroization is also not
claimed: `Zeroizing`, Kotlin `fill(0)`, provider drops, SQLite
`secure_delete`, filesystem logs, flash wear leveling, swap, and crash
artifacts can leave copies. Tests can verify observable wiping and absence from
errors/logs, not forensic erasure.

## OpenMLS persistence proof-of-concept unknowns

The current repository uses `OpenMlsRustCrypto`, typed KeyPackage storage, and
in-memory group operations. It does not establish a complete durable state
export/import contract. This ADR intentionally names no assumed storage API.
Before committing to a schema or code path, the proof-of-concept must inspect
pinned OpenMLS 0.9.2 and its provider and determine:

1. Which public APIs expose or reconstruct every state element needed for a
   pair: group context/tree, own leaf and keys, secret tree, epoch secrets and
   past epochs, pending proposals/commits, out-of-order/replay windows,
   resumption/PSK state, and any provider-held signature-key metadata.
2. Whether those elements can be captured and restored without private field
   access, unstable internal formats, or inventing an export API; whether a
   custom `StorageProvider` snapshot/restore backend is feasible and what exact
   calls it must support.
3. Whether candidate operations can run against an isolated provider/snapshot
   so a failed operation, signer refusal, storage failure, or transaction
   rollback cannot advance committed state, and whether failed OpenMLS calls
   can leave partial provider writes that must be discarded.
4. Whether restored state works solely through the external signer and proves
   that the serialized state contains no device identity seed/private signing
   key.
5. Whether the inner serialization is deterministic, bounded, version-tagged,
   and stable for pinned 0.9.2, how unknown/tampered inner state is validated
   only after authenticated outer decode with measured parse/allocation bounds,
   and how future version upgrades fail closed.
6. Exact size/resource bounds for the two-member room-bound profile, including
   maximum past epochs, out-of-order tolerance, pending operations, per-pair
   limits, and per-account/overall outbox, inbox, and tombstone ceilings.
7. How the irreversible KeyPackage journal consume commit, terminal consumed
   reference linkage, single pair install, and crash/restart lifecycle are
   proven when the journal and pair store are separate (or why same-store
   transaction storage is required instead).
8. How independent domain-separated state/inbox/outbox keys or formal disjoint
   nonce spaces guarantee unique nonces per key across retries, crashes, and
   row replacement, and how authenticated row kind/scope/id/generation is
   enforced.

If complete state cannot be captured/restored using supported public behavior
under these constraints, the proof-of-concept stops and the design is revised;
it does not ship a partial or guessed storage interface.

### Experimental test-only snapshot reload

A synthetic Stage 0 test explores whether a room-bound pair can be resumed by
copying a bounded snapshot of the pinned OpenMLS 0.9.2
`OpenMlsRustCrypto` provider's public in-memory storage map into a fresh
provider and calling `MlsGroup::load` (not cloning the group). This relies on
test-only access to `storage().values` and on version-pinned OpenMLS/provider
behavior; it is not a stable state API or a production serialization contract.

The raw map-copy experiment keeps copied bytes only in bounded process memory
and creates no durable record or authenticated storage. A follow-up test-only
sealed snapshot experiment adds bounded canonical map framing: an explicit
big-endian u32 entry count (1..128) before strict sorted unique entries, fixed
big-endian u32 lengths included in the total preflight, exact entry count and
no trailing data, and two-pass decode that validates borrowed slices and all
bounds before allocating or copying keys/values. The sealed record ceiling is
1 MiB including header and tag, so the inner encoded map limit is that ceiling
less fixed record overhead. It uses an AES-256-GCM test record with a fresh
96-bit CSPRNG nonce, test-dedicated random key, and explicit canonical scope AAD
(scope digest, user/device identities, independent nonzero room/group, trust
versions/fingerprints, epoch, caller-expected generation, record type/version
and pinned storage version). Its synthetic round-trip sends and receives a
message before sealing and drops the original, then restores and rejects replay
of that exact pre-seal message with generic `Rejected` before accepting a new
one. It remains only in `#[cfg(test)]` process memory and proves only the
test-local bounded record format and synthetic fresh-provider reload, not
production compatibility or an audited format, persistence, locking, CAS,
crash consistency, or whole-device rollback protection; generation is an
expected caller input, not a durable anchor. The follow-up sealed restore test
reconstructs trusted pair metadata using independently supplied current
`TrustAcceptor` snapshots and explicit scope, not the destroyed session's
metadata. It additionally authenticates bounded, domain-separated SHA-256
hashes of both complete version-pinned `to_state_json` trust snapshots
(including device entries and challenge tombstones). The fresh group must
match ciphersuite, active state, epoch, room, roster and own leaf. Tests reject
changed same-version trust, revoked/missing/substituted identities, stale
generation and authenticated wrong-member/room/epoch maps, and use external
signers for real two-way messages after restore. The protected caller and its
snapshot freshness are still assumptions, not implemented durable trust
storage. No crash, restart, atomic commit, stale-owner, rollback, or persistent
replay guarantee is made; the existing in-memory caveats still apply. No provider, key, seed or state export API is added, and
the external signer remains required. Raw map and load behavior are pinned to
OpenMLS 0.9.2 / `openmls_rust_crypto` 0.6.0 and do not decide the Stage 1
durable format.

A further `#[cfg(test)]` native in-memory proof in `trusted_pair.rs`
complements the Android SQLite synthetic transactions without adding production
code, FFI, storage, or an arbitrary import/export API. It models committed state
as `(generation, opaque sealed record, bounded BTreeMap<nonzero client message
ID, exact envelope bytes>)` starting from the room-bound Bob group sealed at
the current scope. Restored candidate Bob uses the real MLS sender ratchet and
the fixture external signer to create a canonical envelope, then seals the
candidate provider at the next generation. A simulated failed commit discards
the candidate and leaves the committed record and outbox unchanged; a fresh
restore of the old snapshot processes the real send again. The test-only commit
checks independent expected generation, exact previous record bytes and the
next-generation increment, rejects duplicate IDs and rows above a small
synthetic outbox bound before mutation, and atomically commits the new sealed
record plus exact outbox bytes before the caller reads them. Retrying the
committed ID reads only those stored bytes without a signer or new MLS
encryption; Alice decrypts once and replay rejects, then a later restored
snapshot sends the next ID. Stale generation/record writers, duplicate IDs and
bounds reject without mutation. This proves only the in-process synthetic
native crypto/outbox contract, not locking, persistence, actual disk or SQLite
behavior, crash durability, production activation, lifecycle gating, physical
erasure, or whole-device rollback protection; the generation remains a
caller-supplied test input.

## Staged delivery

No stage changes product behavior or activates UI/E2EE.

1. **Stage 0: proof-of-concept and state-format decision (native, synthetic).**
   Resolve the OpenMLS unknowns above with synthetic fixtures; prove isolated
   candidate processing, complete round-trip restore, external signer,
   tamper/mismatch rejection, measured outer and inner bounds, deterministic
   metadata framing with randomized AEAD/nonce/key-domain rules, and
   crash/restart semantics. Produce the exact internal state schema; add no
   product/UI/network integration and claim no undemonstrated native APIs.
2. **Stage 1: native sealed durable pair state and initial lifecycle.**
   Implement the canonical authenticated record, platform-store contract,
   exclusive lock, generation CAS, candidate/commit rule, and owner create
   commit in native/internal tests. For join, preserve the irreversible
   KeyPackage journal consume commit before native restore/join, then the
   atomic pair-state plus `join-ack-pending` install with terminal consumed
   reference linkage and rejection of reuse/competing installs; prove
   crash/restart after consumption before pair commit requires fresh
   package/group/recovery. Add the lifecycle send gate per ADR 0012. No legacy
   fallback, import/export, or public state surface. No app/UI activation.
3. **Stage 2: platform storage adapter and restart/concurrency hardening.**
   Wire the internal Android no-backup store, Keystore-held key, independent
   domain-separated keys/nonce uniqueness, lock, schema validation, migration,
   and failure-injection suites for synthetic data only. Implement and prove
   the mutually coordinated trust lock/use contract at release/network
   submission; if that integration is unresolved, stop and treat it as a
   blocker. Do not connect the chat UI, transport, or production sessions.
4. **Stage 3: outbox atomic path.** Add sealed private outbox storage without
   unkeyed plaintext digests, atomic state+outbox ciphertext commit, exact-byte
   retries with no nonce reuse, idempotency/conflict handling, per-pair and
   per-account/overall bounds, and terminal tombstones with block/new-group or
   durable sequence retention on exhaustion, behind an internal transport
   harness. No UI/network activation.
5. **Stage 4: inbox atomic path.** Add isolated decrypt candidate, atomic
   state+sealed inbox commit, post-commit release under the trust linearization
   contract, duplicate/conflict handling, per-pair and account/overall bounds
   with no tombstone eviction or ID reuse, and idempotent application
   consumption tests. Still no UI/product activation.

Production activation, server/transport integration, membership/epoch and
recovery orchestration, and UI require a later separate decision and
acceptance work. This ADR does not claim them, and no stage treats the current
in-memory synthetic tests as production evidence.

## Test matrix

All tests use synthetic fixtures and owned temporary directories; no real
keys, credentials, production endpoints, or host directories. Failure tests
must kill/reopen the process at the listed points, not only throw an
exception.

| Area | Required cases and assertions |
| --- | --- |
| Exact crash/failure points | Inject termination/cancellation after load/decrypt but before trust check; after trust check before signer; after pending KeyPackage read before journal consume commit; after irreversible journal consume commit before native restore/join; after malformed/failing Welcome; after signer before candidate serialization; after MLS create/decrypt before sealing; after sealing before transaction begin; after state write before outbox/inbox write; after coupled row write before commit; immediately before and after each durable commit boundary; after pair install commit before ack send/release; after trust linearization before/after network submission or plaintext release; after network send before recording the response; after response before marking sent; after ack send before recording it; after inbox commit before release. Assert only complete old or complete new state where atomic, consumed KeyPackage tombstone is irreversible, pair install is absent after consume-only crash, no send before commit, no plaintext release before commit and trust linearization, and exact retry after commit. |
| Exclusive ownership | Two threads and two OS processes attempt the same pair; loser fails nonblocking lock without signer/DB mutation. Hold a stale snapshot while another owner commits; stale owner's CAS fails and no state/ciphertext/plaintext is exposed. Kill owner before/after commit; OS lock releases and next owner reloads. Cancellation/failure releases ownership and wipes temporary buffers. Duplicate committed outbox dispatch sends only the stored exact encrypted bytes/nonce, never a new ratchet generation or new nonce. |
| Restart and recovery | Restart after owner create commit; after journal consume commit before native restore/join (must leave consumed tombstone, no pair state, and require fresh package/group/recovery); after malformed/failing Welcome; after pair install commit before ack; ack retry; outbox commit before send; send response before mark-sent; inbox commit before release; and duplicate/partial delivery. Assert exact state reload, consumed package/Welcome never retried or reused, pair install rejects missing/reused/competing terminal reference, pending ack retried without Welcome reprocessing, outbox bytes/nonce unchanged, inbox decrypted no more than once, no automatic rollback to pending package, corrupt/unknown storage fails closed, and separate-store crash/restart linkage proof. |
| Replay and idempotency | Replayed Welcome after consume or pair commit; replay of consumed KeyPackage; concurrent/competing pair install from the same terminal reference; duplicate inbound envelope same ID/bytes and same ID/different bytes; duplicate outbox retry and duplicate server response; wrong epoch/sequence/out-of-order within and beyond tolerance; client message ID reuse after terminal failure; inbox/outbox/tombstone capacity and account/overall quota exhaustion; duplicate tombstone behavior; nonce reuse checks. Assert no second MLS process/ratchet use, no ID reuse, no nonce reuse including retries and crashes, conflict on changed bytes/metadata, outbox has no unkeyed plaintext digest and any equality check uses the authenticated sealed record or protected keyed MAC, exhaustion blocks and requires fresh group or independent durable sequence retention without eviction, and documented whole-snapshot rollback residual. |
| Malformed and cross-scope | Wrong server, account, peer user/device, room, group, ciphersuite, room capability, trust versions/fingerprints, or envelope metadata; nil/uppercase/non-canonical UUIDs/hex; unknown/trailing/duplicate outer fields; bad schema/OpenMLS marker; truncated/oversized outer/inner state, ciphertext, AAD, Welcome, tree, trust JSON, or DB rows; tampered tags/nonces/header; row kind/scope/id/generation AAD substitution or cross-domain key/nonce substitution; corrupt DB/schema/triggers/unexpected WAL or SHM; supplied state blob from another scope. Assert outer metadata bounds reject before outer allocation, inner corruption is rejected only after authenticated outer decode and bounded inner validation (not claimed pre-allocation), with rejection before signer, ratchet mutation, send, or plaintext release and no secret/input echo. |
| Stale and revoked trust | Current trust version older/newer than bound; pending trust write; revoked or missing device; key/fingerprint change at same version; trust store missing/corrupt/unavailable; trust change before, during, and after candidate work/commit and racing release/network submission; signer refusal or weak key. Assert pre/post checks alone fail the race regression, no release/send/mutation under stale trust except recording an already-committed row blocked, a committed-but-stale row is blocked/terminal, no automatic rebind, and only explicit new-pair recovery. |
| Trust linearization | Race trust mutation/revocation against plaintext release and network submission under the mutually coordinated lock/use contract; missing/unavailable lock/coordination primitive; trust change immediately before and after the linearization point. Assert each release/submission has a defined local linearization point, trust change before handoff blocks, release/submission before trust change proceeds and later change cannot recall bytes yet blocks subsequent use and moves the row to blocked/terminal, and unresolved lock/use integration blocks delivery rather than claiming a guarantee. |
| Atomic storage failures | Disk full/read-only/IO error at journal consume transaction begin/commit/fsync, pair transaction begin, state write, outbox/inbox write, commit/fsync, reopen, and schema validation; uncertain commit result for journal consume and pair install; process death with rollback journal present; database corruption; inbox/outbox/tombstone quota or account/overall bound exhaustion. Assert SQLite yields all-or-nothing coupled rows, uncertain journal consume commit is re-read under lock and if committed is never restored or retried, candidate is discarded, no ciphertext is sent and no plaintext released on failure, terminal exhaustion blocks without eviction, and an uncertain pair install is re-read under lock before action. |
| Migration | Open old schema under its exact version; migrate sealed metadata/state under lock in one transaction; crash/fail at each migration write point; reject unknown/partial/newer schema; verify old binary refuses the new schema; migration preserves consumed tombstones and terminal consumed reference linkage and never restores consumed wire; no plaintext temporary files or fallback; OpenMLS version upgrade has separate round-trip/equivalent behavior tests and explicit migration decision. |
| No backup/sync | Confirm storage is under no-backup location, excluded from platform backup/transfer, no export/import API or state string crosses FFI; restore an old backup with missing/replaced key and assert fail closed; verify a whole-device snapshot rollback is not detected, matching the documented limitation rather than claiming protection. |
| Bounds and resources | Exercise exact and one-over limits for outer metadata/state, plaintext, ciphertext/envelope, trust JSON, handshake objects, signer payloads, per-pair and per-account/overall outbox/inbox/tombstone counts, and inner OpenMLS state measured parse/allocation bounds. Assert outer checks reject before outer allocation, inner bounds are validated only after authenticated outer decode and fail closed, no truncation/eviction, no ID reuse, exhausted terminal retention blocks with fresh group or independent durable sequence retention, and bounded transaction growth/payload sizes at the 16 KiB plaintext/maximum envelope boundary. |
| Lifecycle gating | Welcome followed by missing or unilateral Update Commit; application send attempted before the verified bilateral epoch transition/current authorization; historical ACK alone; absent, unknown, expired or near-expiry authenticated application leaf deadline; 30-day inactivity/24-hour expiry boundary; Update/ACK without authorized deadline renewal; `skip_lifetime_validation` attempt; KeyPackage lifetime/eligibility and last-resort rules; unknown/pending lifecycle state. Assert scope or committed record does not activate application sending, sends remain blocked until all gates are satisfied, expired packages reject and removal deadlines block until Remove+Commit. In-memory synthetic native tests are not production activation or durability evidence. |
| Physical zeroization limits | Verify observable best-effort wiping of temporary plaintext/keys and absence from errors/logs/DB plaintext columns; document that provider drops, SQLite secure-delete, filesystem, flash, swap, and crash artifacts cannot be proven erased by these tests and make no physical-erasure claim. |
| Server privacy boundary | Inspect harness-visible server objects and requests: only opaque ciphertext/envelopes, public routing/identity/trust data, and non-secret idempotency/ack markers; no wrapped keys, private MLS state, ratchet secrets, plaintext, or state import/export path. Server rejection or ack failure blocks or requires new-pair recovery and never reveals private recovery material. |
