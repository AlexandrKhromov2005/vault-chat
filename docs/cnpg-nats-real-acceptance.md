# CNPG + NATS HA: real-source acceptance session

This is the final **acceptance-candidate** step for an already staged in-place
migration, not an installer or a routine operation. It does not activate the
combined profile or verify the post-transition operational backup and restore.
A separate reviewed workflow must finish those steps before permitting normal
operations. Existing pending/attempt markers must never be deleted to retry.

## Independent preparation

The trusted observer owns the pinned SSH identity/known-hosts file, canary
account, TLS CA, exact message and attachment digests, and a new private evidence
directory. Before the original edge fence it calls
`cnpg_nats_outside_probe.Probe.prepare(credentials)` and retains the actual
same-endpoint positive observation. Keep the **same Probe object** for the
session; a new Probe, a reconstructed timestamp, a synthetic-scope receipt or a
credential passed to the source is not equivalent.

The reviewed staging workflow must provide the independently authenticated
paired recovery receipt, source runtime identity, journal digest and exact
HAProxy identity. It must leave the existing source HAProxy at zero, with the
durable edge intent and attempt bound to the same probe and baseline. Neither a
newly generated digest of untrusted data nor a fixture receipt is sufficient.
The original standalone store must be retained. No ordinary backup or apply is
permitted just because the source is staged.

The source prepares a root-owned, mode-0700 directory under
`/var/lib/vault-chat/nats-real-cutover-<session>` containing these fixed mode-0600
files:

| File | Independently checked identity |
|---|---|
| runtime.json | canonical real migration RuntimeIdentity |
| paired.json | exact independently retained paired recovery receipt |
| source.json | reviewed standalone resource render |
| ha.json | reviewed HA resource render |
| edge.json | canonical EdgeIdentity from the original edge intent |

Stage the reviewed source modules and enclosing source/scripts, scripts/vps,
and scripts/monitoring directories as root:root without group/other write
permission. The launcher refuses an untrusted code inventory; do not weaken
that guard if a checkout was created under a group-writable umask.

The source reads the current CNPG marker and journal under the existing host
operation lock; it will not substitute a marker or journal from the input
directory. Each file is bounded and opened without following symlinks.

## Launch and reconciliation

Use `cnpg_nats_source_entry.Pin` to bind the independent session nonce,
cluster UID, probe ID, original baseline timestamp, runtime/paired/journal/edge
digests, canary challenge hashes and reviewed source module inventory digest
(`code_digest(code_files(reviewed_checkout))`). The actual observer calls
`cnpg_nats_cutover_launcher.launch(ssh=..., pin=..., observer=..., credentials=..., evidence_directory=...)`
with the same prepared Probe and a new mode-0700 empty directory.

The launcher verifies the installed reviewed module digests through pinned SSH,
then the exact cluster UID and live negative HTTPS observation. It executes only
the fixed reviewed source entry, without a remote shell supplied by the caller
or exporting credentials. The source checks the actual code inventory, source
artifacts and durable baseline, takes the existing operation lock and runs the
one-shot cutover coordinator. The observer retains the byte-exact receipt chain
before exposure and independently verifies external HTTPS and every ready
Gateway. Each direct loopback Pod forward sends a fixed PROXY v2 LOCAL
preface (no caller-supplied address) before certificate-validated TLS, matching
the deployed Gateway's trusted loopback readiness probe. The public TLS path
remains unchanged. All direct authenticated reads use the accepted outside
client session, kept in observer memory only and cleared after the session;
there is no password-login fallback or credential quota change. The final
completion acknowledgement is accepted only after the
source's durable candidate write. The observer checks the remote candidate hash
again after clean process exit.

Success is `real-source-cutover-accepted-candidate` with all of
activation, restore_verified and backup_verified false. It is not permission to
enable ordinary reconciliation. A channel failure, lost SSH session, absent
receipt, nonzero exit or mismatched digest requires reconciliation of the
durable source and observer receipts. Do not retry the edge CAS or undo database
or broker data. The source coordinator contains the exact HAProxy on acceptance
failure when possible; a lost independent observer can leave containment
unconfirmed, which must be reconciled in the existing operation.

## Separate operational recovery fence

After the accepted candidate is retained, a planned new maintenance fence
must protect the data written since exposure. A trusted independent observer
uses the same Probe's `confirm_accepted(credentials)` to read the exact prior
accepted message and attachment over TLS without sending another message.
`cnpg_nats_real_post_fence.begin` binds the independently retained prior
candidate and external proof, verifies the same ready Gateway inventory and
live runtime, then retains a new planned 1-to-0 HAProxy CAS attempt before
mutation. Its separate proof binds a fresh outside TCP refusal and exact
zero-edge observation; ordinary operations remain blocked by both markers.
`require_fenced` rechecks the independently pinned attempt/proof and fresh
outside/local fence without reapplying a patch. An uncertain attempt needs
reconciliation, not retry. This is not the failure-containment marker and does
not authorize a backup or restore on its own. Use `cnpg_nats_post_fence_channel.Pin` with the original independently
verified source Pin, a fresh session nonce and the independently retained
candidate/intent/start/external digests. Call
`cnpg_nats_post_fence_launcher.launch(ssh=..., pin=..., observer=...,
credentials=..., prior_directory=..., evidence_directory=...)` on the same
trusted observer, re-opening the original evidence directory read-only against
its independently pinned terminal candidate and creating a distinct empty
mode-0700 directory for planned-fence receipts. The fixed locked source entry
receives only framed evidence, not the canary credentials; it may request a
fresh confirm, two independent negative observations and exclusive retention.
The launcher accepts completion only after a clean source exit, both retained
bytes and all three source-side hashes match. No reconnection or repeated
planned CAS is allowed. A new clean HA drain, authenticated combined backup,
independent restore and activation coordinator is still required.

## Fresh operational backup after the planned barrier

`cnpg_nats_real_post_drain.execute` requires the exact real migration journal,
previous independently pinned acceptance and planned fence, and a distinct
private staging directory (not the ordinary backup directory). The source
checks config permissions, source storage and application identities before
retaining a new drain intent. The actual Auth/provider metrics must be fresh;
this coordinator sends no provider test notification. Every producer stop and
Auth-last stop is bound to the exact observed controller and Pods. No fallback
to the old source backup is permitted.

With all applications stopped, capture four encrypted CNPG dumps, media,
configuration and reviewed image inventory; bracket the unchanged empty
three-broker queue after the dedup horizon. The trusted independent observer
must copy and authenticate the base using its existing age identity and return
only the pinned receipt. The source seals the new checkpoint companion and
requires independent authentication of that exact ciphertext and base. It
retains and writes the new authenticated candidate before Auth-first resume,
keeping the planned edge closed; any unknown outcome leaves durable pending
markers. A distinct actual recovery/restore qualification and independently
verified activation are still required. The reviewed `cnpg_nats_post_drain_artifacts` helpers implement the two
independent ciphertext transfers and callback authentication. The fixed source
helper allows only the exact pending attempt under the held operation lock,
from `/var/lib/vault-chat/nats-real-post-drain-<operation_id>`; only its seven
manifest artifacts, checksum manifest, COMPLETE and separate companion can be
exported. It refuses completed attempts, arbitrary paths, extra files, links,
unsafe ownership and noncanonical pins. The observer checks installed module
hashes before pinned SSH, consumes fixed ordered bounded frames (8 GiB maximum
base ciphertext, 10-minute transfer deadline), retains partial failures rather
than overwriting and independently checks the exact ciphertext. Authenticator
uses its locally retained age identity, authenticates every base artifact twice
(across the two callbacks), checks the real companion scope, verifies exact
journal and receipt digests and fsyncs both private authentication receipts.
No age identity or decrypted content crosses SSH. The enclosing live drain RPC entry/launcher connects these callbacks using
`cnpg_nats_post_drain_channel.Pin` with the exact accepted source and planned
fence pins, an independent fresh session, operation ID and the retained fence
attempt/proof digests. The launcher reopens both prior chains read-only, pins
the staged journal, the same accepted Probe, the SSH/code/cluster identity and
local age key before starting the fixed locked source command. Use distinct
new mode-0700 directories for the drain receipts and encrypted artifacts. The
source checks real-provider health before creating the stage or writing an
attempt; no provider notification is sent. The source obtains fresh independent
negative HTTPS observations throughout the bracket and uses longer (bounded
900-second) response waits only for artifact authentication and final digest
verification. The independently retained attempt binds the exact application
inventory and both earlier fence receipts. The terminal authenticated backup
candidate must match independently copied and authenticated base/companion
bytes, with the old and new receipt chain rechecked; completion requires Auth-
first resume, clean source exit, unchanged cluster and remote durable hashes.
A lost channel, stale provider, mismatched digest or partial artifact never
permits automatic retry or a production active marker. The base/companion tests use
actual age, real local subprocess streams and synthetic dump/bracket inputs;
this is not evidence of a real provider or a production transfer.

The launcher tests cover real subprocess framed IO, exact pins, missing remote
candidate and rejected source evidence with mocked source SSH/cluster and canary
operations. An actual source migration, independent real-provider recovery and
operational post-transition restore must still be qualified on an authorized
stand before production use.

## Independently completed drain and fresh recovery input

A candidate retained before source exit is not completion. The independent
drain launcher now exclusively fsyncs `real-post-drain-completion.json` only
after the source process exits cleanly, the exact remote attempt/candidate and
prior fence hashes are checked again, all applications have been resumed, and
the independently authenticated encrypted bytes and receipts still match. It
returns a separate `completion_sha256`. Keep that digest independently of the
receipt directory; never infer completion from an untrusted local file or a
candidate hash. The terminal receipt does not verify restore or enable a marker.

`cnpg_nats_real_post_drain_handoff.prepare` takes the original drain Pin and
staged journal, independently retained completion digest, the three private
receipt directories, the distinct encrypted artifact directory and the local
age identity. It reopens all receipt chains read-only against the independent
terminal pin, validates the exact encrypted inventory and both authentication
receipts, then uses the existing age recovery handoff to a new private
backup-ID directory. The decrypted checkpoint must actually be
`approved-real-provider`; an otherwise valid synthetic checkpoint is refused
before creation of the handoff. The handoff can be checked again against the
retained digest and consumed by the separately approved fresh-target restore.
This produces no ordinary COMPLETE marker, no restore proof, no real provider
send, and no active profile. Do not retry a partial destination or transfer
plaintext or age key into the live source. All tests use synthetic fixture
brackets/dump formats, including those exercising the real schema with actual
age operation; they are not real provider or production acceptance.

## Verify the new real restore before reopening the source

`cnpg_nats_real_post_restore_verify.inspect` is a locked read-only source gate.
The independently retained *new* stage/replay/paired proofs must bind the
completed post-drain backup ID, manifest, checkpoint and original migration
journal, not the pre-exposure recovery. The target K3s UID and all three broker
stores must be disjoint from both the original source (including its retained
standalone store) and the earlier independent recovery. The real replay receipt
must name the independently authorized dedicated recipient, exactly zero old
provider calls, one new HTTP-200 provider acceptance, one new mark and both ACKs.
This proves provider acceptance, not delivery to a physical device. Each of the
exact restored Gateway replicas must independently read the previously accepted
source canary, attachment and distinct fresh-target canary. The target receipt
must remain within its bounded one-hour acceptance window; the live source
runtime and local/outside zero-edge observations are checked freshly before and
after the source read-only preflight. The result is a separate pinned proof,
not a permit to reopen ingress or remove pending markers. Actual real provider
and live fresh restore acceptance are required; fixture proofs remain synthetic.

## Final HTTPS exposure candidate (no active marker)

`cnpg_nats_real_final_exposure.expose` consumes the exact new real restore
read-only proof, the already retained original migration and fence pins, and
fresh local/outside zero-edge observations. It separately retains the restore
proof and exclusive final exposure intent and exact 0-to-1 HAProxy CAS before
mutation. The independent observer confirms the previously accepted source
message and attachment without sending another message; it may retain this
new accepted session in memory only for same-certificate, separately pinned
read-only Gateway checks. All ready Gateway Pods must return the exact data.
The final candidate is written only after the external and direct reads and
source identity remain fresh and exact. A failure after a possible patch
allows one exact local 1-to-0 containment under the separately retained start;
unknown outcome requires reconciliation, not retry or data rollback. The
ordinary shell and Python guards reject all final exposure markers until a
separately reviewed commit. This coordinator alone is not activation: its
trusted independent RPC entry, operational marker archival, normal runtime
and recurring backup/recovery paths still require acceptance before real use.

The fixed `cnpg_nats_real_final_exposure_launcher.launch` now connects this
coordinator to the same independently accepted Probe using a separately pinned
final exposure session and the read-only original/planned-fence/completed-drain
receipt stores. The observer first verifies the exact new real stage/replay/pair
and Gateway inputs against the independently retained completion digest. The
locked source requests six bounded, digest-pinned documents in order, not an
arbitrary RPC command. The observer retains the exact restore proof, intent,
zero-to-one CAS, actual external accepted read and each actual direct
certificate-validated Gateway observation; it checks the exact source marker
hashes after a clean source exit. It clears the retained accepted session token
on every exit. A channel loss is an unresolved operation, never permission to
retry a mutation. The result remains a final exposure candidate, not an active
profile or ordinary backup authorization. A real fresh restore/provider test and
separately reviewed marker/operational integration are still required.

## Ordinary boot of an already committed real profile

The `cluster up` shell dispatch recognizes an existing (including malformed or
symlinked) combined marker and routes only to the fixed, locked real active
entry. This entry verifies the exact committed real profile and image revision,
waits for the existing CNPG/broker/app/edge controllers, renders the reviewed
standalone and HA overlays and performs the existing-only no-force server-side
dry-run and certificate-validated readiness checks. It does not create missing
objects, restart workloads, apply Secrets/CA, run Jobs or fall back to Compose
or singleton NATS. An object loss, render drift, synthetic marker, pending
journal or unhealthy runtime fails closed and needs explicit recovery. This is
same-revision read-only readiness after reboot, not an update/repair command.
Ordinary backup and update/rotation remain independently blocked; do not commit
a real combined active marker before its verified recurring backup/recovery
workflow is available.

## Quiet-period backup evidence (not provider acceptance)

Native snapshot A/B on the pinned HA broker previously preserved pending data
but lost deduplication for acknowledged IDs. Keep the clean-drain and complete
120-second dedup-horizon requirement. An ordinary recurring backup must also
be possible during an idle period without sending real test notifications to
users. `nats_quiesce_idle_evidence` therefore defines a separate, read-only
preflight: actual fresh positive consumer/broker health, zero Chat/Auth pending
work, three exact stable zero broker observations, unchanged full counters,
provider accepted-send count and last-success timestamp. A truly unknown idle
provider is explicitly *not* considered ready; a conclusive provider failure,
in-flight/pending work, counter change or broker/UID/sequence drift fails
closed. The normal migration/provider-verified health parser remains strict.
This evidence is not a stopped-app handle and does not authorize a backup.
An idle-only producer/Auth stop bracket, full encrypted backup, independent
verification and failure-safe resume are still needed before the recurring
real combined backup command can be enabled.

The idle-only preflight collector binds three successive direct HA broker
rounds and Auth/Chat metric reads to the same explicitly pinned cluster UID
and exact running application inventory. Each scrape is bracketed by typed
inventory reads; replacements, stale observations, movement of the watermark
or validated counters, and deadline exhaustion refuse the preflight. It is
read-only: even a successful receipt does not authorize backup, provider
readiness, stopping workloads or activation. The migration preflight remains
strictly independent.
