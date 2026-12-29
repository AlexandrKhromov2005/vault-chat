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

The launcher tests cover real subprocess framed IO, exact pins, missing remote
candidate and rejected source evidence with mocked source SSH/cluster and canary
operations. An actual source migration, independent real-provider recovery and
operational post-transition restore must still be qualified on an authorized
stand before production use.
