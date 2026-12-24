# ADR 0019: native room-bound pair text envelope

Status: accepted for the native Rust pair core only. Date: 2026-12-24.

## Context

`TrustedPairSession` already supports room-bound MLS groups and canonical
74-byte AAD, while the shared `envelope.rs` wire format is fixed as a
74-byte AAD, big-endian `u32` payload length, and exact nonempty payload,
with a 64 KiB total limit. Native callers still had to compose AAD and the
envelope themselves, risking metadata mismatch, hex/JSON round-trips, or
accepted legacy fallbacks.

## Decision

Add explicit native-only methods on `TrustedPairSession`:

- `create_message_envelope(current_self_trust, current_peer_trust, signer,
  client_message_id: [u8; 16], plaintext)` composes canonical AAD from the
  verified immutable room/group, current MLS epoch, self sender device,
  nonzero client ID, version 1 and text content type. It calls existing
  `create_message` unchanged, then encodes exact fixed-`u32` canonical
  envelope bytes through the shared pure byte codec in `envelope.rs`.
- `decrypt_message_envelope(current_self_trust, current_peer_trust,
  expected_client_message_id: [u8; 16], envelope_bytes)` preflights the
  64 KiB and fixed-`u32` length limits, validates version/content type and
  nonzero fields, obtains canonical AAD and the payload slice, and rejects
  expected client ID, sender, room, group and epoch mismatches before MLS
  processing. It then calls existing `decrypt_message` unchanged so MLS
  authenticated AAD, credential, roster and replay checks remain the single
  crypto implementation.

Nil client IDs and legacy non-room-bound sessions are rejected before signer
or ratchet use. Legacy `create_message`/`decrypt_message` APIs are unchanged
and cannot accept canonical envelope bytes as ciphertext. Native paths use no
hex/JSON and no provider, key, or private state is exported.

## Limits

This is an in-memory native core primitive: no UniFFI export, WASM, Android,
UI, server, transport, persistence, or durable replay resistance is added.
The canonical envelope encoder runs after existing MLS message creation. If
that post-create encoding unexpectedly fails, no ciphertext is returned, but
the ratchet has already advanced; callers must treat the session as advanced.
At the 16 KiB plaintext maximum the bounded MLS ciphertext fits within the
fixed-`u32` envelope payload budget, and this boundary is covered by a real
two-way synthetic pair test.

Native room-bound application-message signing uses a separate bounded signer
payload cap of `MAX_PLAINTEXT_SIZE + 2 * 1024` (18 KiB), which fits the full
16 KiB plaintext plus the 74-byte canonical AAD and MLS framing. KeyPackage
issuance, group creation, and legacy non-bound sends keep the original 16 KiB
signer cap. FFI callbacks currently remain bounded at 16 KiB and must be
explicitly adjusted before exposing the new envelope through UniFFI.

## Update: UniFFI native-only binding and explicit signer cap

Date: 2026-12-24.

`PairSession` now exposes the narrow native-only `send_envelope` /
`decrypt_envelope` methods (Kotlin `sendEnvelope` / `decryptEnvelope`) that
parse protected trust snapshots and canonical non-nil client UUIDs, enforce
length and nonblocking lock bounds, and forward unchanged to
`TrustedPairSession::create_message_envelope` /
`decrypt_message_envelope`. No AAD/MLS logic is reimplemented in the binding;
legacy sessions reject in the native core without fallback, and errors stay
generic.

`PairCallbackSigner` now carries an explicit `max_payload_size`. Pair creation
and legacy/raw `send` remain capped at 16 KiB; only `send_envelope` receives
`MAX_PLAINTEXT_SIZE + 2 * 1024` (18 KiB), matching the native room-bound core so
the full 16 KiB plaintext and its `FramedContentTBS`/AAD framing fit. Signatures
remain exactly 64 bytes and strict verification remains in the native core.

UniFFI marshals `Vec<u8>` across the boundary before these methods can apply
their bounds, so transport callers must prebound payloads and envelopes. A host
Kotlin `PairSessionTest` covers two-way and maximum-size envelopes, the fixed
big-endian `u32` header, pre-signer/pre-ratchet client-ID and trust/bounds
rejections, wrong metadata/length/trailing-byte rejections with valid recovery,
replay, and legacy/raw mix isolation. Android adapters, UI, transport, durable
state and activation are unchanged; the platform signer callback must be
updated for the new method surface before any Android adapter adopts it.

## Update: Android in-memory envelope adapter

The Android trusted-pair receiver now exposes explicit bound-only
`sendEnvelope(clientMessageId, plaintext)` and
`decryptEnvelope(expectedClientMessageId, envelope)` operations. Canonical
non-nil UUIDs and the plaintext (16 KiB) and envelope (64 KiB) limits are
checked before copying across the platform boundary. The receiver serializes
operations with the existing mutex, checks the captured protected trust before
and after each operation, discards outputs if the state changes, and wipes
owned temporary buffers. The protected identity store signs under its existing
lock and wipes the loaded seed. Only the new envelope-signing callback accepts
up to 18 KiB with the exact canonical `MLS 1.0 FramedContentTBS` label; all
prior signing operations retain their 16 KiB limits. A legacy receiver rejects
the envelope API without fallback or invalidating its existing raw session.
This is an isolated in-memory adapter, with no network delivery, durable
ratchet ownership, UI wiring or E2EE activation.
