//! Private native proposed sealed-record framing for proposed durable pair
//! inbox rows.
//!
//! This module is a narrow PROPOSED internal framing helper only. It adds no
//! receive candidate processing, no durable inbox row, no persistence, locking,
//! generation compare-and-swap, public crate, FFI/WASM API, file I/O, transport
//! or product integration. The record layout is fixed for this proposal and is
//! not a stable wire or storage format.
//!
//! One record is a fixed version byte `1`, the public 32-byte SHA-256 digest of
//! the exact incoming canonical envelope bytes, and the existing private
//! `pair_state_seal` v1 AES-256-GCM framing:
//!
//! `version || exact_envelope_digest[32] || seal_version || nonce[12] ||
//! ciphertext_len_be_u32 || ciphertext || tag[16]`.
//!
//! The digest header is public metadata over the exact canonical version-1
//! incoming envelope bytes accepted by `decode_canonical_envelope` within the
//! actual 64 KiB `MAX_ENVELOPE_SIZE`; it is not a digest of plaintext. The
//! caller MUST obtain it from the independently known exact authenticated
//! incoming MLS envelope bytes or from persisted authenticated metadata, never
//! from the untrusted record header. The caller MUST use an independent,
//! dedicated borrowed inbox key and MUST bind the full post-receive typed state
//! scope through `PairStateScope::inbox_aad`; this helper selects no key and
//! allows no domain or field override. Plaintext is bounded to
//! `1..=MAX_PLAINTEXT_SIZE` (16 KiB) before encryption and is never stored,
//! hashed or returned outside the authenticated bounded open result.
//!
//! Future durable inbox metadata contract: the caller must persist the exact
//! committed inbox record in one atomic transaction with the post-receive pair
//! state, generation compare-and-swap and authenticated row metadata binding
//! row kind, storage scope, self/peer identities, room, group, epoch, trust
//! versions/fingerprints, post-receive generation, expected client message ID,
//! and independently known envelope wire digest. A duplicate committed ID is
//! answered only from the exact stored bytes and authenticated metadata; a
//! duplicate with different bytes or metadata is a conflict and fails closed.
//! Opening is allowed only after the caller has confirmed that atomic commit and
//! current trust/ownership; no plaintext may be released or candidate advanced
//! before that commit. Committed bytes are retried exactly and are never
//! re-encrypted with a new nonce. No raw provider/state export, plaintext
//! storage, unkeyed plaintext digest or product transport is provided.

#![allow(dead_code)]

use super::pair_state_codec::{
    SNAPSHOT_HEADER_LEN, SNAPSHOT_NONCE_LEN, SNAPSHOT_OVERHEAD, SNAPSHOT_TAG_LEN,
};
use super::pair_state_scope::PairStateScope;
use super::pair_state_seal;
use crate::group::MAX_PLAINTEXT_SIZE;
use zeroize::Zeroizing;

const INBOX_RECORD_VERSION: u8 = 1;
const INBOX_WIRE_DIGEST_LEN: usize = 32;
const INBOX_HEADER_LEN: usize = 1 + INBOX_WIRE_DIGEST_LEN;
const INBOX_RECORD_OVERHEAD: usize = INBOX_HEADER_LEN + SNAPSHOT_OVERHEAD;
pub(super) const MAX_INBOX_RECORD_SIZE: usize = INBOX_RECORD_OVERHEAD + MAX_PLAINTEXT_SIZE;

fn preflight_inbox_record(record: &[u8]) -> Result<(), ()> {
    if record.len() < INBOX_RECORD_OVERHEAD + 1 || record.len() > MAX_INBOX_RECORD_SIZE {
        return Err(());
    }
    if record[0] != INBOX_RECORD_VERSION {
        return Err(());
    }
    let sealed = &record[INBOX_HEADER_LEN..];
    if sealed.len() < SNAPSHOT_OVERHEAD + 1 || sealed.len() > SNAPSHOT_OVERHEAD + MAX_PLAINTEXT_SIZE
    {
        return Err(());
    }
    let length_start = 1 + SNAPSHOT_NONCE_LEN;
    let declared_bytes: [u8; 4] = sealed[length_start..SNAPSHOT_HEADER_LEN]
        .try_into()
        .map_err(|_| ())?;
    let declared = u32::from_be_bytes(declared_bytes) as usize;
    if declared < SNAPSHOT_TAG_LEN + 1 || declared > MAX_PLAINTEXT_SIZE + SNAPSHOT_TAG_LEN {
        return Err(());
    }
    let expected_inner_len = SNAPSHOT_HEADER_LEN.checked_add(declared).ok_or(())?;
    if expected_inner_len != sealed.len() {
        return Err(());
    }
    Ok(())
}

/// Seal one proposed inbox plaintext for an already-derived post-receive typed
/// state scope.
///
/// `exact_wire_digest` MUST be the public SHA-256 of the exact authenticated
/// canonical incoming envelope bytes (or an independently persisted
/// authenticated digest). `inbox_key` is the caller's dedicated borrowed inbox
/// key, independent of pair-state/outbox keys. The returned opaque bytes are
/// not stable, not committed by this helper, and must be committed atomically
/// with the post-receive state and authenticated metadata before any release.
pub(super) fn seal_inbox_record(
    scope: &PairStateScope,
    client_id: [u8; 16],
    exact_wire_digest: [u8; 32],
    plaintext: &[u8],
    inbox_key: &[u8; 32],
) -> Result<Vec<u8>, ()> {
    if client_id == [0u8; 16]
        || exact_wire_digest == [0u8; 32]
        || plaintext.is_empty()
        || plaintext.len() > MAX_PLAINTEXT_SIZE
    {
        return Err(());
    }
    let aad = scope.inbox_aad(client_id, exact_wire_digest)?;
    let sealed = pair_state_seal::seal(plaintext, inbox_key, &aad)?;
    if sealed.len() < SNAPSHOT_OVERHEAD + 1 || sealed.len() > SNAPSHOT_OVERHEAD + MAX_PLAINTEXT_SIZE
    {
        return Err(());
    }
    let total_len = INBOX_HEADER_LEN.checked_add(sealed.len()).ok_or(())?;
    if total_len < INBOX_RECORD_OVERHEAD + 1 || total_len > MAX_INBOX_RECORD_SIZE {
        return Err(());
    }
    let mut record = Vec::with_capacity(total_len);
    record.push(INBOX_RECORD_VERSION);
    record.extend_from_slice(&exact_wire_digest);
    record.extend_from_slice(&sealed);
    if record.len() != total_len {
        return Err(());
    }
    Ok(record)
}

/// Preflight exact outer and inner inbox sizes, authenticate the typed inbox
/// AAD with the dedicated borrowed inbox key, then compare the record header to
/// the independently known expected digest.
///
/// `scope` MUST carry the post-receive generation and current expected
/// peer/room/trust metadata. The caller MUST have independently confirmed the
/// atomic inbox+state commit and current trust/ownership before calling this
/// helper; it performs no candidate processing, commit check, locking, I/O or
/// release policy. The record header digest is not trusted before AEAD: it is
/// checked only after the expected digest has been bound into the authenticated
/// AAD. On error, decrypted plaintext is zeroized on drop.
pub(super) fn open_inbox_record(
    scope: &PairStateScope,
    expected_id: [u8; 16],
    expected_wire_digest: [u8; 32],
    record: &[u8],
    inbox_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    if expected_id == [0u8; 16] || expected_wire_digest == [0u8; 32] {
        return Err(());
    }
    preflight_inbox_record(record)?;
    let aad = scope.inbox_aad(expected_id, expected_wire_digest)?;
    let sealed = &record[INBOX_HEADER_LEN..];
    let plaintext = pair_state_seal::open(sealed, inbox_key, &aad)?;
    let header_digest: [u8; INBOX_WIRE_DIGEST_LEN] =
        record[1..INBOX_HEADER_LEN].try_into().map_err(|_| ())?;
    if header_digest != expected_wire_digest {
        return Err(());
    }
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_SIZE {
        return Err(());
    }
    Ok(plaintext)
}
