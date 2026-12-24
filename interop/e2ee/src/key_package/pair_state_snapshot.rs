//! Private native integration that seals the current room-bound pair provider
//! snapshot for a proposed durable pair-state record.
//!
//! This is a narrow internal bridge only. It adds no public crate, FFI or WASM
//! API, no signer callback, no group mutation, no file I/O, no persistence
//! layer, no transport and no product activation. The caller MUST hold the
//! exclusive single-owner lock for the pair scope, supply fresh protected
//! `TrustAcceptor` snapshots that are current at the seal point, and enforce
//! the monotonic generation compare-and-swap externally in the durable store.
//! This helper does not persist or commit the returned record, does not detect
//! whole-store rollback, and guarantees no durability across crashes, restarts
//! or process termination. The provider snapshot layout is pinned to the
//! current OpenMLS/provider implementation and is not a stable or production
//! wire format; no physical memory or storage erasure is guaranteed.
//!
//! Until the native owner/storage integration calls this helper, dead-code
//! analysis is allowed narrowly for this private module only.

#![allow(dead_code)]

use super::pair_state_codec::encode_bounded_provider_snapshot;
use super::pair_state_scope::PairStateScope;
use super::pair_state_seal;
use super::{CIPHERSUITE, TrustedPairSession};
use crate::device_identity::TrustAcceptor;
use openmls::prelude::OpenMlsProvider;

/// Seal the current committed room-bound pair provider state at `generation`.
///
/// The caller MUST hold the exclusive pair-owner lock, MUST pass current
/// protected trust snapshots matching the session's accepted device state, and
/// MUST enforce the caller's dedicated storage scope and monotonic generation
/// compare-and-swap in the durable store. This helper performs no persistence,
/// no generation update and no lock acquisition; a returned record is not
/// durable until the caller commits it under that contract. Whole-store
/// rollback detection and crash/restart guarantees are not provided, and the
/// returned record is not a stable generic MLS export or import API.
///
/// Legacy non-room-bound sessions, inactive groups, pending commits, stale
/// trust, malformed rosters or mismatched own leaves fail closed before the
/// provider storage is read. `wrapping_key` is the caller's dedicated borrowed
/// per-record key supplied directly to the private sealing primitive.
pub(super) fn seal_current_pair_state(
    session: &TrustedPairSession,
    current_self_trust: &TrustAcceptor,
    current_peer_trust: &TrustAcceptor,
    storage_scope: [u8; 32],
    generation: u64,
    wrapping_key: &[u8; 32],
) -> Result<Vec<u8>, ()> {
    if storage_scope == [0u8; 32] || generation == 0 || generation > i64::MAX as u64 {
        return Err(());
    }
    let room_id = session.room_id.ok_or(())?;
    session
        .require_trust(current_self_trust, current_peer_trust)
        .map_err(|_| ())?;
    if !session.group.is_active() || session.group.pending_commit().is_some() {
        return Err(());
    }
    if session.group.ciphersuite() != CIPHERSUITE
        || session.group.group_id().as_slice() != session.group_id
    {
        return Err(());
    }
    let group_id = session.group_id;
    let epoch = session.group.epoch().as_u64();
    let scope = PairStateScope::derive(
        current_self_trust,
        current_peer_trust,
        storage_scope,
        session.self_user_id,
        session.self_device_id,
        session.peer_user_id,
        session.peer_device_id,
        room_id,
        group_id,
        epoch,
        generation,
    )?;
    let aad = scope.aad()?;
    let plaintext = encode_bounded_provider_snapshot(&session.provider.storage().values)?;
    pair_state_seal::seal(&plaintext[..], wrapping_key, &aad)
}
