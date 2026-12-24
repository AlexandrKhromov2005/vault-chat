//! Private native integration that seals and restores the current room-bound
//! pair provider snapshot for a proposed durable pair-state record.
//!
//! This is a narrow internal bridge only. It adds no public crate, FFI or WASM
//! API, no signer callback, no group mutation, no file I/O, no persistence
//! layer, no transport and no product activation. For both sealing and
//! restoration, the caller MUST hold the exclusive single-owner lock for the
//! pair scope, supply fresh protected `TrustAcceptor` snapshots that are
//! current at the operation point, and enforce the monotonic generation
//! compare-and-swap externally in the durable store. These helpers do not
//! persist or commit a record, do not anchor generation implicitly, do not
//! detect whole-store rollback, and guarantee no durability across crashes,
//! restarts or process termination. The provider snapshot layout is pinned to
//! the current OpenMLS/provider implementation and is not a stable or
//! production wire format; no physical memory, OpenMLS internal memory or
//! storage erasure is guaranteed.
//!
//! Until the native owner/storage integration calls these helpers, dead-code
//! analysis is allowed narrowly for this private module only.

#![allow(dead_code)]

use super::pair_state_codec::{decode_bounded_snapshot_map, encode_bounded_provider_snapshot};
use super::pair_state_scope::PairStateScope;
use super::pair_state_seal;
use super::{
    CIPHERSUITE, TrustedPairSession, expected_identity, verify_bound_group_state, verify_roster,
};
use crate::device_identity::TrustAcceptor;
use openmls::prelude::{GroupId, MlsGroup, OpenMlsProvider};
use openmls_rust_crypto::OpenMlsRustCrypto;
use std::collections::HashMap;
use std::sync::RwLock;
use zeroize::Zeroize;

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

/// Restore the current room-bound pair provider state from a sealed record at
/// caller-asserted `epoch` and `generation`.
///
/// The caller MUST hold the exclusive single-owner lock, MUST pass current
/// protected self/peer trust snapshots matching the restored session, and MUST
/// enforce the monotonic generation compare-and-swap externally in the durable
/// store. This helper has no implicit generation anchor, no signer callback,
/// no file I/O, no FFI and no product integration. It persists nothing and
/// exposes no provider or owned snapshot map. All expected identities,
/// credentials, room/group IDs, epoch and generation come only from the
/// caller's arguments and current trust snapshots, never from the record.
/// Cleanup on failure is best-effort for the provider map only and does not
/// guarantee erasure of all OpenMLS internal memory.
#[allow(clippy::too_many_arguments)]
pub(super) fn restore_current_pair_state(
    record: &[u8],
    wrapping_key: &[u8; 32],
    storage_scope: [u8; 32],
    current_self_trust: &TrustAcceptor,
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    current_peer_trust: &TrustAcceptor,
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    room_id: [u8; 16],
    group_id: [u8; 16],
    epoch: u64,
    generation: u64,
) -> Result<TrustedPairSession, ()> {
    if storage_scope == [0u8; 32] || generation == 0 || generation > i64::MAX as u64 {
        return Err(());
    }
    let scope = PairStateScope::derive(
        current_self_trust,
        current_peer_trust,
        storage_scope,
        self_user_id,
        self_device_id,
        peer_user_id,
        peer_device_id,
        room_id,
        group_id,
        epoch,
        generation,
    )?;
    let aad = scope.aad()?;
    let plaintext = pair_state_seal::open(record, wrapping_key, &aad)?;
    let verified = decode_bounded_snapshot_map(&plaintext[..])?;
    let self_id =
        expected_identity(current_self_trust, self_user_id, self_device_id).map_err(|_| ())?;
    let peer_id =
        expected_identity(current_peer_trust, peer_user_id, peer_device_id).map_err(|_| ())?;
    if self_id.public_key == peer_id.public_key {
        return Err(());
    }

    let provider = OpenMlsRustCrypto::default();
    let mut map_cleanup = ProviderMapCleanup {
        values: &provider.storage().values,
        armed: true,
    };
    {
        let mut values = provider.storage().values.write().map_err(|_| ())?;
        if !values.is_empty() {
            return Err(());
        }
        values.reserve(verified.len());
        for (key, value) in verified.iter() {
            values.insert(key.to_vec(), value.to_vec());
        }
        if values.len() != verified.len() {
            for value in values.values_mut() {
                value.zeroize();
            }
            values.clear();
            return Err(());
        }
    }

    // The verified view has no further uses; discard the zeroizing frame
    // before native MLS state deserialization.
    drop(plaintext);
    let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
        .map_err(|_| ())?
        .ok_or(())?;
    if group.ciphersuite() != CIPHERSUITE
        || group.group_id().as_slice() != group_id
        || group.epoch().as_u64() != epoch
        || !group.is_active()
        || group.pending_commit().is_some()
    {
        return Err(());
    }
    verify_bound_group_state(&group, Some(room_id)).map_err(|_| ())?;
    let (self_index, peer_index) = verify_roster(
        &group,
        group_id,
        &self_id.credential,
        &self_id.public_key,
        &peer_id.credential,
        &peer_id.public_key,
    )
    .map_err(|_| ())?;
    if self_index != group.own_leaf_index() {
        return Err(());
    }

    map_cleanup.armed = false;
    drop(map_cleanup);
    let session = TrustedPairSession {
        provider,
        group,
        self_trust: current_self_trust.clone(),
        peer_trust: current_peer_trust.clone(),
        self_user_id,
        self_device_id,
        self_public_key: self_id.public_key,
        self_verifying_key: self_id.verifying_key,
        peer_user_id,
        peer_device_id,
        peer_public_key: peer_id.public_key,
        self_credential: self_id.credential,
        peer_credential: peer_id.credential,
        group_id,
        room_id: Some(room_id),
        peer_index,
    };
    let mut session_cleanup = SessionProviderCleanup {
        session: Some(session),
    };
    session_cleanup
        .session
        .as_ref()
        .ok_or(())?
        .require_trust(current_self_trust, current_peer_trust)
        .map_err(|_| ())?;
    session_cleanup.session.take().ok_or(())
}

fn clear_provider_values(values: &RwLock<HashMap<Vec<u8>, Vec<u8>>>) {
    let mut values = match values.write() {
        Ok(values) => values,
        Err(poisoned) => poisoned.into_inner(),
    };
    for value in values.values_mut() {
        value.zeroize();
    }
    values.clear();
}

struct ProviderMapCleanup<'a> {
    values: &'a RwLock<HashMap<Vec<u8>, Vec<u8>>>,
    armed: bool,
}

impl Drop for ProviderMapCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            clear_provider_values(self.values);
        }
    }
}

struct SessionProviderCleanup {
    session: Option<TrustedPairSession>,
}

impl Drop for SessionProviderCleanup {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            clear_provider_values(&session.provider.storage().values);
        }
    }
}
