//! Private native integration that seals, restores and prepares uncommitted
//! outgoing and incoming candidates for the current room-bound pair provider
//! snapshot, its sealed record and the corresponding sealed inbox record.
//!
//! This is a narrow internal bridge only. It adds no public crate, FFI or WASM
//! API, no mutation of a committed group, no file I/O, no persistence layer,
//! no transport and no product use or activation. Outgoing candidate
//! preparation uses only the explicitly supplied signer and an isolated
//! restored group. Incoming candidate preparation restores an isolated group
//! and decrypts only into a transient zeroizing plaintext buffer; it exposes
//! no plaintext before the external commit and performs no product use. For
//! sealing, restoration and outgoing or incoming candidate preparation, the
//! caller MUST hold the exclusive single-owner lock for the pair scope, supply
//! fresh protected `TrustAcceptor` snapshots that are current at the
//! operation point, and enforce the monotonic generation compare-and-swap
//! externally in the durable store. These helpers do not persist or commit a
//! record, do not anchor generation implicitly, do not detect whole-store
//! rollback, and guarantee no durability across crashes, restarts or process
//! termination. The provider snapshot layout is pinned to the current
//! OpenMLS/provider implementation and is not a stable or production wire
//! format; no physical memory, OpenMLS internal memory or storage erasure is
//! guaranteed.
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
use crate::group::MAX_PLAINTEXT_SIZE;
use openmls::prelude::{GroupId, MlsGroup, OpenMlsCrypto, OpenMlsProvider};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer;
use std::collections::HashMap;
use std::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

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

/// Consume a fresh locally constructed create/join session and seal its initial
/// durable journal record at generation 1.
///
/// ONLY callable on a fresh locally constructed create/join session before
/// data-plane use. By-value consumes the session and returns no live alias or
/// handle; the caller MUST hold the exclusive pair scope, obtain the peer
/// KeyPackage atomically for create, irreversibly consume its own local
/// KeyPackage before join, and commit generation 1 before releasing membership
/// transport. On failure or
/// discard, the caller MUST NOT reuse the consumed live session or KeyPackage.
/// The session provider map is wiped best-effort on all exits; no physical
/// erasure of all OpenMLS internal memory is guaranteed. This helper performs
/// no persistence, no external commit and no product activation. It reads the
/// actual group epoch and seals the strict room-bound provider snapshot at
/// generation 1 through `seal_current_pair_state`, which enforces current
/// trust, roster, active group and room-bound checks. The returned record is
/// opaque, is not a generic MLS export, and is not durable until the caller
/// commits it under the exclusive scope and monotonic generation
/// compare-and-swap contract.
pub(super) fn seal_initial_pair_journal(
    session: TrustedPairSession,
    current_self_trust: &TrustAcceptor,
    current_peer_trust: &TrustAcceptor,
    storage_scope: [u8; 32],
    wrapping_key: &[u8; 32],
) -> Result<(u64, Vec<u8>), ()> {
    let cleanup = SessionProviderCleanup {
        session: Some(session),
    };
    let (epoch, sealed) = {
        let session = cleanup.session.as_ref().ok_or(())?;
        let epoch = session.group.epoch().as_u64();
        let sealed = seal_current_pair_state(
            session,
            current_self_trust,
            current_peer_trust,
            storage_scope,
            1,
            wrapping_key,
        )?;
        (epoch, sealed)
    };
    drop(cleanup);
    Ok((epoch, sealed))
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

/// Authenticate an initial join journal and derive its exact non-secret ACK
/// identity. Restores only an isolated temporary provider; no live session is
/// returned and provider storage is wiped best-effort on all exits. Neither
/// device-journal ownership nor server acknowledgement is proven here.
#[allow(clippy::too_many_arguments)]
pub(super) fn authenticate_initial_pair_journal(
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
) -> Result<[u8; 32], ()> {
    if *wrapping_key == [0; 32] {
        return Err(());
    }
    let cleanup = SessionProviderCleanup {
        session: Some(restore_current_pair_state(
            record,
            wrapping_key,
            storage_scope,
            current_self_trust,
            self_user_id,
            self_device_id,
            current_peer_trust,
            peer_user_id,
            peer_device_id,
            room_id,
            group_id,
            epoch,
            1,
        )?),
    };
    let session = cleanup.session.as_ref().ok_or(())?;
    let crypto = session.provider.crypto();
    let sealed_digest = crypto
        .hash(CIPHERSUITE.hash_algorithm(), record)
        .map_err(|_| ())?;
    if sealed_digest.len() != 32 {
        return Err(());
    }
    let mut input = b"vault-chat/e2ee/pair-join-ack-id/v1\0".to_vec();
    input.extend_from_slice(&storage_scope);
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(&sealed_digest);
    crypto
        .hash(CIPHERSUITE.hash_algorithm(), &input)
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())
}

/// Uncommitted native outgoing candidate prepared for one room-bound pair.
///
/// This type is private to the native pair implementation and exposes no
/// plaintext, raw provider, file or transport API. It is not a committed or
/// durable record. The caller MUST atomically compare-and-swap the exact old
/// committed generation and record bytes and durably insert `next_sealed` plus
/// the exact `envelope` bytes before releasing the envelope to any transport.
/// Retries after that commit MUST transmit only the stored exact envelope bytes
/// with the same client message ID and never re-encrypt or call the signer
/// again. The generation is externally anchored and candidate ownership and
/// trust freshness remain caller obligations.
pub(super) struct PendingSendCandidate {
    pub(super) next_generation: u64,
    pub(super) next_sealed: Vec<u8>,
    pub(super) envelope: Vec<u8>,
}

/// Prepare one uncommitted native outgoing candidate for a room-bound pair.
///
/// Preflights the expected generation from `1` through `i64::MAX - 1` with a
/// checked next generation, a nonzero client message ID and nonempty bounded
/// plaintext before restore or signer use, with no legacy or other fallback.
/// Restores a fresh isolated candidate provider from the exact immutable committed
/// `record` at `expected_generation`, creates exactly one canonical envelope
/// through `TrustedPairSession::create_message_envelope`, requires the current
/// protected trust plus the restored room/group/epoch and self/peer identity
/// context to remain unchanged, and seals the candidate provider using the
/// typed next-generation scope. Temporary candidate provider values are wiped
/// best-effort on both success and failure.
///
/// The returned `PendingSendCandidate` is NOT committed and the old committed
/// record is never mutated. The caller MUST hold the exclusive single-owner
/// lock for the pair scope, supply current protected trust snapshots fresh at
/// the operation point, and atomically compare-and-swap the exact old
/// generation and record bytes while inserting `next_sealed` at
/// `next_generation` and the exact `envelope` before any transport release.
/// After commit, retries MUST use the stored exact envelope bytes without
/// re-encryption. Generation monotonicity is an external caller anchor; this
/// helper performs no persistence, locking, whole-store rollback detection or
/// crash/restart durability. On restore, signer, envelope or seal failure no
/// envelope is returned and the old committed record remains unchanged. The
/// provider snapshot layout is pinned to the current OpenMLS/provider
/// implementation and is not a stable wire format.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_pair_send_candidate(
    current_self_trust: &TrustAcceptor,
    current_peer_trust: &TrustAcceptor,
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    room_id: [u8; 16],
    group_id: [u8; 16],
    epoch: u64,
    storage_scope: [u8; 32],
    record: &[u8],
    expected_generation: u64,
    wrapping_key: &[u8; 32],
    signer: &impl Signer,
    client_message_id: [u8; 16],
    plaintext: &[u8],
) -> Result<PendingSendCandidate, ()> {
    let next_generation = expected_generation.checked_add(1).ok_or(())?;
    if expected_generation == 0
        || next_generation > i64::MAX as u64
        || client_message_id == [0u8; 16]
        || plaintext.is_empty()
        || plaintext.len() > MAX_PLAINTEXT_SIZE
    {
        return Err(());
    }
    let mut candidate = SessionProviderCleanup {
        session: Some(restore_current_pair_state(
            record,
            wrapping_key,
            storage_scope,
            current_self_trust,
            self_user_id,
            self_device_id,
            current_peer_trust,
            peer_user_id,
            peer_device_id,
            room_id,
            group_id,
            epoch,
            expected_generation,
        )?),
    };
    let context_matches = |session: &TrustedPairSession| {
        session.room_id == Some(room_id)
            && session.group_id == group_id
            && session.self_user_id == self_user_id
            && session.self_device_id == self_device_id
            && session.peer_user_id == peer_user_id
            && session.peer_device_id == peer_device_id
            && session.group.group_id().as_slice() == group_id
            && session.group.epoch().as_u64() == epoch
    };
    let (envelope, next_sealed) = {
        let session = candidate.session.as_mut().ok_or(())?;
        if !context_matches(session) {
            return Err(());
        }
        let envelope = session
            .create_message_envelope(
                current_self_trust,
                current_peer_trust,
                signer,
                client_message_id,
                plaintext,
            )
            .map_err(|_| ())?;
        if !context_matches(session) {
            return Err(());
        }
        session
            .require_trust(current_self_trust, current_peer_trust)
            .map_err(|_| ())?;
        let next_sealed = seal_current_pair_state(
            session,
            current_self_trust,
            current_peer_trust,
            storage_scope,
            next_generation,
            wrapping_key,
        )?;
        (envelope, next_sealed)
    };
    drop(candidate);
    Ok(PendingSendCandidate {
        next_generation,
        next_sealed,
        envelope,
    })
}

/// Uncommitted native incoming candidate prepared for one room-bound pair.
///
/// This type is private to the native pair implementation and exposes no
/// plaintext, decrypted record, raw provider, file or transport API. It is not
/// a committed or durable record. The caller MUST atomically compare-and-swap
/// the exact old committed generation and record bytes and durably insert
/// `next_sealed`, `sealed_inbox` and the authenticated candidate metadata
/// before opening the committed inbox record or using its plaintext. Retries
/// after that commit MUST open only the stored committed inbox record and MUST
/// NEVER MLS-decrypt the committed client message ID again. The generation is
/// externally anchored and candidate ownership and trust freshness remain
/// caller obligations.
pub(super) struct PendingReceiveCandidate {
    pub(super) next_generation: u64,
    pub(super) next_sealed: Vec<u8>,
    pub(super) sealed_inbox: Vec<u8>,
    pub(super) exact_wire_digest: [u8; 32],
}

/// Prepare one uncommitted native incoming candidate for a room-bound pair.
///
/// Preflights the expected generation from `1` through `i64::MAX - 1` with a
/// checked next generation, a nonzero expected client message ID, a bounded
/// nonempty envelope strictly above the envelope header size and unequal
/// wrapping and inbox keys before restore, decrypt or inbox sealing, with no
/// legacy or other fallback. Restores a fresh isolated candidate provider from
/// the exact immutable committed `record` at `expected_generation`, requires
/// the current protected trust plus the restored room/group/epoch and
/// self/peer identity context to remain unchanged, decrypts exactly one
/// envelope through `TrustedPairSession::decrypt_message_envelope` into a
/// zeroizing plaintext buffer, and immediately rechecks context and trust. The
/// exact wire envelope digest is computed only after successful decryption
/// with the provider crypto hash. It derives the typed next-generation scope
/// and seals the incoming inbox record and candidate provider using that
/// scope. Temporary candidate provider values are wiped best-effort on both
/// success and failure.
///
/// The returned `PendingReceiveCandidate` is NOT committed and the old
/// committed record is never mutated. No plaintext is returned or exposed
/// before the external commit. The caller MUST hold the exclusive
/// single-owner lock for the pair scope, supply current protected trust
/// snapshots fresh at the operation point, and atomically compare-and-swap the
/// exact old generation and record bytes while inserting `next_sealed`,
/// `sealed_inbox` and the authenticated candidate metadata before opening the
/// inbox record or using its plaintext. After commit, retries MUST open only
/// the stored committed inbox record and MUST NEVER MLS-decrypt the committed
/// client message ID again. Generation monotonicity is an external caller
/// anchor; this helper performs no persistence, locking, whole-store rollback
/// detection or crash/restart durability, and provides no product use. On
/// restore, decrypt, digest, inbox seal or provider seal failure no candidate
/// is returned and the old committed record remains unchanged. The provider
/// snapshot layout is pinned to the current OpenMLS/provider implementation
/// and is not a stable wire format.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_pair_receive_candidate(
    current_self_trust: &TrustAcceptor,
    current_peer_trust: &TrustAcceptor,
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    room_id: [u8; 16],
    group_id: [u8; 16],
    epoch: u64,
    storage_scope: [u8; 32],
    record: &[u8],
    expected_generation: u64,
    wrapping_key: &[u8; 32],
    inbox_key: &[u8; 32],
    expected_client_message_id: [u8; 16],
    envelope_bytes: &[u8],
) -> Result<PendingReceiveCandidate, ()> {
    let next_generation = expected_generation.checked_add(1).ok_or(())?;
    if expected_generation == 0
        || next_generation > i64::MAX as u64
        || expected_client_message_id == [0u8; 16]
        || envelope_bytes.len() <= crate::envelope::ENVELOPE_HEADER_SIZE
        || envelope_bytes.len() > crate::envelope::MAX_ENVELOPE_SIZE
        || wrapping_key == inbox_key
    {
        return Err(());
    }
    let mut candidate = SessionProviderCleanup {
        session: Some(restore_current_pair_state(
            record,
            wrapping_key,
            storage_scope,
            current_self_trust,
            self_user_id,
            self_device_id,
            current_peer_trust,
            peer_user_id,
            peer_device_id,
            room_id,
            group_id,
            epoch,
            expected_generation,
        )?),
    };
    let context_matches = |session: &TrustedPairSession| {
        session.room_id == Some(room_id)
            && session.group_id == group_id
            && session.self_user_id == self_user_id
            && session.self_device_id == self_device_id
            && session.peer_user_id == peer_user_id
            && session.peer_device_id == peer_device_id
            && session.group.group_id().as_slice() == group_id
            && session.group.epoch().as_u64() == epoch
    };
    let (sealed_inbox, exact_wire_digest, next_sealed) = {
        let session = candidate.session.as_mut().ok_or(())?;
        if !context_matches(session) {
            return Err(());
        }
        let plaintext = Zeroizing::new(
            session
                .decrypt_message_envelope(
                    current_self_trust,
                    current_peer_trust,
                    expected_client_message_id,
                    envelope_bytes,
                )
                .map_err(|_| ())?,
        );
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(());
        }
        let exact_wire_digest: [u8; 32] = session
            .provider
            .crypto()
            .hash(CIPHERSUITE.hash_algorithm(), envelope_bytes)
            .map_err(|_| ())?
            .try_into()
            .map_err(|_| ())?;
        if !context_matches(session) {
            return Err(());
        }
        session
            .require_trust(current_self_trust, current_peer_trust)
            .map_err(|_| ())?;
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
            next_generation,
        )?;
        let sealed_inbox = super::pair_state_inbox::seal_inbox_record(
            &scope,
            expected_client_message_id,
            exact_wire_digest,
            &plaintext,
            inbox_key,
        )?;
        drop(plaintext);
        let next_sealed = seal_current_pair_state(
            session,
            current_self_trust,
            current_peer_trust,
            storage_scope,
            next_generation,
            wrapping_key,
        )?;
        (sealed_inbox, exact_wire_digest, next_sealed)
    };
    drop(candidate);
    Ok(PendingReceiveCandidate {
        next_generation,
        next_sealed,
        sealed_inbox,
        exact_wire_digest,
    })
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
