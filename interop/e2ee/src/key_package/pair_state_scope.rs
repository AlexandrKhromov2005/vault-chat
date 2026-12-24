//! Private native typed AAD scope for proposed pair-state records.
//!
//! This module is a narrow PROPOSED internal scope helper only. It adds no
//! public crate, FFI or WASM API, no parsing, no arbitrary domain or field
//! overrides, no storage integration and no production record format. Its
//! fixed domain label is distinct from the Stage 0 test-only snapshot domain
//! and does not commit a production wire or database format.
//!
//! `PairStateScope::derive` binds the identities and public keys accepted by
//! two current protected `TrustAcceptor` snapshots, the caller's explicit
//! nonzero 32-byte expected storage scope, explicit nonzero room/group IDs,
//! both trust versions, bounded canonical full trust-state digests, and the
//! caller-expected MLS epoch and storage generation (positive signed SQLite
//! range; trust versions and MLS epochs preserve their full unsigned range). Callers MUST independently
//! verify that both trust snapshots are current and trusted before relying on
//! the derived scope; this module does not read or authenticate a durable
//! trust store. The generation is caller-supplied and rollback protection is
//! not provided here: monotonic generation and whole-store rollback detection
//! must be externally anchored.
//!
//! The AAD is fixed-size, fixed-order, big-endian where applicable and bounded
//! by the sibling sealed-record AAD limit. No raw secret, provider, signer or
//! private key material is included or exposed, and the scope has no debug
//! output. Until native owner/storage integration exists, it is a private
//! sibling helper only, so dead-code analysis is allowed narrowly here.

#![allow(dead_code)]

use super::{
    CIPHERSUITE, expected_identity, pair_state_seal::MAX_SEALED_AAD_SIZE, validate_pair_ids,
};
use crate::device_identity::TrustAcceptor;
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider};
use openmls_rust_crypto::OpenMlsRustCrypto;

const PAIR_STATE_DOMAIN: &[u8] = b"vault-chat/e2ee/pair-state/v1";
const PAIR_INBOX_DOMAIN: &[u8] = b"vault-chat/e2ee/pair-inbox/v1";
const SELF_TRUST_STATE_DIGEST_DOMAIN: &[u8] = b"vault-chat/e2ee/pair-state/v1/self-trust-state";
const PEER_TRUST_STATE_DIGEST_DOMAIN: &[u8] = b"vault-chat/e2ee/pair-state/v1/peer-trust-state";
const MAX_TRUST_STATE_JSON_BYTES: usize = 128 * 1024;
const PAIR_STATE_RECORD_TYPE: u8 = 1;
const PAIR_STATE_RECORD_VERSION: u8 = 1;
const PAIR_INBOX_RECORD_TYPE: u8 = 2;
const PAIR_INBOX_RECORD_VERSION: u8 = 1;
const PAIR_STATE_PINNED_STORAGE_VERSION: u32 = 1;
const PAIR_STATE_AAD_SIZE: usize =
    PAIR_STATE_DOMAIN.len() + 1 + 1 + 4 + 32 + 6 * 16 + 2 * 8 + 2 * 32 + 2 * 32 + 2 * 8;
const PAIR_INBOX_AAD_SIZE: usize =
    PAIR_INBOX_DOMAIN.len() + 1 + 1 + 4 + 32 + 6 * 16 + 2 * 8 + 2 * 32 + 2 * 32 + 2 * 8 + 16 + 32;

pub(super) struct PairStateScope {
    scope_digest: [u8; 32],
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    room_id: [u8; 16],
    group_id: [u8; 16],
    self_trust_version: u64,
    peer_trust_version: u64,
    self_trust_digest: [u8; 32],
    peer_trust_digest: [u8; 32],
    self_public_key_fingerprint: [u8; 32],
    peer_public_key_fingerprint: [u8; 32],
    epoch: u64,
    generation: u64,
}

fn validate_scope(scope: &PairStateScope) -> Result<(), ()> {
    if scope.scope_digest == [0u8; 32]
        || scope.self_user_id == [0u8; 16]
        || scope.self_device_id == [0u8; 16]
        || scope.peer_user_id == [0u8; 16]
        || scope.peer_device_id == [0u8; 16]
        || scope.self_user_id == scope.peer_user_id
        || scope.self_device_id == scope.peer_device_id
        || scope.room_id == [0u8; 16]
        || scope.group_id == [0u8; 16]
        || scope.self_trust_version == 0
        || scope.peer_trust_version == 0
        || scope.self_trust_digest == [0u8; 32]
        || scope.peer_trust_digest == [0u8; 32]
        || scope.self_public_key_fingerprint == [0u8; 32]
        || scope.peer_public_key_fingerprint == [0u8; 32]
        || scope.generation == 0
        || scope.generation > i64::MAX as u64
    {
        return Err(());
    }
    Ok(())
}

fn public_key_fingerprint(public_key: &[u8; 32]) -> Result<[u8; 32], ()> {
    let provider = OpenMlsRustCrypto::default();
    let digest = provider
        .crypto()
        .hash(CIPHERSUITE.hash_algorithm(), public_key)
        .map_err(|_| ())?;
    if digest.len() != 32 {
        return Err(());
    }
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(digest.as_slice());
    Ok(fingerprint)
}

fn trust_state_digest(trust: &TrustAcceptor, domain: &[u8]) -> Result<[u8; 32], ()> {
    let state_json = trust.to_state_json().map_err(|_| ())?;
    if state_json.is_empty() || state_json.len() > MAX_TRUST_STATE_JSON_BYTES {
        return Err(());
    }
    let mut input = Vec::with_capacity(domain.len() + state_json.len());
    input.extend_from_slice(domain);
    input.extend_from_slice(state_json.as_bytes());
    let provider = OpenMlsRustCrypto::default();
    let digest = provider
        .crypto()
        .hash(CIPHERSUITE.hash_algorithm(), &input)
        .map_err(|_| ())?;
    if digest.len() != 32 {
        return Err(());
    }
    let mut state_digest = [0u8; 32];
    state_digest.copy_from_slice(digest.as_slice());
    Ok(state_digest)
}

impl PairStateScope {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn derive(
        self_trust: &TrustAcceptor,
        peer_trust: &TrustAcceptor,
        scope: [u8; 32],
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        room_id: [u8; 16],
        group_id: [u8; 16],
        epoch: u64,
        generation: u64,
    ) -> Result<Self, ()> {
        if scope == [0u8; 32]
            || room_id == [0u8; 16]
            || generation == 0
            || generation > i64::MAX as u64
        {
            return Err(());
        }
        validate_pair_ids(
            self_user_id,
            self_device_id,
            peer_user_id,
            peer_device_id,
            group_id,
        )
        .map_err(|_| ())?;
        let self_id =
            expected_identity(self_trust, self_user_id, self_device_id).map_err(|_| ())?;
        let peer_id =
            expected_identity(peer_trust, peer_user_id, peer_device_id).map_err(|_| ())?;
        if self_id.public_key == peer_id.public_key {
            return Err(());
        }
        let self_trust_version = self_trust.state().ok_or(())?.version;
        let peer_trust_version = peer_trust.state().ok_or(())?.version;
        if self_trust_version == 0 || peer_trust_version == 0 {
            return Err(());
        }
        let derived = Self {
            scope_digest: scope,
            self_user_id,
            self_device_id,
            peer_user_id,
            peer_device_id,
            room_id,
            group_id,
            self_trust_version,
            peer_trust_version,
            self_trust_digest: trust_state_digest(self_trust, SELF_TRUST_STATE_DIGEST_DOMAIN)?,
            peer_trust_digest: trust_state_digest(peer_trust, PEER_TRUST_STATE_DIGEST_DOMAIN)?,
            self_public_key_fingerprint: public_key_fingerprint(&self_id.public_key)?,
            peer_public_key_fingerprint: public_key_fingerprint(&peer_id.public_key)?,
            epoch,
            generation,
        };
        validate_scope(&derived)?;
        Ok(derived)
    }

    pub(super) fn aad(&self) -> Result<Vec<u8>, ()> {
        validate_scope(self)?;
        let mut aad = Vec::with_capacity(PAIR_STATE_AAD_SIZE);
        aad.extend_from_slice(PAIR_STATE_DOMAIN);
        aad.push(PAIR_STATE_RECORD_TYPE);
        aad.push(PAIR_STATE_RECORD_VERSION);
        aad.extend_from_slice(&PAIR_STATE_PINNED_STORAGE_VERSION.to_be_bytes());
        aad.extend_from_slice(&self.scope_digest);
        aad.extend_from_slice(&self.self_user_id);
        aad.extend_from_slice(&self.self_device_id);
        aad.extend_from_slice(&self.peer_user_id);
        aad.extend_from_slice(&self.peer_device_id);
        aad.extend_from_slice(&self.room_id);
        aad.extend_from_slice(&self.group_id);
        aad.extend_from_slice(&self.self_trust_version.to_be_bytes());
        aad.extend_from_slice(&self.peer_trust_version.to_be_bytes());
        aad.extend_from_slice(&self.self_trust_digest);
        aad.extend_from_slice(&self.peer_trust_digest);
        aad.extend_from_slice(&self.self_public_key_fingerprint);
        aad.extend_from_slice(&self.peer_public_key_fingerprint);
        aad.extend_from_slice(&self.epoch.to_be_bytes());
        aad.extend_from_slice(&self.generation.to_be_bytes());
        if aad.len() != PAIR_STATE_AAD_SIZE || aad.len() > MAX_SEALED_AAD_SIZE {
            return Err(());
        }
        Ok(aad)
    }

    /// Encode the fixed proposed inbox AAD for this full post-receive state
    /// scope, the expected client message ID and the independently known exact
    /// incoming canonical envelope wire digest.
    ///
    /// The caller MUST derive `scope` with the post-receive generation and
    /// current expected peer/room/trust metadata. The 32-byte digest is the
    /// public SHA-256 of the exact canonical incoming envelope bytes or an
    /// independently persisted authenticated digest; the header in an inbox
    /// record is not trusted before AEAD. Nil message IDs and all-zero digests
    /// are rejected, and no domain or field override is accepted.
    pub(super) fn inbox_aad(
        &self,
        expected_client_message_id: [u8; 16],
        exact_wire_digest: [u8; 32],
    ) -> Result<Vec<u8>, ()> {
        validate_scope(self)?;
        if expected_client_message_id == [0u8; 16] || exact_wire_digest == [0u8; 32] {
            return Err(());
        }
        let mut aad = Vec::with_capacity(PAIR_INBOX_AAD_SIZE);
        aad.extend_from_slice(PAIR_INBOX_DOMAIN);
        aad.push(PAIR_INBOX_RECORD_TYPE);
        aad.push(PAIR_INBOX_RECORD_VERSION);
        aad.extend_from_slice(&PAIR_STATE_PINNED_STORAGE_VERSION.to_be_bytes());
        aad.extend_from_slice(&self.scope_digest);
        aad.extend_from_slice(&self.self_user_id);
        aad.extend_from_slice(&self.self_device_id);
        aad.extend_from_slice(&self.peer_user_id);
        aad.extend_from_slice(&self.peer_device_id);
        aad.extend_from_slice(&self.room_id);
        aad.extend_from_slice(&self.group_id);
        aad.extend_from_slice(&self.self_trust_version.to_be_bytes());
        aad.extend_from_slice(&self.peer_trust_version.to_be_bytes());
        aad.extend_from_slice(&self.self_trust_digest);
        aad.extend_from_slice(&self.peer_trust_digest);
        aad.extend_from_slice(&self.self_public_key_fingerprint);
        aad.extend_from_slice(&self.peer_public_key_fingerprint);
        aad.extend_from_slice(&self.epoch.to_be_bytes());
        aad.extend_from_slice(&self.generation.to_be_bytes());
        aad.extend_from_slice(&expected_client_message_id);
        aad.extend_from_slice(&exact_wire_digest);
        if aad.len() != PAIR_INBOX_AAD_SIZE || aad.len() > MAX_SEALED_AAD_SIZE {
            return Err(());
        }
        Ok(aad)
    }
}
