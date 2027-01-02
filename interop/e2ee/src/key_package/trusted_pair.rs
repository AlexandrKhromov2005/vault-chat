//! Native opaque MLS pair session bound to accepted device trust.
//!
//! This module deliberately reuses the validated ordinary KeyPackage issuer,
//! sealed storage record, and private restored OpenMLS provider from the parent
//! module. It does not expose any provider, signing seed, or public binding API.
//!
//! Native restoration and in-memory MLS state do not make KeyPackage delivery
//! durable or replay-resistant across process restarts. The caller must
//! atomically consume/record a package in its protected storage before invoking
//! `TrustedPairSession::join`, and must persist dedicated single-owner session
//! state if durability is required.

use super::{
    CIPHERSUITE, CREDENTIAL_DOMAIN, KeyPackageError, MAX_SIGNER_PAYLOAD_SIZE, RestoredKeyPackage,
    SealedKeyPackageError, VerifiedSigner, local_unix_seconds, restore_key_package,
    trusted_device_public_key, validate_key_package, verified_key_package_supports_room_context,
};
use crate::device_identity::TrustAcceptor;
use crate::envelope::{
    canonical_text_aad, decode_canonical_envelope, decode_strict_aad, encode_canonical_envelope,
};
use crate::group::{
    MAX_AAD_SIZE, MAX_CIPHERTEXT_SIZE, MAX_KEY_PACKAGE_SIZE, MAX_PLAINTEXT_SIZE,
    MAX_RATCHET_TREE_SIZE, MAX_WELCOME_SIZE,
};
use crate::room_context::{
    ROOM_CONTEXT_EXTENSION_ID, construct_room_context_extensions, room_context_capabilities,
    verify_room_context_extensions,
};
use ed25519_dalek::VerifyingKey;
use openmls::prelude::{
    BasicCredential, CredentialType, CredentialWithKey, Extension, ExtensionType, Extensions,
    GroupContext, GroupId, LeafNode, LeafNodeIndex, MlsGroup, MlsGroupCreateConfig,
    MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsCrypto, OpenMlsProvider,
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage, RatchetTreeIn,
    Sender, SenderRatchetConfiguration, StagedWelcome,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer;
use tls_codec::{Deserialize as _, Serialize as _};
use zeroize::Zeroizing;

#[path = "pair_state_codec.rs"]
mod pair_state_codec;
#[path = "pair_state_inbox.rs"]
mod pair_state_inbox;
#[path = "pair_state_scope.rs"]
mod pair_state_scope;
#[path = "pair_state_seal.rs"]
mod pair_state_seal;
#[path = "pair_state_snapshot.rs"]
mod pair_state_snapshot;

const SENDER_RATCHET_OUT_OF_ORDER_TOLERANCE: u32 = 257;
const SENDER_RATCHET_MAX_FORWARD_DISTANCE: u32 = 1024;
const MAX_PAST_EPOCHS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustedPairError {
    InvalidInput,
    InvalidTrust,
    IdentityMismatch,
    UnknownDevice,
    RevokedDevice,
    AuthenticationFailed,
    Rejected,
}

impl std::fmt::Display for TrustedPairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid trusted pair input",
            Self::InvalidTrust => "invalid trust state",
            Self::IdentityMismatch => "trusted pair identity mismatch",
            Self::UnknownDevice => "unknown device",
            Self::RevokedDevice => "revoked device",
            Self::AuthenticationFailed => "sealed key package authentication failed",
            Self::Rejected => "trusted pair operation rejected",
        })
    }
}

impl std::error::Error for TrustedPairError {}

fn map_key_package_error(error: KeyPackageError) -> TrustedPairError {
    match error {
        KeyPackageError::InvalidInput => TrustedPairError::InvalidInput,
        KeyPackageError::InvalidTrust => TrustedPairError::InvalidTrust,
        KeyPackageError::IdentityMismatch => TrustedPairError::IdentityMismatch,
        KeyPackageError::UnknownDevice => TrustedPairError::UnknownDevice,
        KeyPackageError::RevokedDevice => TrustedPairError::RevokedDevice,
        _ => TrustedPairError::Rejected,
    }
}

fn map_sealed_error(error: SealedKeyPackageError) -> TrustedPairError {
    match error {
        SealedKeyPackageError::InvalidInput => TrustedPairError::InvalidInput,
        SealedKeyPackageError::InvalidTrust => TrustedPairError::InvalidTrust,
        SealedKeyPackageError::IdentityMismatch => TrustedPairError::IdentityMismatch,
        SealedKeyPackageError::AuthenticationFailed => TrustedPairError::AuthenticationFailed,
        SealedKeyPackageError::Rejected => TrustedPairError::Rejected,
    }
}

fn pair_create_config(room_id: Option<[u8; 16]>) -> Result<MlsGroupCreateConfig, TrustedPairError> {
    let mut builder = MlsGroupCreateConfig::builder()
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(
            SENDER_RATCHET_OUT_OF_ORDER_TOLERANCE,
            SENDER_RATCHET_MAX_FORWARD_DISTANCE,
        ))
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS);
    if let Some(room_id) = room_id {
        let extensions = construct_room_context_extensions(room_id)
            .map_err(|_| TrustedPairError::InvalidInput)?;
        builder = builder
            .capabilities(room_context_capabilities())
            .with_group_context_extensions(extensions);
    }
    Ok(builder.build())
}

fn verify_pair_group_context(
    extensions: &Extensions<GroupContext>,
    room_id: Option<[u8; 16]>,
) -> Result<(), TrustedPairError> {
    match room_id {
        Some(room_id) => verify_room_context_extensions(extensions, room_id)
            .map_err(|_| TrustedPairError::Rejected),
        None => {
            let room_extension = ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID);
            for extension in extensions.iter() {
                match extension {
                    Extension::Unknown(extension_type, _)
                        if *extension_type == ROOM_CONTEXT_EXTENSION_ID =>
                    {
                        return Err(TrustedPairError::Rejected);
                    }
                    Extension::RequiredCapabilities(required)
                        if required.extension_types().contains(&room_extension) =>
                    {
                        return Err(TrustedPairError::Rejected);
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }
}

fn leaf_node_supports_room_context(leaf: &LeafNode) -> bool {
    leaf.capabilities()
        .extensions()
        .contains(&ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID))
}

fn verify_bound_group_state(
    group: &MlsGroup,
    room_id: Option<[u8; 16]>,
) -> Result<(), TrustedPairError> {
    verify_pair_group_context(group.extensions(), room_id)?;
    if room_id.is_some() {
        let own_leaf = group.own_leaf_node().ok_or(TrustedPairError::Rejected)?;
        if !leaf_node_supports_room_context(own_leaf) {
            return Err(TrustedPairError::Rejected);
        }
    }
    Ok(())
}

fn pair_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(
            SENDER_RATCHET_OUT_OF_ORDER_TOLERANCE,
            SENDER_RATCHET_MAX_FORWARD_DISTANCE,
        ))
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .build()
}

struct ExpectedIdentity {
    public_key: [u8; 32],
    verifying_key: VerifyingKey,
    credential: Vec<u8>,
}

fn canonical_credential(
    user_id: [u8; 16],
    device_id: [u8; 16],
    public_key: [u8; 32],
) -> Result<Vec<u8>, TrustedPairError> {
    let provider = OpenMlsRustCrypto::default();
    let fingerprint = provider
        .crypto()
        .hash(CIPHERSUITE.hash_algorithm(), &public_key)
        .map_err(|_| TrustedPairError::Rejected)?;
    if fingerprint.len() != 32 {
        return Err(TrustedPairError::Rejected);
    }
    let mut credential = Vec::with_capacity(CREDENTIAL_DOMAIN.len() + 16 + 16 + fingerprint.len());
    credential.extend_from_slice(CREDENTIAL_DOMAIN);
    credential.extend_from_slice(&user_id);
    credential.extend_from_slice(&device_id);
    credential.extend_from_slice(&fingerprint);
    Ok(credential)
}

fn expected_identity(
    trust: &TrustAcceptor,
    expected_user_id: [u8; 16],
    expected_device_id: [u8; 16],
) -> Result<ExpectedIdentity, TrustedPairError> {
    let public_key = trusted_device_public_key(trust, expected_user_id, expected_device_id)
        .map_err(map_key_package_error)?;
    let verifying_key =
        VerifyingKey::from_bytes(&public_key).map_err(|_| TrustedPairError::InvalidTrust)?;
    if verifying_key.is_weak() || verifying_key.to_bytes() != public_key {
        return Err(TrustedPairError::InvalidTrust);
    }
    let credential = canonical_credential(expected_user_id, expected_device_id, public_key)?;
    Ok(ExpectedIdentity {
        public_key,
        verifying_key,
        credential,
    })
}

fn validate_pair_ids(
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    group_id: [u8; 16],
) -> Result<(), TrustedPairError> {
    if self_user_id == [0u8; 16]
        || self_device_id == [0u8; 16]
        || peer_user_id == [0u8; 16]
        || peer_device_id == [0u8; 16]
        || self_user_id == peer_user_id
        || self_device_id == peer_device_id
    {
        return Err(TrustedPairError::IdentityMismatch);
    }
    if group_id == [0u8; 16] {
        return Err(TrustedPairError::InvalidInput);
    }
    Ok(())
}

fn verify_roster(
    group: &MlsGroup,
    expected_group_id: [u8; 16],
    self_credential: &[u8],
    self_public_key: &[u8; 32],
    peer_credential: &[u8],
    peer_public_key: &[u8; 32],
) -> Result<(LeafNodeIndex, LeafNodeIndex), TrustedPairError> {
    if group.group_id().as_slice() != expected_group_id || self_public_key == peer_public_key {
        return Err(TrustedPairError::Rejected);
    }
    let mut member_count = 0usize;
    let mut self_index = None;
    let mut peer_index = None;
    for member in group.members() {
        member_count += 1;
        if member_count > 2 || member.credential.credential_type() != CredentialType::Basic {
            return Err(TrustedPairError::Rejected);
        }
        let credential = member.credential.serialized_content();
        let signature_key = member.signature_key.as_slice();
        if credential == self_credential && signature_key == &self_public_key[..] {
            if self_index.replace(member.index).is_some() {
                return Err(TrustedPairError::Rejected);
            }
        } else if credential == peer_credential && signature_key == &peer_public_key[..] {
            if peer_index.replace(member.index).is_some() {
                return Err(TrustedPairError::Rejected);
            }
        } else {
            return Err(TrustedPairError::Rejected);
        }
    }
    match (self_index, peer_index) {
        (Some(self_index), Some(peer_index))
            if member_count == 2
                && self_index != peer_index
                && self_index == group.own_leaf_index() =>
        {
            Ok((self_index, peer_index))
        }
        _ => Err(TrustedPairError::Rejected),
    }
}

trait SenderMatches {
    fn is_member(&self, index: LeafNodeIndex) -> bool;
}

impl SenderMatches for Sender {
    fn is_member(&self, index: LeafNodeIndex) -> bool {
        matches!(self, Sender::Member(member) if member == &index)
    }
}

/// TLS-serialized membership objects for the committed pair Add.
pub struct TrustedPairAddition {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
    pub ratchet_tree: Vec<u8>,
}

/// Opaque native pair session. It owns its private OpenMLS provider and group
/// state, has no `Clone`/`Debug`, and exports no key material or provider.
/// The caller allocates a unique group ID; no persistent MLS state or physical
/// memory erasure guarantee is made by this in-memory native object.
pub struct TrustedPairSession {
    provider: OpenMlsRustCrypto,
    group: MlsGroup,
    self_trust: TrustAcceptor,
    peer_trust: TrustAcceptor,
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    self_public_key: [u8; 32],
    self_verifying_key: VerifyingKey,
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    peer_public_key: [u8; 32],
    self_credential: Vec<u8>,
    peer_credential: Vec<u8>,
    group_id: [u8; 16],
    room_id: Option<[u8; 16]>,
    peer_index: LeafNodeIndex,
}

impl TrustedPairSession {
    /// Consume a fresh locally constructed create/join session and return its
    /// actual group epoch and opaque initial durable journal sealed record at
    /// generation 1.
    ///
    /// ONLY callable on a fresh locally constructed create/join session before
    /// data-plane use. By-value consumes the session and leaves no live alias
    /// or handle; the caller MUST hold the exclusive pair scope, obtain the
    /// peer KeyPackage atomically for create, irreversibly consume its own
    /// local KeyPackage before join, and commit generation 1 before releasing
    /// membership transport. On failure or discard, the caller MUST NOT reuse the consumed
    /// live session or KeyPackage. This is internal only: no generic export,
    /// arbitrary generation, raw provider, public API or FFI, and no product
    /// activation. Existing strict room-bound, trust, roster and active-group
    /// checks apply; any failure maps to `Rejected`.
    pub(super) fn into_initial_journal_sealed(
        self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
        storage_scope: [u8; 32],
        wrapping_key: &[u8; 32],
    ) -> Result<(u64, Vec<u8>), TrustedPairError> {
        self::pair_state_snapshot::seal_initial_pair_journal(
            self,
            current_self_trust,
            current_peer_trust,
            storage_scope,
            wrapping_key,
        )
        .map_err(|_| TrustedPairError::Rejected)
    }

    /// Verify a sealed initial receiver journal without returning a live MLS
    /// handle; only the deterministic public ACK identity is returned.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn authenticate_initial_journal_sealed(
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
    ) -> Result<[u8; 32], TrustedPairError> {
        pair_state_snapshot::authenticate_initial_pair_journal(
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
        )
        .map_err(|_| TrustedPairError::Rejected)
    }

    /// Create the legacy non-room-bound pair as the first member using accepted
    /// local trust, an external Ed25519 signer, the peer's accepted trust, and a
    /// validated ordinary peer KeyPackage.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        signer: &impl Signer,
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        peer_key_package_bytes: &[u8],
        group_id: [u8; 16],
    ) -> Result<(Self, TrustedPairAddition), TrustedPairError> {
        Self::create_inner(
            self_trust,
            self_user_id,
            self_device_id,
            signer,
            peer_trust,
            peer_user_id,
            peer_device_id,
            peer_key_package_bytes,
            group_id,
            None,
        )
    }

    /// Create a room-bound pair as the first member. `room_id` is a separate
    /// nonzero identifier from `group_id`; it is never derived or defaulted.
    /// They are independent explicit inputs with distinct semantics, so equal
    /// byte values are not rejected and do not bypass room binding.
    /// The peer KeyPackage must advertise the signed LeafNode `0xF101`
    /// capability, and the created group's own leaf capability and GroupContext
    /// are verified for the room.
    #[allow(clippy::too_many_arguments)]
    pub fn create_room_bound(
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        signer: &impl Signer,
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        peer_key_package_bytes: &[u8],
        group_id: [u8; 16],
        room_id: [u8; 16],
    ) -> Result<(Self, TrustedPairAddition), TrustedPairError> {
        Self::create_inner(
            self_trust,
            self_user_id,
            self_device_id,
            signer,
            peer_trust,
            peer_user_id,
            peer_device_id,
            peer_key_package_bytes,
            group_id,
            Some(room_id),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_inner(
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        signer: &impl Signer,
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        peer_key_package_bytes: &[u8],
        group_id: [u8; 16],
        room_id: Option<[u8; 16]>,
    ) -> Result<(Self, TrustedPairAddition), TrustedPairError> {
        if room_id == Some([0u8; 16]) {
            return Err(TrustedPairError::InvalidInput);
        }
        validate_pair_ids(
            self_user_id,
            self_device_id,
            peer_user_id,
            peer_device_id,
            group_id,
        )?;
        let self_id = expected_identity(self_trust, self_user_id, self_device_id)?;
        let peer_id = expected_identity(peer_trust, peer_user_id, peer_device_id)?;
        if self_id.public_key == peer_id.public_key {
            return Err(TrustedPairError::IdentityMismatch);
        }

        let now = local_unix_seconds().map_err(|_| TrustedPairError::InvalidInput)?;
        let verified_peer = validate_key_package(
            peer_trust,
            peer_user_id,
            peer_device_id,
            peer_key_package_bytes,
            now,
        )
        .map_err(map_key_package_error)?;
        if verified_peer.key_package().last_resort() {
            return Err(TrustedPairError::Rejected);
        }
        if room_id.is_some() && !verified_key_package_supports_room_context(&verified_peer) {
            return Err(TrustedPairError::Rejected);
        }
        let leaf_node = verified_peer.key_package().leaf_node();
        let leaf_credential = leaf_node.credential();
        if leaf_credential.credential_type() != CredentialType::Basic
            || leaf_credential.serialized_content() != peer_id.credential.as_slice()
            || leaf_node.signature_key().as_slice() != peer_id.public_key.as_slice()
        {
            return Err(TrustedPairError::Rejected);
        }
        let peer_key_package = verified_peer.into_key_package();

        let provider = OpenMlsRustCrypto::default();
        let wrapped_signer = VerifiedSigner {
            inner: signer,
            verifying_key: self_id.verifying_key.clone(),
            max_payload_size: MAX_SIGNER_PAYLOAD_SIZE,
        };
        let self_credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(self_id.credential.clone()).into(),
            signature_key: self_id.public_key.as_slice().into(),
        };
        let create_config = pair_create_config(room_id)?;
        let mut group = MlsGroup::new_with_group_id(
            &provider,
            &wrapped_signer,
            &create_config,
            GroupId::from_slice(&group_id),
            self_credential_with_key,
        )
        .map_err(|_| TrustedPairError::Rejected)?;
        verify_bound_group_state(&group, room_id)?;
        let (commit, welcome, _) = group
            .add_members(&provider, &wrapped_signer, &[peer_key_package])
            .map_err(|_| TrustedPairError::Rejected)?;
        let commit = commit
            .tls_serialize_detached()
            .map_err(|_| TrustedPairError::Rejected)?;
        let welcome = welcome
            .tls_serialize_detached()
            .map_err(|_| TrustedPairError::Rejected)?;
        if welcome.is_empty() || welcome.len() > MAX_WELCOME_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        group
            .merge_pending_commit(&provider)
            .map_err(|_| TrustedPairError::Rejected)?;
        verify_bound_group_state(&group, room_id)?;
        let ratchet_tree = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|_| TrustedPairError::Rejected)?;
        if ratchet_tree.is_empty() || ratchet_tree.len() > MAX_RATCHET_TREE_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        let (_self_index, peer_index) = verify_roster(
            &group,
            group_id,
            &self_id.credential,
            &self_id.public_key,
            &peer_id.credential,
            &peer_id.public_key,
        )?;

        Ok((
            Self {
                provider,
                group,
                self_trust: self_trust.clone(),
                peer_trust: peer_trust.clone(),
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
                room_id,
                peer_index,
            },
            TrustedPairAddition {
                commit,
                welcome,
                ratchet_tree,
            },
        ))
    }

    /// Restore a sealed local KeyPackage and join the expected legacy
    /// non-room-bound pair group.
    ///
    /// The sealed record is restored with the exact scope, reference, identity,
    /// and current accepted trust via `restore_key_package`. Its private
    /// `RestoredKeyPackage` provider is consumed by value and never exposed.
    /// A Welcome carrying room binding or an explicit room capability
    /// requirement is rejected.
    ///
    /// Durable replay resistance is intentionally outside this native codec:
    /// the caller must atomically consume/journal the package before invoking
    /// this method.
    #[allow(clippy::too_many_arguments)]
    pub fn join(
        sealed_record: &[u8],
        storage_key: [u8; 32],
        scope: [u8; 32],
        expected_reference: [u8; 32],
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        expected_group_id: [u8; 16],
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> Result<Self, TrustedPairError> {
        Self::join_inner(
            sealed_record,
            storage_key,
            scope,
            expected_reference,
            self_trust,
            self_user_id,
            self_device_id,
            peer_trust,
            peer_user_id,
            peer_device_id,
            expected_group_id,
            None,
            welcome_bytes,
            ratchet_tree_bytes,
        )
    }

    /// Restore a sealed local KeyPackage and join a room-bound pair group.
    /// `expected_room_id` is a separate nonzero identifier from
    /// `expected_group_id`; it is never derived or defaulted. They are
    /// independent explicit inputs with distinct semantics, so equal byte
    /// values are not rejected and do not bypass room binding. The restored
    /// local package must advertise the signed LeafNode `0xF101` capability
    /// before the staged Welcome is consumed. Before `into_group`, the staged
    /// own leaf and Welcome sender must also advertise it; after `into_group`,
    /// the group's own leaf capability and authenticated GroupContext are
    /// re-verified for the exact room and strict RequiredCapabilities profile.
    #[allow(clippy::too_many_arguments)]
    pub fn join_room_bound(
        sealed_record: &[u8],
        storage_key: [u8; 32],
        scope: [u8; 32],
        expected_reference: [u8; 32],
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        expected_group_id: [u8; 16],
        expected_room_id: [u8; 16],
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> Result<Self, TrustedPairError> {
        Self::join_inner(
            sealed_record,
            storage_key,
            scope,
            expected_reference,
            self_trust,
            self_user_id,
            self_device_id,
            peer_trust,
            peer_user_id,
            peer_device_id,
            expected_group_id,
            Some(expected_room_id),
            welcome_bytes,
            ratchet_tree_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn join_inner(
        sealed_record: &[u8],
        storage_key: [u8; 32],
        scope: [u8; 32],
        expected_reference: [u8; 32],
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        expected_group_id: [u8; 16],
        room_id: Option<[u8; 16]>,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> Result<Self, TrustedPairError> {
        let storage_key = Zeroizing::new(storage_key);
        if room_id == Some([0u8; 16]) {
            return Err(TrustedPairError::InvalidInput);
        }
        validate_pair_ids(
            self_user_id,
            self_device_id,
            peer_user_id,
            peer_device_id,
            expected_group_id,
        )?;
        let self_id = expected_identity(self_trust, self_user_id, self_device_id)?;
        let peer_id = expected_identity(peer_trust, peer_user_id, peer_device_id)?;
        if self_id.public_key == peer_id.public_key {
            return Err(TrustedPairError::IdentityMismatch);
        }

        let restored = restore_key_package(
            sealed_record,
            *storage_key,
            scope,
            self_trust,
            self_user_id,
            self_device_id,
            expected_reference,
        )
        .map_err(map_sealed_error)?;
        let RestoredKeyPackage {
            _provider: provider,
            wire,
            reference,
        } = restored;
        if reference != expected_reference || wire.is_empty() || wire.len() > MAX_KEY_PACKAGE_SIZE {
            return Err(TrustedPairError::Rejected);
        }
        if room_id.is_some() {
            let now = local_unix_seconds().map_err(|_| TrustedPairError::InvalidInput)?;
            let verified_local =
                validate_key_package(self_trust, self_user_id, self_device_id, &wire, now)
                    .map_err(map_key_package_error)?;
            if verified_local.key_package().last_resort()
                || !verified_key_package_supports_room_context(&verified_local)
            {
                return Err(TrustedPairError::Rejected);
            }
        }

        if welcome_bytes.is_empty() || welcome_bytes.len() > MAX_WELCOME_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        if ratchet_tree_bytes.is_empty() || ratchet_tree_bytes.len() > MAX_RATCHET_TREE_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        let message = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|_| TrustedPairError::InvalidInput)?;
        let welcome = match message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err(TrustedPairError::InvalidInput),
        };
        let ratchet_tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree_bytes)
            .map_err(|_| TrustedPairError::InvalidInput)?;
        let staged = StagedWelcome::new_from_welcome(
            &provider,
            &pair_join_config(),
            welcome,
            Some(ratchet_tree),
        )
        .map_err(|_| TrustedPairError::Rejected)?;
        if staged.group_context().group_id().as_slice() != expected_group_id {
            return Err(TrustedPairError::Rejected);
        }
        verify_pair_group_context(staged.group_context().extensions(), room_id)?;
        if room_id.is_some() {
            let staged_own_leaf = staged.own_leaf_node().ok_or(TrustedPairError::Rejected)?;
            let welcome_sender = staged
                .welcome_sender()
                .map_err(|_| TrustedPairError::Rejected)?;
            if !leaf_node_supports_room_context(staged_own_leaf)
                || !leaf_node_supports_room_context(welcome_sender)
            {
                return Err(TrustedPairError::Rejected);
            }
        }
        let group = staged
            .into_group(&provider)
            .map_err(|_| TrustedPairError::Rejected)?;
        verify_bound_group_state(&group, room_id)?;
        let (_self_index, peer_index) = verify_roster(
            &group,
            expected_group_id,
            &self_id.credential,
            &self_id.public_key,
            &peer_id.credential,
            &peer_id.public_key,
        )?;

        Ok(Self {
            provider,
            group,
            self_trust: self_trust.clone(),
            peer_trust: peer_trust.clone(),
            self_user_id,
            self_device_id,
            self_public_key: self_id.public_key,
            self_verifying_key: self_id.verifying_key,
            peer_user_id,
            peer_device_id,
            peer_public_key: peer_id.public_key,
            self_credential: self_id.credential,
            peer_credential: peer_id.credential,
            group_id: expected_group_id,
            room_id,
            peer_index,
        })
    }

    fn require_trust(
        &self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
    ) -> Result<(), TrustedPairError> {
        if current_self_trust != &self.self_trust || current_peer_trust != &self.peer_trust {
            return Err(TrustedPairError::InvalidTrust);
        }
        let self_public_key =
            trusted_device_public_key(current_self_trust, self.self_user_id, self.self_device_id)
                .map_err(map_key_package_error)?;
        let peer_public_key =
            trusted_device_public_key(current_peer_trust, self.peer_user_id, self.peer_device_id)
                .map_err(map_key_package_error)?;
        if self_public_key != self.self_public_key || peer_public_key != self.peer_public_key {
            return Err(TrustedPairError::InvalidTrust);
        }
        let (_self_index, peer_index) = verify_roster(
            &self.group,
            self.group_id,
            &self.self_credential,
            &self.self_public_key,
            &self.peer_credential,
            &self.peer_public_key,
        )?;
        if peer_index != self.peer_index {
            return Err(TrustedPairError::Rejected);
        }
        verify_bound_group_state(&self.group, self.room_id)?;
        Ok(())
    }

    /// Return the bound room/group/epoch/self-device identifiers only after
    /// checking current protected self/peer trust against the unchanged
    /// accepted state, roster, keys, peer index and bound group context.
    /// Legacy non-room-bound sessions are rejected without fallback.
    pub(super) fn bound_context(
        &self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
    ) -> Result<([u8; 16], [u8; 16], u64, [u8; 16]), TrustedPairError> {
        self.require_trust(current_self_trust, current_peer_trust)?;
        let room_id = self.room_id.ok_or(TrustedPairError::Rejected)?;
        Ok((
            room_id,
            self.group_id,
            self.group.epoch().as_u64(),
            self.self_device_id,
        ))
    }

    fn validate_bound_aad(
        &self,
        expected_aad: &[u8],
        sender_device_id: [u8; 16],
    ) -> Result<(), TrustedPairError> {
        let room_id = self.room_id.ok_or(TrustedPairError::Rejected)?;
        let aad = decode_strict_aad(expected_aad).map_err(|_| TrustedPairError::InvalidInput)?;
        if aad.room_id != room_id
            || aad.group_id != self.group_id
            || aad.sender_device_id != sender_device_id
            || aad.epoch != self.group.epoch().as_u64()
        {
            return Err(TrustedPairError::Rejected);
        }
        Ok(())
    }

    /// Create one bounded application message after verifying unchanged accepted
    /// trust snapshots and a valid external Ed25519 signer for this device.
    /// Bound sessions require caller AAD to be the strict canonical 74-byte
    /// version/room/group/epoch/device/client-ID/text AAD; legacy sessions keep
    /// arbitrary bounded AAD.
    pub fn create_message(
        &mut self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
        signer: &impl Signer,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TrustedPairError> {
        self.require_trust(current_self_trust, current_peer_trust)?;
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        if aad.is_empty() || aad.len() > MAX_AAD_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        if self.room_id.is_some() {
            self.validate_bound_aad(aad, self.self_device_id)?;
        }
        let max_payload_size = if self.room_id.is_some() {
            // Room-bound signed content includes the 74-byte canonical AAD and
            // MLS framing in addition to the full 16 KiB plaintext maximum.
            MAX_PLAINTEXT_SIZE + 2 * 1024
        } else {
            MAX_SIGNER_PAYLOAD_SIZE
        };
        let wrapped_signer = VerifiedSigner {
            inner: signer,
            verifying_key: self.self_verifying_key.clone(),
            max_payload_size,
        };
        self.group.set_aad(aad.to_vec());
        let message = self
            .group
            .create_message(&self.provider, &wrapped_signer, plaintext);
        // OpenMLS resets ephemeral AAD on success; also clear it on failure.
        self.group.set_aad(Vec::new());
        let message = message.map_err(|_| TrustedPairError::Rejected)?;
        let bytes = message
            .tls_serialize_detached()
            .map_err(|_| TrustedPairError::Rejected)?;
        if bytes.is_empty() || bytes.len() > MAX_CIPHERTEXT_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        Ok(bytes)
    }

    /// Create one bounded canonical version-1 text envelope for a room-bound
    /// session. The client-provided `client_message_id` must be nonzero; legacy
    /// non-room-bound sessions are rejected before signer or ratchet use.
    /// AAD is composed from the immutable expected room/group, current MLS
    /// epoch, self sender device, client ID, version and text content type.
    /// Existing `create_message` creates the MLS PrivateMessage unchanged, then
    /// `envelope.rs` encodes the exact fixed-u32 canonical wire bytes with no
    /// hex/JSON or fallback path.
    ///
    /// Limitation: because MLS creation runs before envelope encoding, an
    /// unexpected post-create envelope encoding error (for example a ciphertext
    /// above the envelope payload budget) returns an error without returning
    /// ciphertext, but the session ratchet has already advanced. At the 16 KiB
    /// plaintext maximum the bounded MLS ciphertext fits the envelope budget.
    pub fn create_message_envelope(
        &mut self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
        signer: &impl Signer,
        client_message_id: [u8; 16],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TrustedPairError> {
        if client_message_id == [0u8; 16] {
            return Err(TrustedPairError::InvalidInput);
        }
        let (room_id, group_id, epoch, sender_device_id) =
            self.bound_context(current_self_trust, current_peer_trust)?;
        let aad = canonical_text_aad(
            room_id,
            group_id,
            epoch,
            sender_device_id,
            client_message_id,
        )
        .map_err(|_| TrustedPairError::InvalidInput)?;
        let aad_bytes = aad
            .encode_bytes()
            .map_err(|_| TrustedPairError::InvalidInput)?;
        let ciphertext = self.create_message(
            current_self_trust,
            current_peer_trust,
            signer,
            &aad_bytes,
            plaintext,
        )?;
        encode_canonical_envelope(&aad, &ciphertext).map_err(|_| TrustedPairError::InvalidInput)
    }

    /// Decrypt one canonical version-1 text envelope only after validating the
    /// bound session, nil expected client ID, envelope 64 KiB/fixed-u32 length
    /// preflight, canonical AAD metadata, expected peer sender, room, group,
    /// epoch, client ID, version and text content type before MLS processing.
    /// The extracted payload and canonical AAD are forwarded unchanged to
    /// existing `decrypt_message`, which verifies MLS authenticated AAD,
    /// credential, roster and replay without duplicate crypto or fallback.
    pub fn decrypt_message_envelope(
        &mut self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
        expected_client_message_id: [u8; 16],
        envelope_bytes: &[u8],
    ) -> Result<Vec<u8>, TrustedPairError> {
        if expected_client_message_id == [0u8; 16] {
            return Err(TrustedPairError::InvalidInput);
        }
        let (room_id, group_id, epoch, _) =
            self.bound_context(current_self_trust, current_peer_trust)?;
        let decoded = decode_canonical_envelope(envelope_bytes)
            .map_err(|_| TrustedPairError::InvalidInput)?;
        if decoded.aad.room_id != room_id
            || decoded.aad.group_id != group_id
            || decoded.aad.epoch != epoch
            || decoded.aad.sender_device_id != self.peer_device_id
            || decoded.aad.client_message_id != expected_client_message_id
        {
            return Err(TrustedPairError::Rejected);
        }
        self.decrypt_message(
            current_self_trust,
            current_peer_trust,
            &decoded.canonical_aad,
            decoded.private_message,
        )
    }

    /// Decrypt and release one application message only after checking the
    /// expected AAD, authenticated member sender, and expected peer credential.
    /// Bound sessions require strict canonical AAD for the local peer sender
    /// and current epoch before any MLS message decoding or ratchet processing.
    pub fn decrypt_message(
        &mut self,
        current_self_trust: &TrustAcceptor,
        current_peer_trust: &TrustAcceptor,
        expected_aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, TrustedPairError> {
        self.require_trust(current_self_trust, current_peer_trust)?;
        if expected_aad.is_empty() || expected_aad.len() > MAX_AAD_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        if self.room_id.is_some() {
            self.validate_bound_aad(expected_aad, self.peer_device_id)?;
        }
        if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_SIZE {
            return Err(TrustedPairError::InvalidInput);
        }
        let message = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .map_err(|_| TrustedPairError::InvalidInput)?;
        // A fixed two-member pair accepts application messages only;
        // it does not process membership/epoch updates through this path.
        let private_message = match message.extract() {
            MlsMessageBodyIn::PrivateMessage(message) => message,
            _ => return Err(TrustedPairError::InvalidInput),
        };
        // Unauthenticated fast rejection avoids consuming a valid message on
        // caller AAD mismatch; authenticated binding is checked below.
        if private_message.aad() != expected_aad {
            return Err(TrustedPairError::Rejected);
        }
        let protocol_message = ProtocolMessage::from(private_message);
        let processed = self
            .group
            .process_message(&self.provider, protocol_message)
            .map_err(|_| TrustedPairError::Rejected)?;
        if processed.aad() != expected_aad {
            return Err(TrustedPairError::Rejected);
        }
        if !processed.sender().is_member(self.peer_index) {
            return Err(TrustedPairError::Rejected);
        }
        let credential = processed.credential();
        if credential.credential_type() != CredentialType::Basic
            || credential.serialized_content() != self.peer_credential.as_slice()
        {
            return Err(TrustedPairError::Rejected);
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                let bytes = message.into_bytes();
                if bytes.is_empty() || bytes.len() > MAX_PLAINTEXT_SIZE {
                    return Err(TrustedPairError::InvalidInput);
                }
                Ok(bytes)
            }
            _ => Err(TrustedPairError::Rejected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_identity::{ChallengeTombstone, DeviceEntry, TrustState};
    use crate::envelope::{
        AAD_WIRE_SIZE, ENVELOPE_HEADER_SIZE, MAX_ENVELOPE_SIZE, MAX_PAYLOAD_SIZE,
    };
    use crate::key_package::{IssuedKeyPackage, issue_key_package};
    use aes_gcm::aead::{OsRng, rand_core::RngCore};
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage, Lifetime};
    use openmls_traits::signatures::{Signer, SignerError};
    use openmls_traits::types::SignatureScheme;
    use std::collections::{BTreeMap, HashMap};
    use std::sync::RwLock;

    use super::pair_state_codec::{
        MAX_SNAPSHOT_ENTRIES, MAX_SNAPSHOT_KEY_BYTES, MAX_SNAPSHOT_RECORD_SIZE,
        MAX_SNAPSHOT_TOTAL_BYTES, MAX_SNAPSHOT_VALUE_BYTES, SNAPSHOT_HEADER_LEN,
        SNAPSHOT_NONCE_LEN, SNAPSHOT_OVERHEAD,
    };

    struct EdSigner {
        key: SigningKey,
    }

    impl Signer for EdSigner {
        fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            Ok(ed25519_dalek::Signer::sign(&self.key, payload)
                .to_bytes()
                .to_vec())
        }

        fn signature_scheme(&self) -> SignatureScheme {
            CIPHERSUITE.signature_algorithm()
        }
    }

    struct Fixture {
        alice_user: [u8; 16],
        alice_device: [u8; 16],
        alice_trust: TrustAcceptor,
        alice_signer: EdSigner,
        bob_user: [u8; 16],
        bob_device: [u8; 16],
        bob_trust: TrustAcceptor,
        bob_signer: EdSigner,
        group_id: [u8; 16],
        room_id: [u8; 16],
        scope: [u8; 32],
        storage_key: [u8; 32],
        reference: [u8; 32],
        sealed: Vec<u8>,
        wire: Vec<u8>,
    }

    fn signing_key(seed: u8) -> SigningKey {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        bytes[31] = seed.wrapping_mul(17).wrapping_add(3);
        SigningKey::from_bytes(&bytes)
    }

    fn device_entry(device_id: [u8; 16], key: &SigningKey, revoked: bool) -> DeviceEntry {
        DeviceEntry {
            device_id,
            public_key: key.verifying_key().to_bytes(),
            revoked,
        }
    }

    fn trust_acceptor(
        user_id: [u8; 16],
        version: u64,
        entries: Vec<DeviceEntry>,
        challenge_tombstones: Vec<ChallengeTombstone>,
    ) -> TrustAcceptor {
        TrustAcceptor::from_explicit_state(TrustState {
            user_id,
            version,
            entries,
            challenge_tombstones,
        })
        .unwrap()
    }

    fn trust_for(user_id: [u8; 16], device_id: [u8; 16], key: &SigningKey) -> TrustAcceptor {
        TrustAcceptor::from_explicit_trust(user_id, 1, vec![device_entry(device_id, key, false)])
            .unwrap()
    }

    fn fixture() -> Fixture {
        let alice_user = [0x11; 16];
        let alice_device = [0x12; 16];
        let bob_user = [0x21; 16];
        let bob_device = [0x22; 16];
        let alice_key = signing_key(0x51);
        let bob_key = signing_key(0x52);
        let alice_trust = trust_for(alice_user, alice_device, &alice_key);
        let bob_trust = trust_for(bob_user, bob_device, &bob_key);
        let bob_signer = EdSigner { key: bob_key };
        let scope = [0x71; 32];
        let storage_key = [0x61; 32];
        let issued = issue_key_package(&bob_trust, bob_user, bob_device, &bob_signer).unwrap();
        let wire = issued.wire().to_vec();
        let reference = *issued.reference();
        let sealed = issued
            .seal(&bob_trust, bob_user, bob_device, storage_key, scope)
            .unwrap()
            .as_bytes()
            .to_vec();
        Fixture {
            alice_user,
            alice_device,
            alice_trust,
            alice_signer: EdSigner { key: alice_key },
            bob_user,
            bob_device,
            bob_trust,
            bob_signer,
            group_id: [0x33; 16],
            room_id: [0x41; 16],
            scope,
            storage_key,
            reference,
            sealed,
            wire,
        }
    }

    fn connect(f: &Fixture) -> (TrustedPairSession, TrustedPairSession) {
        let (alice, addition) = TrustedPairSession::create(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.wire,
            f.group_id,
        )
        .unwrap();
        let bob = TrustedPairSession::join(
            &f.sealed,
            f.storage_key,
            f.scope,
            f.reference,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.group_id,
            &addition.welcome,
            &addition.ratchet_tree,
        )
        .unwrap();
        (alice, bob)
    }

    fn connect_room_bound(f: &Fixture) -> (TrustedPairSession, TrustedPairSession) {
        let (alice, addition) = TrustedPairSession::create_room_bound(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.wire,
            f.group_id,
            f.room_id,
        )
        .unwrap();
        let bob = TrustedPairSession::join_room_bound(
            &f.sealed,
            f.storage_key,
            f.scope,
            f.reference,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.group_id,
            f.room_id,
            &addition.welcome,
            &addition.ratchet_tree,
        )
        .unwrap();
        (alice, bob)
    }

    #[test]
    fn recipient_post_welcome_self_update_preserves_room_bound_pair() {
        use openmls::prelude::{ContentType, LeafNodeParameters, WireFormat};

        // Native sealed-state feasibility only. No durable journal transaction,
        // restart, signed lifetime renewal, rollback anchor, or admission.
        let f = fixture();
        let (owner, recipient) = connect_room_bound(&f);
        let owner_key = fresh_snapshot_key();
        let recipient_key = fresh_snapshot_key();
        assert_ne!(owner_key, recipient_key);
        assert_ne!(owner_key, f.storage_key);
        assert_ne!(recipient_key, f.storage_key);
        let (owner_epoch, owner_initial) = owner
            .into_initial_journal_sealed(&f.alice_trust, &f.bob_trust, f.scope, &owner_key)
            .unwrap();
        let (recipient_epoch, recipient_initial) = recipient
            .into_initial_journal_sealed(&f.bob_trust, &f.alice_trust, f.scope, &recipient_key)
            .unwrap();
        assert_eq!((owner_epoch, recipient_epoch), (1, 1));
        let restore = |record: &[u8], key: &[u8; 32], scope, epoch, generation, owner_side| {
            let (st, su, sd, pt, pu, pd) = if owner_side {
                (
                    &f.alice_trust,
                    f.alice_user,
                    f.alice_device,
                    &f.bob_trust,
                    f.bob_user,
                    f.bob_device,
                )
            } else {
                (
                    &f.bob_trust,
                    f.bob_user,
                    f.bob_device,
                    &f.alice_trust,
                    f.alice_user,
                    f.alice_device,
                )
            };
            super::pair_state_snapshot::restore_current_pair_state(
                record, key, scope, st, su, sd, pt, pu, pd, f.room_id, f.group_id, epoch,
                generation,
            )
        };
        let mut owner = restore(&owner_initial, &owner_key, f.scope, 1, 1, true).unwrap();
        let mut recipient =
            restore(&recipient_initial, &recipient_key, f.scope, 1, 1, false).unwrap();
        assert_eq!(owner.group.epoch().as_u64(), 1);
        assert_eq!(recipient.group.epoch().as_u64(), 1);
        owner.require_trust(&f.alice_trust, &f.bob_trust).unwrap();
        recipient
            .require_trust(&f.bob_trust, &f.alice_trust)
            .unwrap();
        assert_eq!(
            owner.group.export_ratchet_tree(),
            recipient.group.export_ratchet_tree()
        );
        assert!(owner.group.pending_proposals().next().is_none());
        assert!(recipient.group.pending_proposals().next().is_none());
        assert!(owner.group.pending_commit().is_none());
        assert!(recipient.group.pending_commit().is_none());

        let member = |session: &TrustedPairSession, index: LeafNodeIndex| {
            session
                .group
                .members()
                .find(|entry| entry.index == index)
                .unwrap()
        };
        let recipient_index = recipient.group.own_leaf_index();
        let owner_index = owner.group.own_leaf_index();
        assert_eq!(owner.peer_index, recipient_index);
        assert_eq!(recipient.peer_index, owner_index);
        let original_recipient = member(&recipient, recipient_index);
        let original_owner = member(&owner, owner_index);
        assert_eq!(
            member(&owner, recipient_index).encryption_key,
            original_recipient.encryption_key
        );
        assert_eq!(
            member(&recipient, owner_index).encryption_key,
            original_owner.encryption_key
        );

        let signer = VerifiedSigner {
            inner: &f.bob_signer,
            verifying_key: recipient.self_verifying_key,
            max_payload_size: MAX_SIGNER_PAYLOAD_SIZE,
        };
        let (commit, welcome, _) = recipient
            .group
            .self_update(&recipient.provider, &signer, LeafNodeParameters::default())
            .unwrap()
            .into_messages();
        assert!(welcome.is_none(), "self-update must not add another member");
        assert_eq!(recipient.group.epoch().as_u64(), 1);
        assert!(recipient.group.pending_commit().is_some());
        let wire = commit.tls_serialize_detached().unwrap();
        let decode = || {
            MlsMessageIn::tls_deserialize_exact(wire.as_slice())
                .unwrap()
                .try_into_protocol_message()
                .unwrap()
        };
        let message = decode();
        assert_eq!(message.wire_format(), WireFormat::PublicMessage);
        assert_eq!(message.content_type(), ContentType::Commit);
        assert_eq!(message.group_id().as_slice(), &f.group_id);
        assert_eq!(message.epoch().as_u64(), 1);
        let processed = owner
            .group
            .process_message(&owner.provider, message)
            .unwrap();
        assert!(processed.sender().is_member(recipient_index));
        assert_eq!(
            processed.credential().serialized_content(),
            recipient.self_credential.as_slice()
        );
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("expected recipient self-update commit");
        };
        assert_eq!(staged.epoch().as_u64(), 2);
        let updated_leaf = staged
            .update_path_leaf_node()
            .expect("missing update path leaf");
        assert_eq!(
            updated_leaf.credential().serialized_content(),
            recipient.self_credential.as_slice()
        );
        assert_eq!(
            updated_leaf.signature_key().as_slice(),
            &recipient.self_public_key
        );
        assert!(leaf_node_supports_room_context(updated_leaf));
        assert!(updated_leaf.parent_hash().is_some());
        owner
            .group
            .merge_staged_commit(&owner.provider, *staged)
            .unwrap();
        recipient
            .group
            .merge_pending_commit(&recipient.provider)
            .unwrap();

        // Existing require_trust verifies the exact two-member roster, keys,
        // peer index and required room context/capability, not just the epoch.
        owner.require_trust(&f.alice_trust, &f.bob_trust).unwrap();
        recipient
            .require_trust(&f.bob_trust, &f.alice_trust)
            .unwrap();
        assert_eq!(
            owner.bound_context(&f.alice_trust, &f.bob_trust).unwrap(),
            (f.room_id, f.group_id, 2, f.alice_device)
        );
        assert_eq!(
            recipient
                .bound_context(&f.bob_trust, &f.alice_trust)
                .unwrap(),
            (f.room_id, f.group_id, 2, f.bob_device)
        );
        assert!(owner.group.pending_commit().is_none());
        assert!(recipient.group.pending_commit().is_none());
        let updated_recipient = member(&recipient, recipient_index);
        assert_ne!(
            updated_recipient.encryption_key,
            original_recipient.encryption_key
        );
        assert_eq!(
            updated_recipient.signature_key,
            original_recipient.signature_key
        );
        assert_eq!(
            member(&owner, recipient_index).encryption_key,
            updated_recipient.encryption_key
        );
        assert_eq!(
            member(&owner, owner_index).encryption_key,
            original_owner.encryption_key
        );
        let tree = owner.group.export_ratchet_tree();
        assert_eq!(tree, recipient.group.export_ratchet_tree());

        // The exact epoch-one commit must not be accepted a second time.
        assert!(
            owner
                .group
                .process_message(&owner.provider, decode())
                .is_err()
        );
        assert_eq!(owner.group.epoch().as_u64(), 2);
        assert_eq!(owner.group.export_ratchet_tree(), tree);
        owner.require_trust(&f.alice_trust, &f.bob_trust).unwrap();

        // The isolated native provider snapshots bind actual epoch 2 and the
        // caller-supplied generation 2; no journal is written or advanced here.
        let seal = super::pair_state_snapshot::seal_current_pair_state;
        let owner_next =
            seal(&owner, &f.alice_trust, &f.bob_trust, f.scope, 2, &owner_key).unwrap();
        let recipient_next = seal(
            &recipient,
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            2,
            &recipient_key,
        )
        .unwrap();
        drop(owner);
        drop(recipient);
        let mut wrong_scope = f.scope;
        wrong_scope[0] ^= 1;
        for (initial, next, key, owner_side) in [
            (&owner_initial, &owner_next, &owner_key, true),
            (&recipient_initial, &recipient_next, &recipient_key, false),
        ] {
            assert!(restore(initial, key, f.scope, 2, 2, owner_side).is_err());
            assert!(restore(next, key, f.scope, 1, 2, owner_side).is_err());
            assert!(restore(next, key, f.scope, 2, 1, owner_side).is_err());
            assert!(restore(next, key, wrong_scope, 2, 2, owner_side).is_err());
            assert!(restore(next, key, f.scope, 2, 2, !owner_side).is_err());
        }
        let mut owner = restore(&owner_next, &owner_key, f.scope, 2, 2, true).unwrap();
        let recipient = restore(&recipient_next, &recipient_key, f.scope, 2, 2, false).unwrap();
        assert_eq!(
            owner.bound_context(&f.alice_trust, &f.bob_trust).unwrap(),
            (f.room_id, f.group_id, 2, f.alice_device)
        );
        assert_eq!(
            recipient
                .bound_context(&f.bob_trust, &f.alice_trust)
                .unwrap(),
            (f.room_id, f.group_id, 2, f.bob_device)
        );
        assert_eq!(owner.group.export_ratchet_tree(), tree);
        assert_eq!(recipient.group.export_ratchet_tree(), tree);
        assert!(owner.group.pending_commit().is_none());
        assert!(recipient.group.pending_commit().is_none());
        assert!(
            owner
                .group
                .process_message(&owner.provider, decode())
                .is_err()
        );
        assert_eq!(owner.group.epoch().as_u64(), 2);
        assert_eq!(owner.group.export_ratchet_tree(), tree);
        owner.require_trust(&f.alice_trust, &f.bob_trust).unwrap();
        recipient
            .require_trust(&f.bob_trust, &f.alice_trust)
            .unwrap();
    }

    fn canonical_aad(
        room_id: [u8; 16],
        group_id: [u8; 16],
        epoch: u64,
        sender_device_id: [u8; 16],
        client_message_id: [u8; 16],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(74);
        aad.push(1);
        aad.extend_from_slice(&room_id);
        aad.extend_from_slice(&group_id);
        aad.extend_from_slice(&epoch.to_be_bytes());
        aad.extend_from_slice(&sender_device_id);
        aad.extend_from_slice(&client_message_id);
        aad.push(1);
        aad
    }

    struct LegacyPackage {
        wire: Vec<u8>,
        reference: [u8; 32],
        sealed: Vec<u8>,
    }

    fn legacy_bob_package(f: &Fixture) -> LegacyPackage {
        let now = local_unix_seconds().unwrap();
        let provider = OpenMlsRustCrypto::default();
        let public_key = f.bob_signer.key.verifying_key().to_bytes();
        let credential_bytes = canonical_credential(f.bob_user, f.bob_device, public_key).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(credential_bytes).into(),
            signature_key: public_key.as_slice().into(),
        };
        let lifetime = Lifetime::init(now, now + 7 * 24 * 60 * 60);
        let bundle = KeyPackage::builder()
            .key_package_lifetime(lifetime)
            .build(CIPHERSUITE, &provider, &f.bob_signer, credential)
            .unwrap();
        let wire = bundle.key_package().tls_serialize_detached().unwrap();
        let hash = bundle.key_package().hash_ref(provider.crypto()).unwrap();
        let mut reference = [0u8; 32];
        reference.copy_from_slice(hash.as_slice());
        let issued = IssuedKeyPackage {
            _provider: provider,
            wire: wire.clone(),
            reference,
            user_id: f.bob_user,
            device_id: f.bob_device,
            trust_version: f.bob_trust.state().unwrap().version,
        };
        let sealed = issued
            .seal(
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                f.storage_key,
                f.scope,
            )
            .unwrap()
            .as_bytes()
            .to_vec();
        LegacyPackage {
            wire,
            reference,
            sealed,
        }
    }

    #[test]
    fn two_way_encrypted_pair_uses_external_keys_and_rejects_tamper_and_replay() {
        let f = fixture();
        let (mut alice, mut bob) = connect(&f);
        let aad = b"pair/aad";
        let plaintext = b"hello from alice";
        let message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                aad,
                plaintext,
            )
            .unwrap();
        assert!(
            !message
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, aad, &message)
                .unwrap(),
            plaintext
        );
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, aad, &message)
                .is_err()
        );

        let second = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                b"second/aad",
                b"second",
            )
            .unwrap();
        let mut tampered = second.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"second/aad", &tampered)
                .is_err()
        );
        // A wrong expected AAD must not consume the authentic message.
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"wrong/aad", &second)
                .is_err()
        );
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"second/aad", &second)
                .unwrap(),
            b"second"
        );
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"wrong/aad", &second)
                .is_err()
        );

        let reply = bob
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                b"reply/aad",
                b"hello from bob",
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, b"reply/aad", &reply)
                .unwrap(),
            b"hello from bob"
        );
    }

    #[test]
    fn rejects_pair_using_same_public_signing_key_for_distinct_accounts() {
        let f = fixture();
        let same_key_trust = trust_for(f.bob_user, f.bob_device, &f.alice_signer.key);
        let same_key_wire =
            issue_key_package(&same_key_trust, f.bob_user, f.bob_device, &f.alice_signer).unwrap();
        assert_eq!(
            TrustedPairSession::create(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.alice_signer,
                &same_key_trust,
                f.bob_user,
                f.bob_device,
                same_key_wire.wire(),
                f.group_id,
            )
            .err(),
            Some(TrustedPairError::IdentityMismatch)
        );
    }

    #[test]
    fn rejects_wrong_welcome_tree_room_peer_key_reference_and_signers() {
        let f = fixture();
        let other_key = signing_key(0x63);
        let wrong_alice_trust = trust_for(f.alice_user, f.alice_device, &other_key);
        let wrong_scope = [0x72; 32];
        let wrong_storage_key = [0x62; 32];
        let mut wrong_reference = f.reference;
        wrong_reference[31] ^= 1;
        let wrong_group = [0x44; 16];

        assert!(
            TrustedPairSession::create(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.alice_signer,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.wire,
                [0u8; 16],
            )
            .is_err()
        );
        assert!(
            TrustedPairSession::create(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.bob_signer,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.wire,
                f.group_id,
            )
            .is_err()
        );
        assert!(
            TrustedPairSession::create(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.alice_signer,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.wire,
                f.group_id,
            )
            .is_ok()
        );

        let (mut alice, addition) = TrustedPairSession::create(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.wire,
            f.group_id,
        )
        .unwrap();
        let join = |record: &[u8],
                    key: [u8; 32],
                    scope: [u8; 32],
                    reference: [u8; 32],
                    peer_trust: &TrustAcceptor,
                    peer_user: [u8; 16],
                    peer_device: [u8; 16],
                    group: [u8; 16],
                    welcome: &[u8],
                    tree: &[u8]| {
            TrustedPairSession::join(
                record,
                key,
                scope,
                reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                peer_trust,
                peer_user,
                peer_device,
                group,
                welcome,
                tree,
            )
        };

        assert!(
            join(
                &[],
                f.storage_key,
                f.scope,
                f.reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &addition.welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );
        assert!(
            join(
                &f.sealed,
                wrong_storage_key,
                f.scope,
                f.reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &addition.welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );
        assert!(
            join(
                &f.sealed,
                f.storage_key,
                wrong_scope,
                f.reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &addition.welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );
        assert!(
            join(
                &f.sealed,
                f.storage_key,
                f.scope,
                wrong_reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &addition.welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );
        assert!(
            join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &wrong_alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &addition.welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );
        assert!(
            join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                wrong_group,
                &addition.welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );

        let mut tampered_welcome = addition.welcome.clone();
        *tampered_welcome.last_mut().unwrap() ^= 1;
        assert!(
            join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &tampered_welcome,
                &addition.ratchet_tree,
            )
            .is_err()
        );
        let mut tampered_tree = addition.ratchet_tree.clone();
        *tampered_tree.last_mut().unwrap() ^= 1;
        assert!(
            join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &addition.welcome,
                &tampered_tree,
            )
            .is_err()
        );

        let mut bob = join(
            &f.sealed,
            f.storage_key,
            f.scope,
            f.reference,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.group_id,
            &addition.welcome,
            &addition.ratchet_tree,
        )
        .unwrap();
        let sent = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                b"aad",
                b"content",
            )
            .unwrap();
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"aad", &sent)
                .is_ok()
        );
        assert!(
            alice
                .create_message(
                    &f.alice_trust,
                    &f.bob_trust,
                    &f.bob_signer,
                    b"aad",
                    b"rejected",
                )
                .is_err()
        );
        assert!(alice.group.aad().is_empty());
        let after = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                b"aad2",
                b"after rejected signer",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"aad2", &after)
                .unwrap(),
            b"after rejected signer"
        );
    }

    #[test]
    fn rejects_revoked_and_changed_trust_snapshots() {
        let f = fixture();
        let (mut alice, mut bob) = connect(&f);
        let revoked_bob_trust = TrustAcceptor::from_explicit_trust(
            f.bob_user,
            1,
            vec![DeviceEntry {
                device_id: f.bob_device,
                public_key: f.bob_signer.key.verifying_key().to_bytes(),
                revoked: true,
            }],
        )
        .unwrap();
        let revoked_alice_trust = TrustAcceptor::from_explicit_trust(
            f.alice_user,
            1,
            vec![DeviceEntry {
                device_id: f.alice_device,
                public_key: f.alice_signer.key.verifying_key().to_bytes(),
                revoked: true,
            }],
        )
        .unwrap();
        let updated_alice_trust = TrustAcceptor::from_explicit_trust(
            f.alice_user,
            2,
            vec![DeviceEntry {
                device_id: f.alice_device,
                public_key: f.alice_signer.key.verifying_key().to_bytes(),
                revoked: false,
            }],
        )
        .unwrap();

        assert!(
            TrustedPairSession::create(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.alice_signer,
                &revoked_bob_trust,
                f.bob_user,
                f.bob_device,
                &f.wire,
                f.group_id,
            )
            .is_err()
        );
        assert!(
            TrustedPairSession::join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &revoked_alice_trust,
                f.alice_user,
                f.alice_device,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                f.group_id,
                &[],
                &[],
            )
            .is_err()
        );
        assert!(
            alice
                .create_message(
                    &updated_alice_trust,
                    &f.bob_trust,
                    &f.alice_signer,
                    b"aad",
                    b"changed trust",
                )
                .is_err()
        );
        assert!(
            TrustedPairSession::join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &revoked_bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &[],
                &[],
            )
            .is_err()
        );
        let message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                b"aad",
                b"still valid",
            )
            .unwrap();
        assert!(
            bob.decrypt_message(&f.bob_trust, &updated_alice_trust, b"aad", &message)
                .is_err()
        );
        assert!(
            bob.decrypt_message(&f.bob_trust, &revoked_alice_trust, b"aad", &message)
                .is_err()
        );
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, b"aad", &message)
                .unwrap(),
            b"still valid"
        );
    }

    #[test]
    fn room_bound_pair_carries_two_way_messages_with_strict_canonical_aad() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        assert_eq!(alice.room_id, Some(f.room_id));
        assert_eq!(bob.room_id, Some(f.room_id));
        let epoch = alice.group.epoch().as_u64();
        assert_eq!(bob.group.epoch().as_u64(), epoch);

        let aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x91; 16]);
        let plaintext = b"hello room-bound alice";
        let message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &aad,
                plaintext,
            )
            .unwrap();
        assert!(
            !message
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &message)
                .unwrap(),
            plaintext
        );
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &message)
                .is_err()
        );

        let reply_aad = canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0x92; 16]);
        let reply = bob
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                &reply_aad,
                b"hello room-bound bob",
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, &reply_aad, &reply)
                .unwrap(),
            b"hello room-bound bob"
        );

        let legacy = fixture();
        let (mut legacy_alice, mut legacy_bob) = connect(&legacy);
        let legacy_message = legacy_alice
            .create_message(
                &legacy.alice_trust,
                &legacy.bob_trust,
                &legacy.alice_signer,
                b"arbitrary legacy aad",
                b"legacy remains non-room-bound",
            )
            .unwrap();
        assert_eq!(
            legacy_bob
                .decrypt_message(
                    &legacy.bob_trust,
                    &legacy.alice_trust,
                    b"arbitrary legacy aad",
                    &legacy_message,
                )
                .unwrap(),
            b"legacy remains non-room-bound"
        );
    }

    #[test]
    fn room_bound_aad_rejects_wrong_fields_and_malformed_before_valid_message() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        let valid_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x91; 16]);

        let mut bad_version = valid_aad.clone();
        bad_version[0] = 2;
        let mut bad_content_type = valid_aad.clone();
        bad_content_type[73] = 2;
        let mut trailing = valid_aad.clone();
        trailing.push(0);
        let mut truncated = valid_aad.clone();
        truncated.pop();

        let invalid_aads = [
            canonical_aad([0x42; 16], f.group_id, epoch, f.alice_device, [0x92; 16]),
            canonical_aad(f.room_id, [0x34; 16], epoch, f.alice_device, [0x93; 16]),
            canonical_aad(f.group_id, f.room_id, epoch, f.alice_device, [0x96; 16]),
            canonical_aad(f.room_id, f.group_id, epoch + 1, f.alice_device, [0x94; 16]),
            canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0x95; 16]),
            canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0; 16]),
            Vec::new(),
            b"short".to_vec(),
            bad_version,
            bad_content_type,
            trailing,
            truncated,
        ];
        for invalid_aad in &invalid_aads {
            assert!(
                alice
                    .create_message(
                        &f.alice_trust,
                        &f.bob_trust,
                        &f.alice_signer,
                        invalid_aad,
                        b"rejected",
                    )
                    .is_err()
            );
        }

        let valid_message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &valid_aad,
                b"valid after rejected AAD",
            )
            .unwrap();
        for invalid_aad in &invalid_aads {
            assert!(
                bob.decrypt_message(&f.bob_trust, &f.alice_trust, invalid_aad, &valid_message)
                    .is_err()
            );
        }
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &valid_aad, &valid_message)
                .unwrap(),
            b"valid after rejected AAD"
        );
    }

    #[test]
    fn room_bound_require_trust_rejects_altered_expected_room_until_restored() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        let aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0xa1; 16]);
        let message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &aad,
                b"room state intact",
            )
            .unwrap();

        let expected_room = bob.room_id;
        assert_eq!(expected_room, Some(f.room_id));
        bob.room_id = Some([0x42; 16]);
        assert_eq!(
            bob.require_trust(&f.bob_trust, &f.alice_trust),
            Err(TrustedPairError::Rejected)
        );
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &message)
                .is_err()
        );

        bob.room_id = expected_room;
        assert_eq!(bob.require_trust(&f.bob_trust, &f.alice_trust), Ok(()));
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &message)
                .unwrap(),
            b"room state intact"
        );
    }

    #[test]
    fn room_bound_setup_rejects_wrong_room_nil_room_and_cross_bound_welcomes() {
        let f = fixture();
        let wrong_room = [0x42; 16];
        let wrong_group = [0x43; 16];

        assert_eq!(
            TrustedPairSession::create_room_bound(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.alice_signer,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.wire,
                f.group_id,
                [0u8; 16],
            )
            .err(),
            Some(TrustedPairError::InvalidInput)
        );
        assert_eq!(
            TrustedPairSession::join_room_bound(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                [0u8; 16],
                &[],
                &[],
            )
            .err(),
            Some(TrustedPairError::InvalidInput)
        );

        let (_alice_bound, bound_addition) = TrustedPairSession::create_room_bound(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.wire,
            f.group_id,
            f.room_id,
        )
        .unwrap();
        assert!(
            TrustedPairSession::join_room_bound(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                wrong_room,
                &bound_addition.welcome,
                &bound_addition.ratchet_tree,
            )
            .is_err()
        );
        assert_eq!(
            TrustedPairSession::join_room_bound(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                wrong_group,
                f.room_id,
                &bound_addition.welcome,
                &bound_addition.ratchet_tree,
            )
            .err(),
            Some(TrustedPairError::Rejected)
        );
        assert!(
            TrustedPairSession::join(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                &bound_addition.welcome,
                &bound_addition.ratchet_tree,
            )
            .is_err()
        );

        let (_alice_legacy, legacy_addition) = TrustedPairSession::create(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.wire,
            f.group_id,
        )
        .unwrap();
        assert!(
            TrustedPairSession::join_room_bound(
                &f.sealed,
                f.storage_key,
                f.scope,
                f.reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                f.room_id,
                &legacy_addition.welcome,
                &legacy_addition.ratchet_tree,
            )
            .is_err()
        );
        let _legacy_bob = TrustedPairSession::join(
            &f.sealed,
            f.storage_key,
            f.scope,
            f.reference,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.group_id,
            &legacy_addition.welcome,
            &legacy_addition.ratchet_tree,
        )
        .unwrap();
    }

    #[test]
    fn room_bound_setup_rejects_valid_legacy_key_package_before_binding() {
        let f = fixture();
        let legacy = legacy_bob_package(&f);

        let (_legacy_alice, legacy_addition) = TrustedPairSession::create(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &legacy.wire,
            f.group_id,
        )
        .unwrap();
        let _legacy_bob = TrustedPairSession::join(
            &legacy.sealed,
            f.storage_key,
            f.scope,
            legacy.reference,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.group_id,
            &legacy_addition.welcome,
            &legacy_addition.ratchet_tree,
        )
        .unwrap();

        assert_eq!(
            TrustedPairSession::create_room_bound(
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.alice_signer,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &legacy.wire,
                f.group_id,
                f.room_id,
            )
            .err(),
            Some(TrustedPairError::Rejected)
        );

        let (_bound_alice, bound_addition) = TrustedPairSession::create_room_bound(
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.wire,
            f.group_id,
            f.room_id,
        )
        .unwrap();
        assert_eq!(
            TrustedPairSession::join_room_bound(
                &legacy.sealed,
                f.storage_key,
                f.scope,
                legacy.reference,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                f.room_id,
                &bound_addition.welcome,
                &bound_addition.ratchet_tree,
            )
            .err(),
            Some(TrustedPairError::Rejected)
        );
    }

    struct PanicSigner;

    impl Signer for PanicSigner {
        fn sign(&self, _payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            panic!("signer must not be called before validation");
        }

        fn signature_scheme(&self) -> SignatureScheme {
            CIPHERSUITE.signature_algorithm()
        }
    }

    #[test]
    fn native_envelope_two_way_exact_format_and_replay() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        assert_eq!(bob.group.epoch().as_u64(), epoch);

        let client_id = [0x91; 16];
        let plaintext = b"native room-bound envelope from alice";
        let envelope = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                client_id,
                plaintext,
            )
            .unwrap();
        let expected_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, client_id);
        assert!(envelope.len() > ENVELOPE_HEADER_SIZE);
        assert!(envelope.len() <= MAX_ENVELOPE_SIZE);
        assert_eq!(&envelope[..AAD_WIRE_SIZE], expected_aad.as_slice());
        let declared = u32::from_be_bytes(
            envelope[AAD_WIRE_SIZE..ENVELOPE_HEADER_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(declared, envelope.len() - ENVELOPE_HEADER_SIZE);
        let decoded = crate::envelope::decode_canonical_envelope(&envelope).unwrap();
        assert_eq!(decoded.aad.room_id, f.room_id);
        assert_eq!(decoded.aad.group_id, f.group_id);
        assert_eq!(decoded.aad.epoch, epoch);
        assert_eq!(decoded.aad.sender_device_id, f.alice_device);
        assert_eq!(decoded.aad.client_message_id, client_id);
        assert_eq!(decoded.canonical_aad.as_slice(), expected_aad.as_slice());
        assert_eq!(decoded.private_message, &envelope[ENVELOPE_HEADER_SIZE..]);
        assert!(
            !envelope
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &envelope)
                .unwrap(),
            plaintext
        );
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &envelope)
                .is_err()
        );

        let reply_id = [0x92; 16];
        let reply_plaintext = b"native room-bound envelope reply";
        let reply = bob
            .create_message_envelope(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                reply_id,
                reply_plaintext,
            )
            .unwrap();
        let expected_reply_aad =
            canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, reply_id);
        assert_eq!(&reply[..AAD_WIRE_SIZE], expected_reply_aad.as_slice());
        let reply_declared = u32::from_be_bytes(
            reply[AAD_WIRE_SIZE..ENVELOPE_HEADER_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(reply_declared, reply.len() - ENVELOPE_HEADER_SIZE);
        assert_eq!(
            alice
                .decrypt_message_envelope(&f.alice_trust, &f.bob_trust, reply_id, &reply)
                .unwrap(),
            reply_plaintext
        );
        assert!(
            alice
                .decrypt_message_envelope(&f.alice_trust, &f.bob_trust, reply_id, &reply)
                .is_err()
        );
    }

    #[test]
    fn native_envelope_rejects_wrong_metadata_without_consuming_authentic() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let client_id = [0xa1; 16];
        let plaintext = b"authentic after rejected metadata";
        let envelope = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                client_id,
                plaintext,
            )
            .unwrap();
        let payload_len = envelope.len() - ENVELOPE_HEADER_SIZE;

        let mut malformed: Vec<(&str, Vec<u8>)> = Vec::new();

        let mut wrong_room = envelope.clone();
        wrong_room[1] ^= 1;
        malformed.push(("wrong room", wrong_room));

        let mut wrong_group = envelope.clone();
        wrong_group[17] ^= 1;
        malformed.push(("wrong group", wrong_group));

        let mut wrong_epoch = envelope.clone();
        wrong_epoch[40] ^= 1;
        malformed.push(("wrong epoch", wrong_epoch));

        let mut wrong_sender = envelope.clone();
        wrong_sender[41..57].copy_from_slice(&f.bob_device);
        malformed.push(("wrong sender", wrong_sender));

        let mut wrong_client = envelope.clone();
        wrong_client[57] ^= 1;
        malformed.push(("wrong client id", wrong_client));

        let mut wrong_kind = envelope.clone();
        wrong_kind[73] = 2;
        malformed.push(("wrong content type", wrong_kind));

        let mut wrong_version = envelope.clone();
        wrong_version[0] = 2;
        malformed.push(("wrong version", wrong_version));

        let mut zero_length = envelope.clone();
        zero_length[74..78].copy_from_slice(&0u32.to_be_bytes());
        malformed.push(("zero length", zero_length));

        let mut short_length = envelope.clone();
        short_length[74..78].copy_from_slice(&((payload_len - 1) as u32).to_be_bytes());
        malformed.push(("short declared length", short_length));

        let mut long_length = envelope.clone();
        long_length[74..78].copy_from_slice(&((payload_len + 1) as u32).to_be_bytes());
        malformed.push(("long declared length", long_length));

        let mut oversized_length = envelope.clone();
        oversized_length[74..78].copy_from_slice(&((MAX_PAYLOAD_SIZE as u32) + 1).to_be_bytes());
        malformed.push(("oversized declared length", oversized_length));

        let mut truncated_payload = envelope.clone();
        truncated_payload.pop();
        malformed.push(("truncated payload", truncated_payload));

        let mut trailing = envelope.clone();
        trailing.push(0);
        malformed.push(("trailing byte", trailing));

        malformed.push(("header only", envelope[..ENVELOPE_HEADER_SIZE].to_vec()));

        let mut oversized = envelope.clone();
        oversized.resize(MAX_ENVELOPE_SIZE + 1, 0);
        malformed.push(("oversized envelope", oversized));

        malformed.push(("empty envelope", Vec::new()));
        malformed.push(("short malformed", vec![0u8; 10]));

        for (name, bytes) in &malformed {
            assert!(
                bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, bytes)
                    .is_err(),
                "accepted {name}"
            );
        }
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, [0xa2; 16], &envelope)
                .is_err()
        );
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, [0u8; 16], &envelope)
                .is_err()
        );

        let mut tampered_payload = envelope.clone();
        *tampered_payload.last_mut().unwrap() ^= 1;
        assert!(
            bob.decrypt_message_envelope(
                &f.bob_trust,
                &f.alice_trust,
                client_id,
                &tampered_payload,
            )
            .is_err()
        );

        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &envelope)
                .unwrap(),
            plaintext
        );
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &envelope)
                .is_err()
        );

        let next_id = [0xa3; 16];
        let next = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                next_id,
                b"next after malformed",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, next_id, &next)
                .unwrap(),
            b"next after malformed"
        );
    }

    #[test]
    fn native_envelope_enforces_bounds_legacy_isolation_and_signer_prevalidation() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        let client_id = [0xb1; 16];

        assert_eq!(
            alice
                .create_message_envelope(
                    &f.alice_trust,
                    &f.bob_trust,
                    &PanicSigner,
                    [0u8; 16],
                    b"nil client id",
                )
                .err(),
            Some(TrustedPairError::InvalidInput)
        );

        let other_key = signing_key(0x63);
        let wrong_trust = trust_for(f.alice_user, f.alice_device, &other_key);
        assert!(
            alice
                .create_message_envelope(
                    &wrong_trust,
                    &f.bob_trust,
                    &PanicSigner,
                    client_id,
                    b"wrong trust",
                )
                .is_err()
        );

        let empty: [u8; 0] = [];
        assert!(
            alice
                .create_message_envelope(
                    &f.alice_trust,
                    &f.bob_trust,
                    &PanicSigner,
                    client_id,
                    &empty,
                )
                .is_err()
        );
        let oversized_plaintext = vec![0x55; crate::group::MAX_PLAINTEXT_SIZE + 1];
        assert!(
            alice
                .create_message_envelope(
                    &f.alice_trust,
                    &f.bob_trust,
                    &PanicSigner,
                    client_id,
                    &oversized_plaintext,
                )
                .is_err()
        );

        let legacy_f = fixture();
        let (mut legacy_alice, mut legacy_bob) = connect(&legacy_f);
        assert_eq!(
            legacy_alice
                .create_message_envelope(
                    &legacy_f.alice_trust,
                    &legacy_f.bob_trust,
                    &PanicSigner,
                    client_id,
                    b"legacy cannot create envelope",
                )
                .err(),
            Some(TrustedPairError::Rejected)
        );
        assert_eq!(
            legacy_bob
                .decrypt_message_envelope(
                    &legacy_f.bob_trust,
                    &legacy_f.alice_trust,
                    client_id,
                    &[0u8; 128],
                )
                .err(),
            Some(TrustedPairError::Rejected)
        );

        assert!(
            alice
                .create_message_envelope(
                    &f.alice_trust,
                    &f.bob_trust,
                    &f.bob_signer,
                    client_id,
                    b"wrong signer",
                )
                .is_err()
        );
        let envelope = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                client_id,
                b"bound envelope",
            )
            .unwrap();
        let aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, client_id);
        assert!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &envelope)
                .is_err()
        );
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &envelope)
                .unwrap(),
            b"bound envelope"
        );

        let raw = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &aad,
                b"raw bound message",
            )
            .unwrap();
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &raw)
                .is_err()
        );
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &raw)
                .unwrap(),
            b"raw bound message"
        );
        assert!(
            legacy_bob
                .decrypt_message(
                    &legacy_f.bob_trust,
                    &legacy_f.alice_trust,
                    b"legacy aad",
                    &envelope,
                )
                .is_err()
        );

        let max_plaintext: Vec<u8> = (0..crate::group::MAX_PLAINTEXT_SIZE)
            .map(|index| (index % 251) as u8)
            .collect();
        let max_id = [0xc1; 16];
        let max_envelope = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                max_id,
                &max_plaintext,
            )
            .unwrap();
        assert!(max_envelope.len() > ENVELOPE_HEADER_SIZE);
        assert!(max_envelope.len() <= MAX_ENVELOPE_SIZE);
        let max_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, max_id);
        assert_eq!(&max_envelope[..AAD_WIRE_SIZE], max_aad.as_slice());
        let max_declared = u32::from_be_bytes(
            max_envelope[AAD_WIRE_SIZE..ENVELOPE_HEADER_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(max_declared, max_envelope.len() - ENVELOPE_HEADER_SIZE);
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, max_id, &max_envelope)
                .unwrap(),
            max_plaintext
        );
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, max_id, &max_envelope)
                .is_err()
        );

        let after_id = [0xc2; 16];
        let after = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                after_id,
                b"after max payload",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, after_id, &after)
                .unwrap(),
            b"after max payload"
        );
    }

    // Stage 0 synthetic experiment only: bounded copies of the pinned
    // OpenMLS 0.9.2 in-memory provider map stay in process memory. Trusted
    // metadata is retained from the test fixture session rather than
    // serialized, which is a test limitation and not complete persisted state.
    fn bounded_storage_snapshot(
        values: &RwLock<HashMap<Vec<u8>, Vec<u8>>>,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, ()> {
        let values = values.read().map_err(|_| ())?;
        if values.is_empty() || values.len() > MAX_SNAPSHOT_ENTRIES {
            return Err(());
        }
        let mut total = 0usize;
        for (key, value) in values.iter() {
            if key.is_empty()
                || key.len() > MAX_SNAPSHOT_KEY_BYTES
                || value.is_empty()
                || value.len() > MAX_SNAPSHOT_VALUE_BYTES
            {
                return Err(());
            }
            total = total
                .checked_add(key.len())
                .and_then(|sum| sum.checked_add(value.len()))
                .ok_or(())?;
            if total > MAX_SNAPSHOT_TOTAL_BYTES {
                return Err(());
            }
        }
        let mut snapshot = BTreeMap::new();
        for (key, value) in values.iter() {
            snapshot.insert(key.clone(), value.clone());
        }
        Ok(snapshot)
    }

    fn fresh_provider_from_snapshot(
        snapshot: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<OpenMlsRustCrypto, ()> {
        if snapshot.is_empty() || snapshot.len() > MAX_SNAPSHOT_ENTRIES {
            return Err(());
        }
        let mut total = 0usize;
        for (key, value) in snapshot {
            if key.is_empty()
                || key.len() > MAX_SNAPSHOT_KEY_BYTES
                || value.is_empty()
                || value.len() > MAX_SNAPSHOT_VALUE_BYTES
            {
                return Err(());
            }
            total = total
                .checked_add(key.len())
                .and_then(|sum| sum.checked_add(value.len()))
                .ok_or(())?;
            if total > MAX_SNAPSHOT_TOTAL_BYTES {
                return Err(());
            }
        }
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().map_err(|_| ())?;
            if !values.is_empty() {
                return Err(());
            }
            values.reserve(snapshot.len());
            for (key, value) in snapshot {
                values.insert(key.clone(), value.clone());
            }
        }
        Ok(provider)
    }

    fn load_group_from_provider(
        provider: &OpenMlsRustCrypto,
        group_id: [u8; 16],
    ) -> Result<MlsGroup, ()> {
        MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
            .map_err(|_| ())?
            .ok_or(())
    }

    struct PairMetadata {
        self_trust: TrustAcceptor,
        peer_trust: TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        self_public_key: [u8; 32],
        self_verifying_key: VerifyingKey,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        peer_public_key: [u8; 32],
        self_credential: Vec<u8>,
        peer_credential: Vec<u8>,
        group_id: [u8; 16],
        room_id: Option<[u8; 16]>,
        peer_index: LeafNodeIndex,
    }

    impl PairMetadata {
        fn from_session(session: &TrustedPairSession) -> Self {
            Self {
                self_trust: session.self_trust.clone(),
                peer_trust: session.peer_trust.clone(),
                self_user_id: session.self_user_id,
                self_device_id: session.self_device_id,
                self_public_key: session.self_public_key,
                self_verifying_key: session.self_verifying_key,
                peer_user_id: session.peer_user_id,
                peer_device_id: session.peer_device_id,
                peer_public_key: session.peer_public_key,
                self_credential: session.self_credential.clone(),
                peer_credential: session.peer_credential.clone(),
                group_id: session.group_id,
                room_id: session.room_id,
                peer_index: session.peer_index,
            }
        }

        fn into_session(self, provider: OpenMlsRustCrypto, group: MlsGroup) -> TrustedPairSession {
            TrustedPairSession {
                provider,
                group,
                self_trust: self.self_trust,
                peer_trust: self.peer_trust,
                self_user_id: self.self_user_id,
                self_device_id: self.self_device_id,
                self_public_key: self.self_public_key,
                self_verifying_key: self.self_verifying_key,
                peer_user_id: self.peer_user_id,
                peer_device_id: self.peer_device_id,
                peer_public_key: self.peer_public_key,
                self_credential: self.self_credential,
                peer_credential: self.peer_credential,
                group_id: self.group_id,
                room_id: self.room_id,
                peer_index: self.peer_index,
            }
        }
    }

    fn pair_session_from_snapshot(
        template: &TrustedPairSession,
        snapshot: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<TrustedPairSession, ()> {
        let metadata = PairMetadata::from_session(template);
        let provider = fresh_provider_from_snapshot(snapshot)?;
        let group = load_group_from_provider(&provider, metadata.group_id)?;
        Ok(metadata.into_session(provider, group))
    }

    fn install_pair_session_snapshot(
        session: TrustedPairSession,
        snapshot: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<TrustedPairSession, ()> {
        let metadata = PairMetadata::from_session(&session);
        drop(session.group);
        drop(session.provider);
        let provider = fresh_provider_from_snapshot(snapshot)?;
        let group = load_group_from_provider(&provider, metadata.group_id)?;
        Ok(metadata.into_session(provider, group))
    }

    fn resume_pair_session(session: TrustedPairSession) -> Result<TrustedPairSession, ()> {
        let snapshot = bounded_storage_snapshot(&session.provider.storage().values)?;
        install_pair_session_snapshot(session, &snapshot)
    }

    fn snapshots_equal(
        left: &BTreeMap<Vec<u8>, Vec<u8>>,
        right: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> bool {
        left.len() == right.len()
            && left
                .iter()
                .all(|(key, value)| right.get(key) == Some(value))
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    fn assert_seed_absent_from_snapshot(snapshot: &BTreeMap<Vec<u8>, Vec<u8>>, seed: &[u8; 32]) {
        // Checks only the explicit synthetic seed bytes in raw synthetic
        // entries, not a universal absence of secrets or derived encodings.
        for (key, value) in snapshot {
            // Pinned MemoryStorage signature key-pair label, not a proof of
            // absence of any other encoding of the seed.
            assert!(!key.starts_with(b"SignatureKeyPair"));
            assert!(!contains_subslice(key, seed));
            assert!(!contains_subslice(value, seed));
        }
    }

    #[test]
    fn synthetic_storage_snapshot_refuses_empty_and_oversize_before_copy() {
        let empty: RwLock<HashMap<Vec<u8>, Vec<u8>>> = RwLock::new(HashMap::new());
        assert!(bounded_storage_snapshot(&empty).is_err());

        let mut valid = HashMap::new();
        valid.insert(b"key".to_vec(), b"value".to_vec());
        let snapshot = bounded_storage_snapshot(&RwLock::new(valid)).unwrap();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(
            snapshot.get(b"key".as_slice()).map(Vec::as_slice),
            Some(&b"value"[..])
        );

        let mut too_many = HashMap::new();
        for index in 0..=MAX_SNAPSHOT_ENTRIES {
            too_many.insert(index.to_be_bytes().to_vec(), vec![1]);
        }
        assert!(bounded_storage_snapshot(&RwLock::new(too_many)).is_err());

        let mut empty_key = HashMap::new();
        empty_key.insert(Vec::new(), vec![1]);
        assert!(bounded_storage_snapshot(&RwLock::new(empty_key)).is_err());

        let mut empty_value = HashMap::new();
        empty_value.insert(vec![1], Vec::new());
        assert!(bounded_storage_snapshot(&RwLock::new(empty_value)).is_err());

        let mut oversized_key = HashMap::new();
        oversized_key.insert(vec![1; MAX_SNAPSHOT_KEY_BYTES + 1], vec![1]);
        assert!(bounded_storage_snapshot(&RwLock::new(oversized_key)).is_err());

        let mut oversized_value = HashMap::new();
        oversized_value.insert(vec![1], vec![1; MAX_SNAPSHOT_VALUE_BYTES + 1]);
        assert!(bounded_storage_snapshot(&RwLock::new(oversized_value)).is_err());

        let mut oversized_total = HashMap::new();
        let chunk = 120 * 1024;
        assert!(chunk <= MAX_SNAPSHOT_VALUE_BYTES);
        for index in 0..9u8 {
            oversized_total.insert(vec![index], vec![1; chunk]);
        }
        assert!(bounded_storage_snapshot(&RwLock::new(oversized_total)).is_err());

        assert!(fresh_provider_from_snapshot(&BTreeMap::new()).is_err());
    }

    #[test]
    fn room_bound_pair_resumes_from_bounded_fresh_provider_snapshot() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        assert_eq!(bob.group.epoch().as_u64(), epoch);

        let before_alice_aad =
            canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x31; 16]);
        let before_alice = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &before_alice_aad,
                b"before reload alice",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(
                &f.bob_trust,
                &f.alice_trust,
                &before_alice_aad,
                &before_alice,
            )
            .unwrap(),
            b"before reload alice"
        );

        let before_bob_aad = canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0x32; 16]);
        let before_bob = bob
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                &before_bob_aad,
                b"before reload bob",
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, &before_bob_aad, &before_bob,)
                .unwrap(),
            b"before reload bob"
        );

        let alice_snapshot = bounded_storage_snapshot(&alice.provider.storage().values).unwrap();
        let bob_snapshot = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        assert!(!alice_snapshot.is_empty());
        assert!(!bob_snapshot.is_empty());
        assert_seed_absent_from_snapshot(&alice_snapshot, &f.alice_signer.key.to_bytes());
        assert_seed_absent_from_snapshot(&alice_snapshot, &f.bob_signer.key.to_bytes());
        assert_seed_absent_from_snapshot(&bob_snapshot, &f.alice_signer.key.to_bytes());
        assert_seed_absent_from_snapshot(&bob_snapshot, &f.bob_signer.key.to_bytes());

        alice = resume_pair_session(alice).unwrap();
        bob = resume_pair_session(bob).unwrap();
        assert_eq!(
            alice.bound_context(&f.alice_trust, &f.bob_trust).unwrap(),
            (f.room_id, f.group_id, epoch, f.alice_device)
        );
        assert_eq!(
            bob.bound_context(&f.bob_trust, &f.alice_trust).unwrap(),
            (f.room_id, f.group_id, epoch, f.bob_device)
        );

        assert_eq!(
            bob.decrypt_message(
                &f.bob_trust,
                &f.alice_trust,
                &before_alice_aad,
                &before_alice
            ),
            Err(TrustedPairError::Rejected)
        );
        assert_eq!(
            alice.decrypt_message(&f.alice_trust, &f.bob_trust, &before_bob_aad, &before_bob),
            Err(TrustedPairError::Rejected)
        );

        let after_alice_aad =
            canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x33; 16]);
        let after_alice = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &after_alice_aad,
                b"after reload alice",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &after_alice_aad, &after_alice,)
                .unwrap(),
            b"after reload alice"
        );

        let after_bob_aad = canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0x34; 16]);
        let after_bob = bob
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                &after_bob_aad,
                b"after reload bob",
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, &after_bob_aad, &after_bob,)
                .unwrap(),
            b"after reload bob"
        );

        let rejected_signer_aad =
            canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x35; 16]);
        assert!(
            alice
                .create_message(
                    &f.alice_trust,
                    &f.bob_trust,
                    &f.bob_signer,
                    &rejected_signer_aad,
                    b"wrong signer after reload",
                )
                .is_err()
        );
        let after_rejected_aad =
            canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x36; 16]);
        let after_rejected = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &after_rejected_aad,
                b"external signer after reload",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(
                &f.bob_trust,
                &f.alice_trust,
                &after_rejected_aad,
                &after_rejected,
            )
            .unwrap(),
            b"external signer after reload"
        );
    }

    #[test]
    fn room_bound_resumed_pair_accepts_out_of_order_and_discards_rejected_candidate() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();

        let warm_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x41; 16]);
        let warm = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &warm_aad,
                b"warm",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &warm_aad, &warm)
                .unwrap(),
            b"warm"
        );

        alice = resume_pair_session(alice).unwrap();
        bob = resume_pair_session(bob).unwrap();

        let first_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x42; 16]);
        let first = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &first_aad,
                b"out of order first",
            )
            .unwrap();
        let second_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x43; 16]);
        let second = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &second_aad,
                b"out of order second",
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &second_aad, &second)
                .unwrap(),
            b"out of order second"
        );
        // The skipped first message key must survive another fresh provider load.
        bob = resume_pair_session(bob).unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &first_aad, &first)
                .unwrap(),
            b"out of order first"
        );

        let committed = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        let next_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x44; 16]);
        let next = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &next_aad,
                b"new after rejected candidate",
            )
            .unwrap();
        let mut tampered = next.clone();
        *tampered.last_mut().unwrap() ^= 1;

        let mut candidate = pair_session_from_snapshot(&bob, &committed).unwrap();
        assert!(
            candidate
                .decrypt_message(&f.bob_trust, &f.alice_trust, &next_aad, &tampered)
                .is_err()
        );
        assert!(
            candidate
                .decrypt_message(&f.bob_trust, &f.alice_trust, &first_aad, &first)
                .is_err()
        );
        drop(candidate);

        // Deliberately discard a successfully advanced candidate as if the
        // enclosing durable transaction failed. Only test-local plaintext is
        // observed; no product state or output is released.
        let mut candidate = pair_session_from_snapshot(&bob, &committed).unwrap();
        assert_eq!(
            candidate
                .decrypt_message(&f.bob_trust, &f.alice_trust, &next_aad, &next)
                .unwrap(),
            b"new after rejected candidate"
        );
        let advanced = bounded_storage_snapshot(&candidate.provider.storage().values).unwrap();
        assert!(!snapshots_equal(&committed, &advanced));
        drop(candidate);

        let committed_after = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        assert!(snapshots_equal(&committed, &committed_after));

        bob = install_pair_session_snapshot(bob, &committed).unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &next_aad, &next)
                .unwrap(),
            b"new after rejected candidate"
        );
    }

    #[test]
    fn mls_group_load_rejects_wrong_group_id_and_missing_required_storage_entry() {
        let f = fixture();
        let (_alice, bob) = connect_room_bound(&f);
        let snapshot = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();

        let provider = fresh_provider_from_snapshot(&snapshot).unwrap();
        let wrong_group_id = [0x44; 16];
        assert_ne!(wrong_group_id, f.group_id);
        match MlsGroup::load(provider.storage(), &GroupId::from_slice(&wrong_group_id)) {
            Ok(None) | Err(_) => {}
            Ok(Some(_)) => panic!("wrong GroupId must not load a group"),
        }
        drop(provider);

        assert!(
            snapshot.len() > 1,
            "group snapshot must contain multiple entries"
        );
        // Pinned openmls_memory_storage builds keys from the label, serialized
        // GroupId and storage version. MessageSecrets is required by MlsGroup::load.
        let mut partial = snapshot.clone();
        let before = partial.len();
        partial.retain(|key, _| !key.starts_with(b"MessageSecrets"));
        assert_eq!(partial.len() + 1, before);
        let provider = fresh_provider_from_snapshot(&partial).unwrap();
        assert!(matches!(
            MlsGroup::load(provider.storage(), &GroupId::from_slice(&f.group_id)),
            Ok(None) | Err(_)
        ));
    }

    // Stage 0 test-only sealed snapshot experiment. This bounds and frames the
    // synthetic pinned OpenMLS provider map with an explicit big-endian u32
    // entry count (1..128), sorted unique entries and fixed big-endian u32
    // lengths, validates borrowed slices in two passes before allocating or
    // copying, seals with standard AES-256-GCM using a test-dedicated random
    // key and explicit canonical scope AAD, then reloads into a fresh provider.
    // The sealed record ceiling is 1 MiB including header and tag; the encoded
    // inner map limit is that less fixed record overhead. It proves only the
    // test-local bounded record format and synthetic storage reload. It adds
    // no production record or compatibility surface and claims no persistence,
    // locking, CAS, crash-consistency, durable generation anchor or
    // whole-device rollback protection. The external caller supplies the
    // expected generation. No temporary disk, transport, or untrusted OpenMLS
    // state deserialize is used.
    const SNAPSHOT_RECORD_DOMAIN: &[u8] = b"vault-chat/e2ee/stage0-test-sealed-pair-snapshot";
    const SNAPSHOT_SELF_TRUST_DIGEST_DOMAIN: &[u8] =
        b"vault-chat/e2ee/stage0-test-sealed-pair-snapshot/self-trust-state";
    const SNAPSHOT_PEER_TRUST_DIGEST_DOMAIN: &[u8] =
        b"vault-chat/e2ee/stage0-test-sealed-pair-snapshot/peer-trust-state";
    const MAX_SNAPSHOT_TRUST_STATE_JSON_BYTES: usize = 128 * 1024;
    const SNAPSHOT_RECORD_TYPE: u8 = 1;
    const SNAPSHOT_RECORD_VERSION: u8 = 1;
    const SNAPSHOT_PINNED_STORAGE_VERSION: u32 = 1;
    const SNAPSHOT_AAD_SIZE: usize =
        SNAPSHOT_RECORD_DOMAIN.len() + 1 + 1 + 4 + 32 + 6 * 16 + 2 * 8 + 2 * 32 + 2 * 32 + 2 * 8;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct SnapshotScope {
        scope: [u8; 32],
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

    fn validate_snapshot_scope(scope: &SnapshotScope) -> Result<(), ()> {
        if scope.scope == [0u8; 32]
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
        {
            return Err(());
        }
        Ok(())
    }

    fn encode_snapshot_aad_with(
        scope: &SnapshotScope,
        domain: &[u8],
        record_type: u8,
        record_version: u8,
        pinned_storage_version: u32,
    ) -> Result<Vec<u8>, ()> {
        validate_snapshot_scope(scope)?;
        if domain.is_empty() || domain.len() > 128 {
            return Err(());
        }
        let mut aad = Vec::with_capacity(SNAPSHOT_AAD_SIZE + domain.len());
        aad.extend_from_slice(domain);
        aad.push(record_type);
        aad.push(record_version);
        aad.extend_from_slice(&pinned_storage_version.to_be_bytes());
        aad.extend_from_slice(&scope.scope);
        aad.extend_from_slice(&scope.self_user_id);
        aad.extend_from_slice(&scope.self_device_id);
        aad.extend_from_slice(&scope.peer_user_id);
        aad.extend_from_slice(&scope.peer_device_id);
        aad.extend_from_slice(&scope.room_id);
        aad.extend_from_slice(&scope.group_id);
        aad.extend_from_slice(&scope.self_trust_version.to_be_bytes());
        aad.extend_from_slice(&scope.peer_trust_version.to_be_bytes());
        aad.extend_from_slice(&scope.self_trust_digest);
        aad.extend_from_slice(&scope.peer_trust_digest);
        aad.extend_from_slice(&scope.self_public_key_fingerprint);
        aad.extend_from_slice(&scope.peer_public_key_fingerprint);
        aad.extend_from_slice(&scope.epoch.to_be_bytes());
        aad.extend_from_slice(&scope.generation.to_be_bytes());
        Ok(aad)
    }

    fn snapshot_aad(scope: &SnapshotScope) -> Result<Vec<u8>, ()> {
        let aad = encode_snapshot_aad_with(
            scope,
            SNAPSHOT_RECORD_DOMAIN,
            SNAPSHOT_RECORD_TYPE,
            SNAPSHOT_RECORD_VERSION,
            SNAPSHOT_PINNED_STORAGE_VERSION,
        )?;
        if aad.len() != SNAPSHOT_AAD_SIZE {
            return Err(());
        }
        Ok(aad)
    }

    fn snapshot_public_key_fingerprint(public_key: &[u8; 32]) -> [u8; 32] {
        let provider = OpenMlsRustCrypto::default();
        let digest = provider
            .crypto()
            .hash(CIPHERSUITE.hash_algorithm(), public_key)
            .unwrap();
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest.as_slice());
        fingerprint
    }

    fn snapshot_trust_state_digest(trust: &TrustAcceptor, domain: &[u8]) -> Result<[u8; 32], ()> {
        let state_json = trust.to_state_json().map_err(|_| ())?;
        if domain.is_empty()
            || state_json.is_empty()
            || state_json.len() > MAX_SNAPSHOT_TRUST_STATE_JSON_BYTES
        {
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

    #[allow(clippy::too_many_arguments)]
    fn derive_scope(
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
    ) -> Result<SnapshotScope, ()> {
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
        let derived = SnapshotScope {
            scope,
            self_user_id,
            self_device_id,
            peer_user_id,
            peer_device_id,
            room_id,
            group_id,
            self_trust_version,
            peer_trust_version,
            self_trust_digest: snapshot_trust_state_digest(
                self_trust,
                SNAPSHOT_SELF_TRUST_DIGEST_DOMAIN,
            )?,
            peer_trust_digest: snapshot_trust_state_digest(
                peer_trust,
                SNAPSHOT_PEER_TRUST_DIGEST_DOMAIN,
            )?,
            self_public_key_fingerprint: snapshot_public_key_fingerprint(&self_id.public_key),
            peer_public_key_fingerprint: snapshot_public_key_fingerprint(&peer_id.public_key),
            epoch,
            generation,
        };
        validate_snapshot_scope(&derived)?;
        Ok(derived)
    }

    fn snapshot_scope_from_fixture(f: &Fixture, epoch: u64, generation: u64) -> SnapshotScope {
        derive_scope(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap()
    }

    fn fresh_snapshot_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        let mut rng = OsRng;
        rng.try_fill_bytes(&mut key).unwrap();
        key
    }

    fn snapshot_scope_with(
        scope: SnapshotScope,
        change: impl FnOnce(&mut SnapshotScope),
    ) -> SnapshotScope {
        let mut changed = scope;
        change(&mut changed);
        changed
    }

    fn framed_entry(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut entry = Vec::with_capacity(8 + key.len() + value.len());
        entry.extend_from_slice(&(key.len() as u32).to_be_bytes());
        entry.extend_from_slice(key);
        entry.extend_from_slice(&(value.len() as u32).to_be_bytes());
        entry.extend_from_slice(value);
        entry
    }

    fn snapshot_map_with_count(count: u32, entries: &[u8]) -> Vec<u8> {
        let mut map = Vec::with_capacity(4 + entries.len());
        map.extend_from_slice(&count.to_be_bytes());
        map.extend_from_slice(entries);
        map
    }

    fn max_size_snapshot_map() -> BTreeMap<Vec<u8>, Vec<u8>> {
        let keys = [
            vec![0u8],
            vec![1],
            vec![2],
            vec![3],
            vec![4],
            vec![5],
            vec![6],
            vec![7, 0, 0, 0, 0],
        ];
        let mut map = BTreeMap::new();
        for (index, key) in keys.into_iter().enumerate() {
            let value_len = if index == 0 { 131_057 } else { 131_058 };
            map.insert(key, vec![0x5a; value_len]);
        }
        map
    }

    fn encode_bounded_snapshot_map(
        map: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, ()> {
        super::pair_state_codec::encode_bounded_snapshot_map(map)
    }

    fn decode_bounded_snapshot_map(bytes: &[u8]) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, ()> {
        let verified = super::pair_state_codec::decode_bounded_snapshot_map(bytes)?;
        let mut map = BTreeMap::new();
        for (key, value) in verified.iter() {
            map.insert(key.to_vec(), value.to_vec());
        }
        if map.len() != verified.len() {
            return Err(());
        }
        Ok(map)
    }

    fn seal_snapshot_plaintext(plaintext: &[u8], key: [u8; 32], aad: &[u8]) -> Result<Vec<u8>, ()> {
        let key = Zeroizing::new(key);
        super::pair_state_seal::seal(plaintext, &key, aad)
    }

    fn seal_snapshot_bytes(
        snapshot: &BTreeMap<Vec<u8>, Vec<u8>>,
        key: [u8; 32],
        aad: &[u8],
    ) -> Result<Vec<u8>, ()> {
        let plaintext = encode_bounded_snapshot_map(snapshot)?;
        seal_snapshot_plaintext(&plaintext[..], key, aad)
    }

    fn seal_snapshot(
        snapshot: &BTreeMap<Vec<u8>, Vec<u8>>,
        key: [u8; 32],
        scope: &SnapshotScope,
    ) -> Result<Vec<u8>, ()> {
        let aad = snapshot_aad(scope)?;
        seal_snapshot_bytes(snapshot, key, &aad)
    }

    fn open_snapshot(
        record: &[u8],
        key: [u8; 32],
        scope: &SnapshotScope,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, ()> {
        let aad = snapshot_aad(scope)?;
        let key = Zeroizing::new(key);
        let plaintext = super::pair_state_seal::open(record, &key, &aad)?;
        decode_bounded_snapshot_map(&plaintext[..])
    }

    #[allow(clippy::too_many_arguments)]
    fn restore_room_bound_pair_session(
        record: &[u8],
        record_key: [u8; 32],
        scope: [u8; 32],
        self_trust: &TrustAcceptor,
        self_user_id: [u8; 16],
        self_device_id: [u8; 16],
        peer_trust: &TrustAcceptor,
        peer_user_id: [u8; 16],
        peer_device_id: [u8; 16],
        group_id: [u8; 16],
        room_id: [u8; 16],
        epoch: u64,
        generation: u64,
    ) -> Result<TrustedPairSession, ()> {
        let expected_scope = derive_scope(
            self_trust,
            peer_trust,
            scope,
            self_user_id,
            self_device_id,
            peer_user_id,
            peer_device_id,
            room_id,
            group_id,
            epoch,
            generation,
        )?;
        let snapshot = open_snapshot(record, record_key, &expected_scope)?;
        let provider = fresh_provider_from_snapshot(&snapshot)?;
        let group = load_group_from_provider(&provider, group_id)?;
        if group.ciphersuite() != CIPHERSUITE
            || group.group_id().as_slice() != group_id
            || group.epoch().as_u64() != epoch
            || !group.is_active()
            || group.pending_commit().is_some()
        {
            return Err(());
        }
        verify_bound_group_state(&group, Some(room_id)).map_err(|_| ())?;
        let self_id =
            expected_identity(self_trust, self_user_id, self_device_id).map_err(|_| ())?;
        let peer_id =
            expected_identity(peer_trust, peer_user_id, peer_device_id).map_err(|_| ())?;
        if self_id.public_key == peer_id.public_key {
            return Err(());
        }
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
        Ok(TrustedPairSession {
            provider,
            group,
            self_trust: self_trust.clone(),
            peer_trust: peer_trust.clone(),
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
        })
    }

    #[test]
    fn stage0_sealed_snapshot_bounded_map_is_deterministic_and_strict() {
        let mut map = BTreeMap::new();
        map.insert(b"b".to_vec(), b"two".to_vec());
        map.insert(b"a".to_vec(), b"one".to_vec());
        let encoded = encode_bounded_snapshot_map(&map).unwrap();
        let expected = snapshot_map_with_count(
            2,
            &[framed_entry(b"a", b"one"), framed_entry(b"b", b"two")].concat(),
        );
        assert_eq!(encoded.as_slice(), expected.as_slice());
        assert_eq!(
            encode_bounded_snapshot_map(&map).unwrap().as_slice(),
            expected.as_slice()
        );
        assert_eq!(decode_bounded_snapshot_map(&encoded[..]).unwrap(), map);

        let empty = BTreeMap::new();
        assert!(encode_bounded_snapshot_map(&empty).is_err());
        assert!(decode_bounded_snapshot_map(&[]).is_err());
        assert!(decode_bounded_snapshot_map(&0u32.to_be_bytes()).is_err());

        let mut empty_key = BTreeMap::new();
        empty_key.insert(Vec::new(), vec![1]);
        assert!(encode_bounded_snapshot_map(&empty_key).is_err());
        let mut empty_value = BTreeMap::new();
        empty_value.insert(vec![1], Vec::new());
        assert!(encode_bounded_snapshot_map(&empty_value).is_err());
        let mut oversized_key = BTreeMap::new();
        oversized_key.insert(vec![1; MAX_SNAPSHOT_KEY_BYTES + 1], vec![1]);
        assert!(encode_bounded_snapshot_map(&oversized_key).is_err());
        let mut oversized_value = BTreeMap::new();
        oversized_value.insert(vec![1], vec![1; MAX_SNAPSHOT_VALUE_BYTES + 1]);
        assert!(encode_bounded_snapshot_map(&oversized_value).is_err());

        let mut too_many = BTreeMap::new();
        for index in 0..=MAX_SNAPSHOT_ENTRIES {
            too_many.insert((index as u16).to_be_bytes().to_vec(), vec![1]);
        }
        assert!(encode_bounded_snapshot_map(&too_many).is_err());

        let exact_max = max_size_snapshot_map();
        let encoded_exact_max = encode_bounded_snapshot_map(&exact_max).unwrap();
        assert_eq!(encoded_exact_max.len(), MAX_SNAPSHOT_TOTAL_BYTES);
        assert_eq!(
            decode_bounded_snapshot_map(&encoded_exact_max[..]).unwrap(),
            exact_max
        );
        let mut exact_max_plus_one = encoded_exact_max.as_slice().to_vec();
        exact_max_plus_one.push(0);
        assert_eq!(exact_max_plus_one.len(), MAX_SNAPSHOT_TOTAL_BYTES + 1);
        assert!(decode_bounded_snapshot_map(&exact_max_plus_one).is_err());
        let mut map_plus_one = exact_max.clone();
        let first_key = vec![0u8];
        map_plus_one.get_mut(&first_key).unwrap().push(0);
        assert!(encode_bounded_snapshot_map(&map_plus_one).is_err());

        // The value bytes fit within the inner limit, but the 4-byte count and
        // fixed 8-byte per-entry framing push the encoded total over the bound.
        let mut framed_too_large = BTreeMap::new();
        for index in 0..8u8 {
            framed_too_large.insert(vec![index], vec![0x5a; 131_064]);
        }
        let raw_sum = 8 * (1 + 131_064);
        assert!(raw_sum <= MAX_SNAPSHOT_TOTAL_BYTES);
        assert!(raw_sum + 4 + 8 * 8 > MAX_SNAPSHOT_TOTAL_BYTES);
        assert!(encode_bounded_snapshot_map(&framed_too_large).is_err());
        assert!(decode_bounded_snapshot_map(&vec![0u8; MAX_SNAPSHOT_TOTAL_BYTES + 1]).is_err());
    }

    #[test]
    fn stage0_provider_snapshot_encoder_matches_bounded_map_without_mutation() {
        let f = fixture();
        let (_alice, bob) = connect_room_bound(&f);
        let values = &bob.provider.storage().values;
        let snapshot = bounded_storage_snapshot(values).unwrap();
        let encoded = super::pair_state_codec::encode_bounded_provider_snapshot(values).unwrap();
        let expected = encode_bounded_snapshot_map(&snapshot).unwrap();
        assert!(!snapshot.is_empty());
        assert_eq!(encoded.as_slice(), expected.as_slice());
        let decoded = decode_bounded_snapshot_map(&encoded[..]).unwrap();
        assert_eq!(decoded, snapshot);
        let after = bounded_storage_snapshot(values).unwrap();
        assert!(snapshots_equal(&snapshot, &after));
        assert!(values.try_write().is_ok());
    }

    #[test]
    fn stage0_provider_snapshot_encoder_is_canonical_and_rejects_invalid_inputs() {
        let mut map = HashMap::new();
        map.insert(b"b".to_vec(), b"two".to_vec());
        map.insert(b"a".to_vec(), b"one".to_vec());
        map.insert(b"c".to_vec(), b"three".to_vec());
        let values = RwLock::new(map);
        let encoded = super::pair_state_codec::encode_bounded_provider_snapshot(&values).unwrap();
        let expected_entries = [
            framed_entry(b"a", b"one"),
            framed_entry(b"b", b"two"),
            framed_entry(b"c", b"three"),
        ];
        let expected_bytes = snapshot_map_with_count(3, &expected_entries.concat());
        assert_eq!(encoded.as_slice(), expected_bytes.as_slice());
        let mut expected_map = BTreeMap::new();
        expected_map.insert(b"a".to_vec(), b"one".to_vec());
        expected_map.insert(b"b".to_vec(), b"two".to_vec());
        expected_map.insert(b"c".to_vec(), b"three".to_vec());
        let decoded = decode_bounded_snapshot_map(&encoded[..]).unwrap();
        assert_eq!(decoded, expected_map);

        let reject = |map: HashMap<Vec<u8>, Vec<u8>>| {
            assert!(
                super::pair_state_codec::encode_bounded_provider_snapshot(&RwLock::new(map))
                    .is_err()
            );
        };

        reject(HashMap::new());

        let mut too_many = HashMap::new();
        for index in 0..=MAX_SNAPSHOT_ENTRIES {
            too_many.insert((index as u16).to_be_bytes().to_vec(), vec![1]);
        }
        reject(too_many);

        let mut empty_key = HashMap::new();
        empty_key.insert(Vec::new(), vec![1]);
        reject(empty_key);

        let mut empty_value = HashMap::new();
        empty_value.insert(vec![1], Vec::new());
        reject(empty_value);

        let mut oversized_key = HashMap::new();
        oversized_key.insert(vec![1; MAX_SNAPSHOT_KEY_BYTES + 1], vec![1]);
        reject(oversized_key);

        let mut oversized_value = HashMap::new();
        oversized_value.insert(vec![1], vec![1; MAX_SNAPSHOT_VALUE_BYTES + 1]);
        reject(oversized_value);

        let mut oversized_total = HashMap::new();
        let chunk = 120 * 1024;
        assert!(chunk <= MAX_SNAPSHOT_VALUE_BYTES);
        for index in 0..9u8 {
            oversized_total.insert(vec![index], vec![1; chunk]);
        }
        reject(oversized_total);

        let poisoned: RwLock<HashMap<Vec<u8>, Vec<u8>>> = RwLock::new(HashMap::new());
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned.write().unwrap();
            panic!("intentional provider poison");
        }));
        assert!(super::pair_state_codec::encode_bounded_provider_snapshot(&poisoned).is_err());
    }

    #[test]
    fn stage0_ordered_snapshot_entries_validate_count_order_and_duplicates() {
        let ordered = [(&b"a"[..], &b"one"[..]), (&b"b"[..], &b"two"[..])];
        let encoded = super::pair_state_codec::encode_ordered_entries(&ordered).unwrap();
        let expected = snapshot_map_with_count(
            2,
            &[framed_entry(b"a", b"one"), framed_entry(b"b", b"two")].concat(),
        );
        assert_eq!(encoded.as_slice(), expected.as_slice());

        assert!(super::pair_state_codec::encode_ordered_entries(&[]).is_err());

        let duplicate = [(&b"a"[..], &b"one"[..]), (&b"a"[..], &b"two"[..])];
        assert!(super::pair_state_codec::encode_ordered_entries(&duplicate).is_err());

        let unsorted = [(&b"b"[..], &b"two"[..]), (&b"a"[..], &b"one"[..])];
        assert!(super::pair_state_codec::encode_ordered_entries(&unsorted).is_err());

        let empty_key = [(&b""[..], &b"value"[..])];
        assert!(super::pair_state_codec::encode_ordered_entries(&empty_key).is_err());
        let empty_value = [(&b"key"[..], &b""[..])];
        assert!(super::pair_state_codec::encode_ordered_entries(&empty_value).is_err());

        let oversized_key_bytes = vec![1u8; MAX_SNAPSHOT_KEY_BYTES + 1];
        let oversized_key = [(oversized_key_bytes.as_slice(), &b"value"[..])];
        assert!(super::pair_state_codec::encode_ordered_entries(&oversized_key).is_err());

        let oversized_value_bytes = vec![1u8; MAX_SNAPSHOT_VALUE_BYTES + 1];
        let oversized_value = [(&b"key"[..], oversized_value_bytes.as_slice())];
        assert!(super::pair_state_codec::encode_ordered_entries(&oversized_value).is_err());

        let keys: Vec<Vec<u8>> = (0..=MAX_SNAPSHOT_ENTRIES)
            .map(|index| (index as u16).to_be_bytes().to_vec())
            .collect();
        let values = vec![vec![1u8]; MAX_SNAPSHOT_ENTRIES + 1];
        let too_many: Vec<(&[u8], &[u8])> = keys
            .iter()
            .zip(values.iter())
            .map(|(key, value)| (key.as_slice(), value.as_slice()))
            .collect();
        assert!(super::pair_state_codec::encode_ordered_entries(&too_many).is_err());
    }

    #[test]
    fn stage0_sealed_snapshot_rejects_wrong_context_tamper_and_bad_authenticated_map() {
        let f = fixture();
        let (_alice, bob) = connect_room_bound(&f);
        let epoch = bob.group.epoch().as_u64();
        let scope = snapshot_scope_from_fixture(&f, epoch, 9);
        let record_key = fresh_snapshot_key();
        assert_ne!(record_key, f.storage_key);
        let mut wrong_key = record_key;
        wrong_key[0] ^= 1;

        let mut map = BTreeMap::new();
        map.insert(b"snapshot-b".to_vec(), b"synthetic-value".to_vec());
        map.insert(b"snapshot-a".to_vec(), b"synthetic-sealed-map".to_vec());
        let record = seal_snapshot(&map, record_key, &scope).unwrap();
        let record_aad = snapshot_aad(&scope).unwrap();
        assert_eq!(MAX_SNAPSHOT_RECORD_SIZE, 1024 * 1024);
        assert_eq!(
            MAX_SNAPSHOT_TOTAL_BYTES,
            MAX_SNAPSHOT_RECORD_SIZE - SNAPSHOT_OVERHEAD
        );
        assert_eq!(record_aad.len(), SNAPSHOT_AAD_SIZE);
        assert!(record_aad.len() <= super::pair_state_seal::MAX_SEALED_AAD_SIZE);
        assert_eq!(record[0], SNAPSHOT_RECORD_VERSION);
        assert_eq!(open_snapshot(&record, record_key, &scope).unwrap(), map);
        assert!(
            !contains_subslice(&record, b"synthetic-sealed-map")
                && !contains_subslice(&record, b"synthetic-value")
        );

        let max_map = max_size_snapshot_map();
        let max_record = seal_snapshot(&max_map, record_key, &scope).unwrap();
        assert_eq!(max_record.len(), MAX_SNAPSHOT_RECORD_SIZE);
        assert_eq!(
            open_snapshot(&max_record, record_key, &scope).unwrap(),
            max_map
        );
        let mut max_record_plus_one = max_record;
        max_record_plus_one.push(0);
        assert_eq!(max_record_plus_one.len(), MAX_SNAPSHOT_RECORD_SIZE + 1);
        assert!(open_snapshot(&max_record_plus_one, record_key, &scope).is_err());

        let second = seal_snapshot(&map, record_key, &scope).unwrap();
        assert_ne!(
            &record[1..1 + SNAPSHOT_NONCE_LEN],
            &second[1..1 + SNAPSHOT_NONCE_LEN]
        );
        assert_ne!(record, second);
        assert_eq!(open_snapshot(&second, record_key, &scope).unwrap(), map);

        assert!(open_snapshot(&record, wrong_key, &scope).is_err());

        let mut wrong_outer_version = record.clone();
        wrong_outer_version[0] = SNAPSHOT_RECORD_VERSION + 1;
        assert!(open_snapshot(&wrong_outer_version, record_key, &scope).is_err());

        let mut tampered_nonce = record.clone();
        tampered_nonce[1] ^= 1;
        assert!(open_snapshot(&tampered_nonce, record_key, &scope).is_err());

        let mut tampered_tag = record.clone();
        *tampered_tag.last_mut().unwrap() ^= 1;
        assert!(open_snapshot(&tampered_tag, record_key, &scope).is_err());

        let mut tampered_body = record.clone();
        tampered_body[SNAPSHOT_HEADER_LEN] ^= 1;
        assert!(open_snapshot(&tampered_body, record_key, &scope).is_err());

        let mut truncated = record.clone();
        truncated.pop();
        assert!(open_snapshot(&truncated, record_key, &scope).is_err());

        let mut trailing = record.clone();
        trailing.push(0);
        assert!(open_snapshot(&trailing, record_key, &scope).is_err());

        let mut wrong_declared_len = record.clone();
        let length_start = 1 + SNAPSHOT_NONCE_LEN;
        let declared_bytes: [u8; 4] = wrong_declared_len[length_start..SNAPSHOT_HEADER_LEN]
            .try_into()
            .unwrap();
        let declared = u32::from_be_bytes(declared_bytes);
        wrong_declared_len[length_start..SNAPSHOT_HEADER_LEN]
            .copy_from_slice(&(declared - 1).to_be_bytes());
        assert!(open_snapshot(&wrong_declared_len, record_key, &scope).is_err());
        assert!(
            open_snapshot(&vec![0u8; MAX_SNAPSHOT_RECORD_SIZE + 1], record_key, &scope,).is_err()
        );
        assert!(open_snapshot(&record[..SNAPSHOT_HEADER_LEN], record_key, &scope).is_err());

        let invalid_scopes = [
            (
                "zero scope",
                snapshot_scope_with(scope, |s| s.scope = [0; 32]),
            ),
            (
                "zero self user",
                snapshot_scope_with(scope, |s| s.self_user_id = [0; 16]),
            ),
            (
                "zero self device",
                snapshot_scope_with(scope, |s| s.self_device_id = [0; 16]),
            ),
            (
                "zero peer user",
                snapshot_scope_with(scope, |s| s.peer_user_id = [0; 16]),
            ),
            (
                "zero peer device",
                snapshot_scope_with(scope, |s| s.peer_device_id = [0; 16]),
            ),
            (
                "same users",
                snapshot_scope_with(scope, |s| s.peer_user_id = s.self_user_id),
            ),
            (
                "same devices",
                snapshot_scope_with(scope, |s| s.peer_device_id = s.self_device_id),
            ),
            (
                "zero room",
                snapshot_scope_with(scope, |s| s.room_id = [0; 16]),
            ),
            (
                "zero group",
                snapshot_scope_with(scope, |s| s.group_id = [0; 16]),
            ),
            (
                "zero self trust version",
                snapshot_scope_with(scope, |s| s.self_trust_version = 0),
            ),
            (
                "zero peer trust version",
                snapshot_scope_with(scope, |s| s.peer_trust_version = 0),
            ),
            (
                "zero self trust digest",
                snapshot_scope_with(scope, |s| s.self_trust_digest = [0; 32]),
            ),
            (
                "zero peer trust digest",
                snapshot_scope_with(scope, |s| s.peer_trust_digest = [0; 32]),
            ),
            (
                "zero self fingerprint",
                snapshot_scope_with(scope, |s| s.self_public_key_fingerprint = [0; 32]),
            ),
            (
                "zero peer fingerprint",
                snapshot_scope_with(scope, |s| s.peer_public_key_fingerprint = [0; 32]),
            ),
        ];
        for (name, invalid) in invalid_scopes {
            assert!(
                seal_snapshot(&map, record_key, &invalid).is_err(),
                "sealed invalid scope: {name}"
            );
            assert!(
                open_snapshot(&record, record_key, &invalid).is_err(),
                "opened invalid scope: {name}"
            );
        }

        let changed_scopes = [
            ("scope", snapshot_scope_with(scope, |s| s.scope[0] ^= 1)),
            (
                "self user",
                snapshot_scope_with(scope, |s| s.self_user_id[0] ^= 1),
            ),
            (
                "self device",
                snapshot_scope_with(scope, |s| s.self_device_id[0] ^= 1),
            ),
            (
                "peer user",
                snapshot_scope_with(scope, |s| s.peer_user_id[0] ^= 1),
            ),
            (
                "peer device",
                snapshot_scope_with(scope, |s| s.peer_device_id[0] ^= 1),
            ),
            ("room", snapshot_scope_with(scope, |s| s.room_id[0] ^= 1)),
            ("group", snapshot_scope_with(scope, |s| s.group_id[0] ^= 1)),
            (
                "self trust version",
                snapshot_scope_with(scope, |s| s.self_trust_version += 1),
            ),
            (
                "peer trust version",
                snapshot_scope_with(scope, |s| s.peer_trust_version += 1),
            ),
            (
                "self trust digest",
                snapshot_scope_with(scope, |s| s.self_trust_digest[0] ^= 1),
            ),
            (
                "peer trust digest",
                snapshot_scope_with(scope, |s| s.peer_trust_digest[0] ^= 1),
            ),
            (
                "self fingerprint",
                snapshot_scope_with(scope, |s| s.self_public_key_fingerprint[0] ^= 1),
            ),
            (
                "peer fingerprint",
                snapshot_scope_with(scope, |s| s.peer_public_key_fingerprint[0] ^= 1),
            ),
            ("epoch", snapshot_scope_with(scope, |s| s.epoch += 1)),
            (
                "stale generation",
                snapshot_scope_with(scope, |s| s.generation += 1),
            ),
        ];
        for (name, changed) in changed_scopes {
            assert!(
                open_snapshot(&record, record_key, &changed).is_err(),
                "accepted changed scope field: {name}"
            );
        }

        let alternative_aads = [
            (
                "domain",
                encode_snapshot_aad_with(
                    &scope,
                    b"vault-chat/e2ee/stage0-test-wrong-domain",
                    SNAPSHOT_RECORD_TYPE,
                    SNAPSHOT_RECORD_VERSION,
                    SNAPSHOT_PINNED_STORAGE_VERSION,
                )
                .unwrap(),
            ),
            (
                "record type",
                encode_snapshot_aad_with(
                    &scope,
                    SNAPSHOT_RECORD_DOMAIN,
                    SNAPSHOT_RECORD_TYPE + 1,
                    SNAPSHOT_RECORD_VERSION,
                    SNAPSHOT_PINNED_STORAGE_VERSION,
                )
                .unwrap(),
            ),
            (
                "record version",
                encode_snapshot_aad_with(
                    &scope,
                    SNAPSHOT_RECORD_DOMAIN,
                    SNAPSHOT_RECORD_TYPE,
                    SNAPSHOT_RECORD_VERSION + 1,
                    SNAPSHOT_PINNED_STORAGE_VERSION,
                )
                .unwrap(),
            ),
            (
                "pinned storage version",
                encode_snapshot_aad_with(
                    &scope,
                    SNAPSHOT_RECORD_DOMAIN,
                    SNAPSHOT_RECORD_TYPE,
                    SNAPSHOT_RECORD_VERSION,
                    SNAPSHOT_PINNED_STORAGE_VERSION + 1,
                )
                .unwrap(),
            ),
        ];
        for (name, aad) in alternative_aads {
            let wrong_context_record = seal_snapshot_bytes(&map, record_key, &aad).unwrap();
            assert!(
                open_snapshot(&wrong_context_record, record_key, &scope).is_err(),
                "accepted wrong AAD {name}"
            );
        }

        let malformed_maps: Vec<(&str, Vec<u8>)> = vec![
            (
                "zero count",
                snapshot_map_with_count(0, &framed_entry(b"k", b"v")),
            ),
            (
                "oversized count",
                snapshot_map_with_count(
                    (MAX_SNAPSHOT_ENTRIES + 1) as u32,
                    &framed_entry(b"k", b"v"),
                ),
            ),
            (
                "u32 max prefix",
                snapshot_map_with_count(u32::MAX, &framed_entry(b"k", b"v")),
            ),
            (
                "truncated key length",
                snapshot_map_with_count(1, &[0, 0, 0]),
            ),
            (
                "zero key length",
                snapshot_map_with_count(1, &framed_entry(b"", b"v")),
            ),
            (
                "zero value length",
                snapshot_map_with_count(1, &framed_entry(b"k", b"")),
            ),
            (
                "truncated key",
                snapshot_map_with_count(1, &[0, 0, 0, 2, b'a']),
            ),
            (
                "truncated value",
                snapshot_map_with_count(1, &[0, 0, 0, 1, b'k', 0, 0, 0, 2, b'v']),
            ),
            (
                "trailing partial bytes",
                snapshot_map_with_count(1, &[framed_entry(b"k", b"v"), vec![0, 0, 0]].concat()),
            ),
            (
                "too few valid entries",
                snapshot_map_with_count(2, &framed_entry(b"k", b"v")),
            ),
            (
                "extra valid entry",
                snapshot_map_with_count(
                    1,
                    &[framed_entry(b"a", b"1"), framed_entry(b"b", b"2")].concat(),
                ),
            ),
            (
                "duplicate key",
                snapshot_map_with_count(
                    2,
                    &[framed_entry(b"k", b"1"), framed_entry(b"k", b"2")].concat(),
                ),
            ),
            (
                "unsorted keys",
                snapshot_map_with_count(
                    2,
                    &[framed_entry(b"b", b"1"), framed_entry(b"a", b"2")].concat(),
                ),
            ),
            (
                "oversized key",
                snapshot_map_with_count(
                    1,
                    &framed_entry(&vec![0x61; MAX_SNAPSHOT_KEY_BYTES + 1], b"v"),
                ),
            ),
            (
                "oversized value",
                snapshot_map_with_count(
                    1,
                    &framed_entry(b"k", &vec![0x62; MAX_SNAPSHOT_VALUE_BYTES + 1]),
                ),
            ),
        ];
        for (name, plaintext) in malformed_maps {
            let authenticated =
                seal_snapshot_plaintext(&plaintext, record_key, &record_aad).unwrap();
            assert!(
                open_snapshot(&authenticated, record_key, &scope).is_err(),
                "accepted malformed authenticated map: {name}"
            );
        }
    }

    #[test]
    fn stage0_sealed_snapshot_reloads_room_bound_pair_from_fresh_provider() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = bob.group.epoch().as_u64();
        assert_eq!(alice.group.epoch().as_u64(), epoch);
        let scope = snapshot_scope_from_fixture(&f, epoch, 17);
        let record_key = fresh_snapshot_key();
        assert_ne!(record_key, f.storage_key);

        // Advance both sides through a real synthetic send/receive before
        // sealing, so restored replay handling covers an already-consumed
        // pre-seal message rather than sealing the initial untouched state.
        let pre_seal_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0xd1; 16]);
        let pre_seal_plaintext = b"pre-seal room-bound message";
        let pre_seal = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &pre_seal_aad,
                pre_seal_plaintext,
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &pre_seal_aad, &pre_seal)
                .unwrap(),
            pre_seal_plaintext
        );

        let snapshot = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        let record = seal_snapshot(&snapshot, record_key, &scope).unwrap();
        assert!(record.len() <= MAX_SNAPSHOT_RECORD_SIZE);
        drop(bob);

        let restored_map = open_snapshot(&record, record_key, &scope).unwrap();
        assert!(snapshots_equal(&snapshot, &restored_map));
        let mut bob = restore_room_bound_pair_session(
            &record,
            record_key,
            f.scope,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.group_id,
            f.room_id,
            epoch,
            17,
        )
        .unwrap();

        assert_eq!(bob.room_id, Some(f.room_id));
        assert_eq!(bob.group_id, f.group_id);
        assert_eq!(bob.group.epoch().as_u64(), epoch);
        assert_eq!(bob.require_trust(&f.bob_trust, &f.alice_trust), Ok(()));
        let (_self_index, peer_index) = verify_roster(
            &bob.group,
            f.group_id,
            &bob.self_credential,
            &bob.self_public_key,
            &bob.peer_credential,
            &bob.peer_public_key,
        )
        .unwrap();
        assert_eq!(peer_index, bob.peer_index);
        assert_eq!(
            bob.bound_context(&f.bob_trust, &f.alice_trust).unwrap(),
            (f.room_id, f.group_id, epoch, f.bob_device)
        );
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &pre_seal_aad, &pre_seal),
            Err(TrustedPairError::Rejected)
        );

        let aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0xd2; 16]);
        let plaintext = b"real post-load room-bound message";
        let message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &aad,
                plaintext,
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &aad, &message)
                .unwrap(),
            plaintext
        );

        let bob_aad = canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0xd3; 16]);
        let bob_plaintext = b"real post-load reply from bob";
        let reply = bob
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                &bob_aad,
                bob_plaintext,
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, &bob_aad, &reply)
                .unwrap(),
            bob_plaintext
        );
    }

    #[test]
    fn stage0_trusted_restore_rejects_changed_full_trust_and_authenticated_wrong_map() {
        let f = fixture();
        let (alice, bob) = connect_room_bound(&f);
        let epoch = bob.group.epoch().as_u64();
        let generation = 19;
        let scope = snapshot_scope_from_fixture(&f, epoch, generation);
        let key = fresh_snapshot_key();
        let map = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        let record = seal_snapshot(&map, key, &scope).unwrap();
        let restore = |record: &[u8],
                       self_trust: &TrustAcceptor,
                       peer_trust: &TrustAcceptor,
                       room,
                       group,
                       expected_epoch,
                       expected_generation| {
            restore_room_bound_pair_session(
                record,
                key,
                f.scope,
                self_trust,
                f.bob_user,
                f.bob_device,
                peer_trust,
                f.alice_user,
                f.alice_device,
                group,
                room,
                expected_epoch,
                expected_generation,
            )
        };
        assert!(
            restore(
                &record,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch,
                generation
            )
            .is_ok()
        );
        // Same version and same active identity key; an unrelated device entry
        // or a challenge tombstone changes the full accepted trust digest.
        let mut entries = f.bob_trust.state().unwrap().entries.clone();
        entries.push(device_entry([0x71; 16], &signing_key(0x71), false));
        let changed_entries = trust_acceptor(f.bob_user, 1, entries, vec![]);
        let changed_tombstone = trust_acceptor(
            f.alice_user,
            1,
            f.alice_trust.state().unwrap().entries.clone(),
            vec![ChallengeTombstone {
                challenge: [0x73; 32],
                expires_at: 4_000_000_000,
            }],
        );
        let changed_scope = derive_scope(
            &changed_entries,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        assert_eq!(changed_scope.self_trust_version, scope.self_trust_version);
        assert_eq!(
            changed_scope.self_public_key_fingerprint,
            scope.self_public_key_fingerprint
        );
        assert_ne!(changed_scope.self_trust_digest, scope.self_trust_digest);
        let tombstone_scope = derive_scope(
            &f.bob_trust,
            &changed_tombstone,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        assert_eq!(tombstone_scope.peer_trust_version, scope.peer_trust_version);
        assert_eq!(
            tombstone_scope.peer_public_key_fingerprint,
            scope.peer_public_key_fingerprint
        );
        assert_ne!(tombstone_scope.peer_trust_digest, scope.peer_trust_digest);
        let newer = trust_acceptor(
            f.bob_user,
            2,
            f.bob_trust.state().unwrap().entries.clone(),
            vec![],
        );
        let revoked = trust_acceptor(
            f.bob_user,
            1,
            vec![device_entry(f.bob_device, &f.bob_signer.key, true)],
            vec![],
        );
        let replaced = trust_for(f.bob_user, f.bob_device, &signing_key(0x75));
        let missing = trust_for(f.bob_user, [0x74; 16], &signing_key(0x74));
        for trust in [&changed_entries, &newer, &revoked, &replaced, &missing] {
            assert!(
                restore(
                    &record,
                    trust,
                    &f.alice_trust,
                    f.room_id,
                    f.group_id,
                    epoch,
                    generation
                )
                .is_err()
            );
        }
        assert!(
            restore(
                &record,
                &f.bob_trust,
                &changed_tombstone,
                f.room_id,
                f.group_id,
                epoch,
                generation
            )
            .is_err()
        );
        // Earlier trusted snapshot also cannot authenticate a record bound to a
        // newer accepted version, even though its active key is unchanged.
        let newer_scope = derive_scope(
            &newer,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let newer_record = seal_snapshot(&map, key, &newer_scope).unwrap();
        assert!(
            restore(
                &newer_record,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch,
                generation
            )
            .is_err()
        );
        assert!(
            restore(
                &record,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch,
                generation + 1
            )
            .is_err()
        );
        // Synthetic key holder reseals a map from the wrong member under the
        // correct authenticated scope. Roster/own leaf validation must reject.
        let wrong_map = bounded_storage_snapshot(&alice.provider.storage().values).unwrap();
        let wrong_record = seal_snapshot(&wrong_map, key, &scope).unwrap();
        assert!(
            restore(
                &wrong_record,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch,
                generation
            )
            .is_err()
        );
        // Same group ID, different authenticated room context.
        let mut other_fixture = fixture();
        other_fixture.room_id = [0x76; 16];
        let (_, other_bob) = connect_room_bound(&other_fixture);
        let other_map = bounded_storage_snapshot(&other_bob.provider.storage().values).unwrap();
        let other_record = seal_snapshot(&other_map, key, &scope).unwrap();
        assert!(
            restore(
                &other_record,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch,
                generation
            )
            .is_err()
        );
        let wrong_epoch_scope = snapshot_scope_with(scope, |s| s.epoch += 1);
        let wrong_epoch = seal_snapshot(&map, key, &wrong_epoch_scope).unwrap();
        assert!(
            restore(
                &wrong_epoch,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch + 1,
                generation
            )
            .is_err()
        );
    }

    #[test]
    fn proposed_pair_state_scope_aad_matches_fixed_layout_and_boundaries() {
        let f = fixture();
        let epoch = 7;
        let generation = 19;
        let key = fresh_snapshot_key();
        let plaintext = b"proposed pair state plaintext";

        let scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let aad = scope.aad().unwrap();
        let self_identity = expected_identity(&f.bob_trust, f.bob_user, f.bob_device).unwrap();
        let peer_identity =
            expected_identity(&f.alice_trust, f.alice_user, f.alice_device).unwrap();
        let self_digest = snapshot_trust_state_digest(
            &f.bob_trust,
            b"vault-chat/e2ee/pair-state/v1/self-trust-state",
        )
        .unwrap();
        let peer_digest = snapshot_trust_state_digest(
            &f.alice_trust,
            b"vault-chat/e2ee/pair-state/v1/peer-trust-state",
        )
        .unwrap();
        let self_fingerprint = snapshot_public_key_fingerprint(&self_identity.public_key);
        let peer_fingerprint = snapshot_public_key_fingerprint(&peer_identity.public_key);

        let mut expected = Vec::with_capacity(323);
        expected.extend_from_slice(b"vault-chat/e2ee/pair-state/v1");
        expected.push(1);
        expected.push(1);
        expected.extend_from_slice(&1u32.to_be_bytes());
        expected.extend_from_slice(&f.scope);
        expected.extend_from_slice(&f.bob_user);
        expected.extend_from_slice(&f.bob_device);
        expected.extend_from_slice(&f.alice_user);
        expected.extend_from_slice(&f.alice_device);
        expected.extend_from_slice(&f.room_id);
        expected.extend_from_slice(&f.group_id);
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&self_digest);
        expected.extend_from_slice(&peer_digest);
        expected.extend_from_slice(&self_fingerprint);
        expected.extend_from_slice(&peer_fingerprint);
        expected.extend_from_slice(&epoch.to_be_bytes());
        expected.extend_from_slice(&generation.to_be_bytes());

        assert_eq!(aad.len(), 323);
        assert!(aad.len() <= super::pair_state_seal::MAX_SEALED_AAD_SIZE);
        assert_eq!(aad, expected);
        assert_eq!(&aad[..29], b"vault-chat/e2ee/pair-state/v1".as_slice());
        assert_eq!(&aad[29..31], &[1u8, 1u8][..]);
        assert_eq!(&aad[31..35], &1u32.to_be_bytes()[..]);
        assert_eq!(&aad[35..67], &f.scope[..]);
        assert_eq!(&aad[67..83], &f.bob_user[..]);
        assert_eq!(&aad[83..99], &f.bob_device[..]);
        assert_eq!(&aad[99..115], &f.alice_user[..]);
        assert_eq!(&aad[115..131], &f.alice_device[..]);
        assert_eq!(&aad[131..147], &f.room_id[..]);
        assert_eq!(&aad[147..163], &f.group_id[..]);
        assert_eq!(&aad[163..171], &1u64.to_be_bytes()[..]);
        assert_eq!(&aad[171..179], &1u64.to_be_bytes()[..]);
        assert_eq!(&aad[179..211], &self_digest[..]);
        assert_eq!(&aad[211..243], &peer_digest[..]);
        assert_eq!(&aad[243..275], &self_fingerprint[..]);
        assert_eq!(&aad[275..307], &peer_fingerprint[..]);
        assert_eq!(&aad[307..315], &epoch.to_be_bytes()[..]);
        assert_eq!(&aad[315..323], &generation.to_be_bytes()[..]);

        let record = super::pair_state_seal::seal(plaintext, &key, &aad).unwrap();
        assert_eq!(
            super::pair_state_seal::open(&record, &key, &aad)
                .unwrap()
                .as_slice(),
            plaintext
        );

        let stage0_scope = snapshot_scope_from_fixture(&f, epoch, generation);
        let stage0_aad = snapshot_aad(&stage0_scope).unwrap();
        assert_ne!(stage0_aad, aad);
        assert!(super::pair_state_seal::open(&record, &key, &stage0_aad).is_err());
        let stage0_record = super::pair_state_seal::seal(plaintext, &key, &stage0_aad).unwrap();
        assert!(super::pair_state_seal::open(&stage0_record, &key, &aad).is_err());

        let max_epoch_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            u64::MAX,
            i64::MAX as u64,
        )
        .unwrap();
        let max_epoch_aad = max_epoch_scope.aad().unwrap();
        assert_eq!(max_epoch_aad.len(), 323);
        assert_eq!(&max_epoch_aad[307..315], &u64::MAX.to_be_bytes()[..]);
        assert_eq!(
            &max_epoch_aad[315..323],
            &(i64::MAX as u64).to_be_bytes()[..]
        );
        let max_epoch_record =
            super::pair_state_seal::seal(plaintext, &key, &max_epoch_aad).unwrap();
        assert_eq!(
            super::pair_state_seal::open(&max_epoch_record, &key, &max_epoch_aad)
                .unwrap()
                .as_slice(),
            plaintext
        );

        let zero_epoch_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            0,
            i64::MAX as u64,
        )
        .unwrap();
        let zero_epoch_aad = zero_epoch_scope.aad().unwrap();
        assert_eq!(&zero_epoch_aad[307..315], &0u64.to_be_bytes()[..]);
        assert_eq!(
            &zero_epoch_aad[315..323],
            &(i64::MAX as u64).to_be_bytes()[..]
        );
        let zero_epoch_record =
            super::pair_state_seal::seal(plaintext, &key, &zero_epoch_aad).unwrap();
        assert_eq!(
            super::pair_state_seal::open(&zero_epoch_record, &key, &zero_epoch_aad)
                .unwrap()
                .as_slice(),
            plaintext
        );

        let max_bob_trust = trust_acceptor(
            f.bob_user,
            u64::MAX,
            f.bob_trust.state().unwrap().entries.clone(),
            vec![],
        );
        let max_alice_trust = trust_acceptor(
            f.alice_user,
            u64::MAX,
            f.alice_trust.state().unwrap().entries.clone(),
            vec![],
        );
        assert!(max_bob_trust.to_state_json().is_ok());
        assert!(max_alice_trust.to_state_json().is_ok());
        let max_trust_scope = super::pair_state_scope::PairStateScope::derive(
            &max_bob_trust,
            &max_alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let max_trust_aad = max_trust_scope.aad().unwrap();
        assert_eq!(&max_trust_aad[163..171], &u64::MAX.to_be_bytes()[..]);
        assert_eq!(&max_trust_aad[171..179], &u64::MAX.to_be_bytes()[..]);
        let max_trust_record =
            super::pair_state_seal::seal(plaintext, &key, &max_trust_aad).unwrap();
        assert_eq!(
            super::pair_state_seal::open(&max_trust_record, &key, &max_trust_aad)
                .unwrap()
                .as_slice(),
            plaintext
        );
    }

    #[test]
    fn proposed_pair_state_scope_rejects_changed_trust_and_wrong_context() {
        let f = fixture();
        let epoch = 7;
        let generation = 19;
        let key = fresh_snapshot_key();
        let plaintext = b"proposed pair state context plaintext";
        let scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let aad = scope.aad().unwrap();
        let record = super::pair_state_seal::seal(plaintext, &key, &aad).unwrap();
        assert_eq!(
            super::pair_state_seal::open(&record, &key, &aad)
                .unwrap()
                .as_slice(),
            plaintext
        );

        let mut entries = f.bob_trust.state().unwrap().entries.clone();
        entries.push(device_entry([0x71; 16], &signing_key(0x71), false));
        let changed_entries = trust_acceptor(f.bob_user, 1, entries, vec![]);
        let changed_entries_scope = super::pair_state_scope::PairStateScope::derive(
            &changed_entries,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let changed_entries_aad = changed_entries_scope.aad().unwrap();
        assert_eq!(&changed_entries_aad[163..171], &aad[163..171]);
        assert_eq!(&changed_entries_aad[171..179], &aad[171..179]);
        assert_eq!(&changed_entries_aad[243..275], &aad[243..275]);
        assert_ne!(&changed_entries_aad[179..211], &aad[179..211]);
        assert_eq!(&changed_entries_aad[211..243], &aad[211..243]);
        assert!(super::pair_state_seal::open(&record, &key, &changed_entries_aad).is_err());

        let changed_tombstone = trust_acceptor(
            f.alice_user,
            1,
            f.alice_trust.state().unwrap().entries.clone(),
            vec![ChallengeTombstone {
                challenge: [0x73; 32],
                expires_at: 4_000_000_000,
            }],
        );
        let tombstone_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &changed_tombstone,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let tombstone_aad = tombstone_scope.aad().unwrap();
        assert_eq!(&tombstone_aad[163..171], &aad[163..171]);
        assert_eq!(&tombstone_aad[171..179], &aad[171..179]);
        assert_eq!(&tombstone_aad[179..211], &aad[179..211]);
        assert_ne!(&tombstone_aad[211..243], &aad[211..243]);
        assert_eq!(&tombstone_aad[275..307], &aad[275..307]);
        assert!(super::pair_state_seal::open(&record, &key, &tombstone_aad).is_err());

        let replaced_peer = trust_for(f.alice_user, f.alice_device, &signing_key(0x75));
        let replaced_peer_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &replaced_peer,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        assert!(
            super::pair_state_seal::open(&record, &key, &replaced_peer_scope.aad().unwrap())
                .is_err()
        );

        let wrong_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            [0x72; 32],
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let wrong_room = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            [0x42; 16],
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let wrong_group = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            [0x34; 16],
            epoch,
            generation,
        )
        .unwrap();
        let wrong_epoch = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch + 1,
            generation,
        )
        .unwrap();
        let wrong_generation = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation + 1,
        )
        .unwrap();
        let wrong_aads = [
            ("scope", wrong_scope.aad().unwrap()),
            ("room", wrong_room.aad().unwrap()),
            ("group", wrong_group.aad().unwrap()),
            ("epoch", wrong_epoch.aad().unwrap()),
            ("generation", wrong_generation.aad().unwrap()),
        ];
        for (name, wrong_aad) in wrong_aads {
            assert_ne!(wrong_aad, aad, "unchanged {name}");
            assert!(
                super::pair_state_seal::open(&record, &key, &wrong_aad).is_err(),
                "accepted wrong {name}"
            );
        }
    }

    #[test]
    fn proposed_pair_state_scope_rejects_invalid_peer_identity_and_generation() {
        let f = fixture();
        let epoch = 7;
        let generation = 19;

        let wrong_peer_user = trust_acceptor(
            [0x31; 16],
            1,
            vec![device_entry(f.alice_device, &f.alice_signer.key, false)],
            vec![],
        );
        let revoked_peer = trust_acceptor(
            f.alice_user,
            1,
            vec![device_entry(f.alice_device, &f.alice_signer.key, true)],
            vec![],
        );
        let unknown_peer = trust_for(f.alice_user, [0x74; 16], &signing_key(0x74));
        let same_key_peer = trust_acceptor(
            f.alice_user,
            1,
            vec![device_entry(f.alice_device, &f.bob_signer.key, false)],
            vec![],
        );

        for (name, peer_trust) in [
            ("wrong peer user", &wrong_peer_user),
            ("revoked peer", &revoked_peer),
            ("unknown peer", &unknown_peer),
            ("same peer key", &same_key_peer),
        ] {
            assert!(
                super::pair_state_scope::PairStateScope::derive(
                    &f.bob_trust,
                    peer_trust,
                    f.scope,
                    f.bob_user,
                    f.bob_device,
                    f.alice_user,
                    f.alice_device,
                    f.room_id,
                    f.group_id,
                    epoch,
                    generation,
                )
                .is_err(),
                "accepted {name}"
            );
        }

        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &f.bob_trust,
                &f.alice_trust,
                [0u8; 32],
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                f.room_id,
                f.group_id,
                epoch,
                generation,
            )
            .is_err()
        );
        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                [0u8; 16],
                f.group_id,
                epoch,
                generation,
            )
            .is_err()
        );
        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                f.room_id,
                [0u8; 16],
                epoch,
                generation,
            )
            .is_err()
        );

        for (name, self_user, self_device, peer_user, peer_device) in [
            (
                "nil self user",
                [0u8; 16],
                f.bob_device,
                f.alice_user,
                f.alice_device,
            ),
            (
                "nil self device",
                f.bob_user,
                [0u8; 16],
                f.alice_user,
                f.alice_device,
            ),
            (
                "nil peer user",
                f.bob_user,
                f.bob_device,
                [0u8; 16],
                f.alice_device,
            ),
            (
                "nil peer device",
                f.bob_user,
                f.bob_device,
                f.alice_user,
                [0u8; 16],
            ),
            (
                "same user",
                f.bob_user,
                f.bob_device,
                f.bob_user,
                f.alice_device,
            ),
            (
                "same device",
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.bob_device,
            ),
        ] {
            assert!(
                super::pair_state_scope::PairStateScope::derive(
                    &f.bob_trust,
                    &f.alice_trust,
                    f.scope,
                    self_user,
                    self_device,
                    peer_user,
                    peer_device,
                    f.room_id,
                    f.group_id,
                    epoch,
                    generation,
                )
                .is_err(),
                "accepted {name}"
            );
        }

        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                f.room_id,
                f.group_id,
                epoch,
                0,
            )
            .is_err()
        );
        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                f.room_id,
                f.group_id,
                epoch,
                (i64::MAX as u64) + 1,
            )
            .is_err()
        );
        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                f.room_id,
                f.group_id,
                epoch,
                u64::MAX,
            )
            .is_err()
        );
    }

    const MAX_SYNTHETIC_OUTBOX_ROWS: usize = 2;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SyntheticCommittedPair {
        generation: u64,
        record: Vec<u8>,
        outbox: BTreeMap<[u8; 16], Vec<u8>>,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum SyntheticCommitError {
        InvalidMessageId,
        InvalidEnvelope,
        InvalidRecord,
        GenerationNotNext,
        StaleGeneration,
        StaleRecord,
        DuplicateMessageId,
        OutboxFull,
        SimulatedFailure,
    }

    // Test-only in-process model of the native crypto/outbox contract: a
    // generation CAS against the exact previous opaque sealed record plus
    // bounded exact-envelope rows. It is not persistence, locking, or crash
    // durability, and the generation remains a caller-supplied synthetic input.
    #[allow(clippy::too_many_arguments)]
    fn synthetic_commit_pair_state(
        committed: &mut SyntheticCommittedPair,
        expected_generation: u64,
        expected_record: &[u8],
        next_generation: u64,
        next_record: Vec<u8>,
        client_message_id: [u8; 16],
        envelope: Vec<u8>,
        simulate_failure_before_mutation: bool,
    ) -> Result<Vec<u8>, SyntheticCommitError> {
        if client_message_id == [0u8; 16] {
            return Err(SyntheticCommitError::InvalidMessageId);
        }
        if envelope.is_empty() || envelope.len() > MAX_ENVELOPE_SIZE {
            return Err(SyntheticCommitError::InvalidEnvelope);
        }
        if next_record.is_empty() || next_record.len() > MAX_SNAPSHOT_RECORD_SIZE {
            return Err(SyntheticCommitError::InvalidRecord);
        }
        let expected_next = expected_generation
            .checked_add(1)
            .ok_or(SyntheticCommitError::GenerationNotNext)?;
        if expected_generation == 0 || next_generation != expected_next {
            return Err(SyntheticCommitError::GenerationNotNext);
        }
        if committed.generation != expected_generation {
            return Err(SyntheticCommitError::StaleGeneration);
        }
        if committed.record.as_slice() != expected_record {
            return Err(SyntheticCommitError::StaleRecord);
        }
        if committed.outbox.contains_key(&client_message_id) {
            return Err(SyntheticCommitError::DuplicateMessageId);
        }
        if committed.outbox.len() >= MAX_SYNTHETIC_OUTBOX_ROWS {
            return Err(SyntheticCommitError::OutboxFull);
        }
        if simulate_failure_before_mutation {
            return Err(SyntheticCommitError::SimulatedFailure);
        }
        committed.generation = next_generation;
        committed.record = next_record;
        committed.outbox.insert(client_message_id, envelope);
        Ok(committed.outbox[&client_message_id].clone())
    }

    #[test]
    fn stage0_sender_ratchet_outbox_candidate_commit_is_atomic_and_bounded() {
        let f = fixture();
        let (mut alice, bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        assert_eq!(bob.group.epoch().as_u64(), epoch);

        let record_key = fresh_snapshot_key();
        let initial_generation = 1u64;
        let bob_snapshot = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        let initial_record = seal_snapshot(
            &bob_snapshot,
            record_key,
            &snapshot_scope_from_fixture(&f, epoch, initial_generation),
        )
        .unwrap();
        drop(bob);

        let restore = |record: &[u8], generation: u64| {
            restore_room_bound_pair_session(
                record,
                record_key,
                f.scope,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                f.group_id,
                f.room_id,
                epoch,
                generation,
            )
        };
        let seal_at = |session: &TrustedPairSession, generation: u64| {
            let snapshot = bounded_storage_snapshot(&session.provider.storage().values)?;
            seal_snapshot(
                &snapshot,
                record_key,
                &snapshot_scope_from_fixture(&f, epoch, generation),
            )
        };

        let mut committed = SyntheticCommittedPair {
            generation: initial_generation,
            record: initial_record,
            outbox: BTreeMap::new(),
        };
        let first_id = [0xe1; 16];
        let first_plaintext = b"first committed ratchet message";
        let second_id = [0xe2; 16];
        let second_plaintext = b"second committed ratchet message";
        let third_id = [0xe3; 16];

        // Isolated candidate work uses the real MLS sender ratchet and external
        // fixture signer, then seals at the next generation. A simulated commit
        // failure discards the candidate without exposing bytes.
        let initial_state = committed.clone();
        let mut failed_candidate =
            restore(&initial_state.record, initial_state.generation).unwrap();
        let failed_envelope = failed_candidate
            .create_message_envelope(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                first_id,
                b"failed commit plaintext must be discarded",
            )
            .unwrap();
        let failed_record = seal_at(&failed_candidate, initial_generation + 1).unwrap();
        assert_ne!(failed_record, initial_state.record);
        assert_eq!(
            synthetic_commit_pair_state(
                &mut committed,
                initial_generation,
                &initial_state.record,
                initial_generation + 1,
                failed_record,
                first_id,
                failed_envelope,
                true,
            ),
            Err(SyntheticCommitError::SimulatedFailure)
        );
        assert_eq!(committed, initial_state);
        assert!(committed.outbox.is_empty());
        drop(failed_candidate);

        for bad_next in [initial_generation, initial_generation + 2] {
            assert_eq!(
                synthetic_commit_pair_state(
                    &mut committed,
                    initial_generation,
                    &initial_state.record,
                    bad_next,
                    vec![0x5a; 32],
                    first_id,
                    vec![0x6b; 32],
                    false,
                ),
                Err(SyntheticCommitError::GenerationNotNext)
            );
            assert_eq!(committed, initial_state);
        }

        // Fresh restore of the old snapshot processes the real send again; the
        // failed ciphertext was never stored or emitted.
        let mut first_candidate = restore(&initial_state.record, initial_generation).unwrap();
        let first_envelope = first_candidate
            .create_message_envelope(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                first_id,
                first_plaintext,
            )
            .unwrap();
        let first_record = seal_at(&first_candidate, initial_generation + 1).unwrap();
        let stored_first = synthetic_commit_pair_state(
            &mut committed,
            initial_generation,
            &initial_state.record,
            initial_generation + 1,
            first_record.clone(),
            first_id,
            first_envelope.clone(),
            false,
        )
        .unwrap();
        assert_eq!(stored_first, first_envelope);
        assert_eq!(committed.generation, initial_generation + 1);
        assert_eq!(committed.record, first_record);
        assert_eq!(committed.outbox.len(), 1);
        assert_eq!(committed.outbox.get(&first_id), Some(&stored_first));
        drop(first_candidate);
        drop(first_envelope);

        // Lost response/restart retry reads the exact committed bytes without a
        // signer or another MLS encryption; Alice decrypts once, replay rejects.
        let retried_first = committed.outbox.get(&first_id).cloned().unwrap();
        assert_eq!(retried_first, stored_first);
        assert_eq!(
            alice
                .decrypt_message_envelope(&f.alice_trust, &f.bob_trust, first_id, &retried_first)
                .unwrap(),
            first_plaintext
        );
        assert!(
            alice
                .decrypt_message_envelope(&f.alice_trust, &f.bob_trust, first_id, &retried_first)
                .is_err()
        );

        // Duplicate IDs reject before mutation and never replace the stored
        // exact envelope bytes.
        let duplicate_baseline = committed.clone();
        assert_eq!(
            synthetic_commit_pair_state(
                &mut committed,
                duplicate_baseline.generation,
                &duplicate_baseline.record,
                duplicate_baseline.generation + 1,
                vec![0x5a; 32],
                first_id,
                vec![0x6b; 64],
                false,
            ),
            Err(SyntheticCommitError::DuplicateMessageId)
        );
        assert_eq!(committed, duplicate_baseline);
        assert_eq!(committed.outbox.get(&first_id), Some(&stored_first));

        // Restore the newly committed snapshot and commit the next client ID.
        let mut second_candidate = restore(&committed.record, committed.generation).unwrap();
        let second_envelope = second_candidate
            .create_message_envelope(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                second_id,
                second_plaintext,
            )
            .unwrap();
        let second_record = seal_at(&second_candidate, committed.generation + 1).unwrap();
        let previous_generation = committed.generation;
        let previous_record = committed.record.clone();
        let stored_second = synthetic_commit_pair_state(
            &mut committed,
            previous_generation,
            &previous_record,
            previous_generation + 1,
            second_record.clone(),
            second_id,
            second_envelope.clone(),
            false,
        )
        .unwrap();
        assert_eq!(stored_second, second_envelope);
        assert_eq!(committed.generation, previous_generation + 1);
        assert_eq!(committed.record, second_record);
        assert_eq!(committed.outbox.len(), MAX_SYNTHETIC_OUTBOX_ROWS);
        drop(second_candidate);
        assert_eq!(
            alice
                .decrypt_message_envelope(&f.alice_trust, &f.bob_trust, second_id, &stored_second)
                .unwrap(),
            second_plaintext
        );

        // A stale competing writer using the previous generation/record fails
        // CAS, and generation and record are checked independently.
        let stale_baseline = committed.clone();
        assert_eq!(
            synthetic_commit_pair_state(
                &mut committed,
                stale_baseline.generation,
                &previous_record,
                stale_baseline.generation + 1,
                vec![0x5a; 32],
                third_id,
                vec![0x6b; 64],
                false,
            ),
            Err(SyntheticCommitError::StaleRecord)
        );
        assert_eq!(committed, stale_baseline);
        assert_eq!(
            synthetic_commit_pair_state(
                &mut committed,
                previous_generation,
                &stale_baseline.record,
                previous_generation + 1,
                vec![0x5a; 32],
                third_id,
                vec![0x6b; 64],
                false,
            ),
            Err(SyntheticCommitError::StaleGeneration)
        );
        assert_eq!(committed, stale_baseline);
        assert_eq!(
            synthetic_commit_pair_state(
                &mut committed,
                previous_generation,
                &previous_record,
                previous_generation + 1,
                vec![0x5a; 32],
                third_id,
                vec![0x6b; 64],
                false,
            ),
            Err(SyntheticCommitError::StaleGeneration)
        );
        assert_eq!(committed, stale_baseline);

        // Bounded rows reject a new ID without mutating committed state.
        let bound_baseline = committed.clone();
        assert_eq!(
            synthetic_commit_pair_state(
                &mut committed,
                bound_baseline.generation,
                &bound_baseline.record,
                bound_baseline.generation + 1,
                vec![0x5a; 32],
                third_id,
                vec![0x6b; 64],
                false,
            ),
            Err(SyntheticCommitError::OutboxFull)
        );
        assert_eq!(committed, bound_baseline);
    }

    #[test]
    fn synthetic_outbox_commit_rejects_malformed_and_overflow_without_mutation() {
        let mut state = SyntheticCommittedPair {
            generation: 1,
            record: vec![1],
            outbox: BTreeMap::new(),
        };
        let prior = state.clone();
        let id = [1; 16];
        for (next_record, envelope, message_id, expected_err) in [
            (
                vec![2],
                vec![3],
                [0; 16],
                SyntheticCommitError::InvalidMessageId,
            ),
            (vec![2], vec![], id, SyntheticCommitError::InvalidEnvelope),
            (
                vec![2],
                vec![3; MAX_ENVELOPE_SIZE + 1],
                id,
                SyntheticCommitError::InvalidEnvelope,
            ),
            (vec![], vec![3], id, SyntheticCommitError::InvalidRecord),
            (
                vec![2; MAX_SNAPSHOT_RECORD_SIZE + 1],
                vec![3],
                id,
                SyntheticCommitError::InvalidRecord,
            ),
        ] {
            assert_eq!(
                synthetic_commit_pair_state(
                    &mut state,
                    1,
                    &prior.record,
                    2,
                    next_record,
                    message_id,
                    envelope,
                    false
                ),
                Err(expected_err)
            );
            assert_eq!(state, prior);
        }
        state.generation = u64::MAX;
        let prior = state.clone();
        assert_eq!(
            synthetic_commit_pair_state(
                &mut state,
                u64::MAX,
                &prior.record,
                0,
                vec![2],
                id,
                vec![3],
                false
            ),
            Err(SyntheticCommitError::GenerationNotNext)
        );
        assert_eq!(state, prior);
        // Retry callers receive owned copies; changing a returned copy cannot
        // replace the canonical committed outbox bytes.
        state.generation = 1;
        let mut released =
            synthetic_commit_pair_state(&mut state, 1, &[1], 2, vec![2], id, vec![3], false)
                .unwrap();
        released[0] = 9;
        assert_eq!(state.outbox.get(&id).map(Vec::as_slice), Some(&[3][..]));
    }

    #[test]
    fn seal_current_pair_state_authenticates_bound_snapshot_and_rejects_wrong_context() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = bob.group.epoch().as_u64();
        assert_eq!(alice.group.epoch().as_u64(), epoch);

        let before_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0xb1; 16]);
        let before_plaintext = b"genuine pre-seal room-bound message";
        let before_message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &before_aad,
                before_plaintext,
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &before_aad, &before_message)
                .unwrap(),
            before_plaintext
        );

        let snapshot = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        assert!(!snapshot.is_empty());
        let generation = 7u64;
        let record_key = fresh_snapshot_key();
        assert_ne!(record_key, f.storage_key);
        let expected_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let aad = expected_scope.aad().unwrap();

        // Synthetic in-memory round-trip only: this helper performs no
        // persistence or durable generation commit.
        let record = super::pair_state_snapshot::seal_current_pair_state(
            &bob,
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            generation,
            &record_key,
        )
        .unwrap();
        assert!(record.len() <= MAX_SNAPSHOT_RECORD_SIZE);
        let after_seal = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        assert!(snapshots_equal(&snapshot, &after_seal));

        let opened = super::pair_state_seal::open(&record, &record_key, &aad).unwrap();
        let decoded = decode_bounded_snapshot_map(&opened[..]).unwrap();
        assert!(snapshots_equal(&snapshot, &decoded));

        let repeated = super::pair_state_snapshot::seal_current_pair_state(
            &bob,
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            generation,
            &record_key,
        )
        .unwrap();
        assert_ne!(
            &record[1..1 + SNAPSHOT_NONCE_LEN],
            &repeated[1..1 + SNAPSHOT_NONCE_LEN]
        );
        assert_ne!(record, repeated);
        let repeated_opened = super::pair_state_seal::open(&repeated, &record_key, &aad).unwrap();
        assert!(snapshots_equal(
            &snapshot,
            &decode_bounded_snapshot_map(&repeated_opened[..]).unwrap()
        ));
        let after_repeated = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        assert!(snapshots_equal(&snapshot, &after_repeated));

        let mut wrong_key = record_key;
        wrong_key[0] ^= 1;
        assert!(super::pair_state_seal::open(&record, &wrong_key, &aad).is_err());

        let wrong_scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            [0x72; 32],
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let wrong_room = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            [0x42; 16],
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let wrong_group = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            [0x34; 16],
            epoch,
            generation,
        )
        .unwrap();
        let wrong_epoch = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch + 1,
            generation,
        )
        .unwrap();
        let wrong_generation = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation + 1,
        )
        .unwrap();
        for (name, wrong_aad) in [
            ("scope", wrong_scope.aad().unwrap()),
            ("room", wrong_room.aad().unwrap()),
            ("group", wrong_group.aad().unwrap()),
            ("epoch", wrong_epoch.aad().unwrap()),
            ("generation", wrong_generation.aad().unwrap()),
        ] {
            assert_ne!(wrong_aad, aad, "unchanged {name}");
            assert!(
                super::pair_state_seal::open(&record, &record_key, &wrong_aad).is_err(),
                "accepted wrong {name}"
            );
        }

        let after_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0xb2; 16]);
        let after_plaintext = b"genuine post-seal room-bound message";
        let after_message = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &after_aad,
                after_plaintext,
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &after_aad, &after_message)
                .unwrap(),
            after_plaintext
        );

        let reply_aad = canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0xb3; 16]);
        let reply_plaintext = b"genuine post-seal room-bound reply";
        let reply = bob
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                &reply_aad,
                reply_plaintext,
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, &reply_aad, &reply)
                .unwrap(),
            reply_plaintext
        );
    }

    #[test]
    fn seal_current_pair_state_rejects_legacy_changed_trust_and_invalid_inputs_without_mutation() {
        let f = fixture();
        let (_alice, bob) = connect_room_bound(&f);
        let generation = 7u64;
        let record_key = fresh_snapshot_key();
        assert_ne!(record_key, f.storage_key);
        let baseline = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        assert!(!baseline.is_empty());

        let legacy = fixture();
        let (_legacy_alice, legacy_bob) = connect(&legacy);
        assert_eq!(legacy_bob.room_id, None);
        let legacy_baseline =
            bounded_storage_snapshot(&legacy_bob.provider.storage().values).unwrap();
        assert!(
            super::pair_state_snapshot::seal_current_pair_state(
                &legacy_bob,
                &legacy.bob_trust,
                &legacy.alice_trust,
                legacy.scope,
                generation,
                &record_key,
            )
            .is_err()
        );
        let legacy_after = bounded_storage_snapshot(&legacy_bob.provider.storage().values).unwrap();
        assert!(snapshots_equal(&legacy_baseline, &legacy_after));

        // Reuse valid current trust snapshots that differ only by accepted
        // state mutations: an unrelated device entry or a challenge tombstone.
        let mut entries = f.bob_trust.state().unwrap().entries.clone();
        entries.push(device_entry([0x71; 16], &signing_key(0x71), false));
        let changed_entries = trust_acceptor(f.bob_user, 1, entries, vec![]);
        let changed_tombstone = trust_acceptor(
            f.alice_user,
            1,
            f.alice_trust.state().unwrap().entries.clone(),
            vec![ChallengeTombstone {
                challenge: [0x73; 32],
                expires_at: 4_000_000_000,
            }],
        );

        let assert_unchanged = |name: &str| {
            let after = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
            assert!(
                snapshots_equal(&baseline, &after),
                "mutated provider on {name}"
            );
        };
        let invalid_cases = [
            (
                "zero scope",
                &bob,
                &f.bob_trust,
                &f.alice_trust,
                [0u8; 32],
                generation,
            ),
            (
                "zero generation",
                &bob,
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                0,
            ),
            (
                "overflow generation",
                &bob,
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                (i64::MAX as u64) + 1,
            ),
            (
                "u64 max generation",
                &bob,
                &f.bob_trust,
                &f.alice_trust,
                f.scope,
                u64::MAX,
            ),
            (
                "changed self trust",
                &bob,
                &changed_entries,
                &f.alice_trust,
                f.scope,
                generation,
            ),
            (
                "changed peer trust",
                &bob,
                &f.bob_trust,
                &changed_tombstone,
                f.scope,
                generation,
            ),
        ];
        for (name, session, self_trust, peer_trust, scope, generation) in invalid_cases {
            assert!(
                super::pair_state_snapshot::seal_current_pair_state(
                    session,
                    self_trust,
                    peer_trust,
                    scope,
                    generation,
                    &record_key,
                )
                .is_err(),
                "sealed invalid case: {name}"
            );
            assert_unchanged(name);
        }
        assert!(bob.provider.storage().values.try_write().is_ok());
    }

    #[test]
    fn native_pair_state_seal_and_restore_preserves_state_and_rejects_replay() {
        let f = fixture();
        let (mut alice, mut bob) = connect_room_bound(&f);
        let epoch = bob.group.epoch().as_u64();
        assert_eq!(alice.group.epoch().as_u64(), epoch);
        let generation = 23u64;
        let record_key = fresh_snapshot_key();
        assert_ne!(record_key, f.storage_key);

        let consumed_aad = canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x81; 16]);
        let consumed_plaintext = b"consumed before native pair state seal";
        let consumed = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &consumed_aad,
                consumed_plaintext,
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message(&f.bob_trust, &f.alice_trust, &consumed_aad, &consumed)
                .unwrap(),
            consumed_plaintext
        );

        let record = super::pair_state_snapshot::seal_current_pair_state(
            &bob,
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            generation,
            &record_key,
        )
        .unwrap();
        assert!(record.len() <= MAX_SNAPSHOT_RECORD_SIZE);
        drop(bob);

        let mut restored = super::pair_state_snapshot::restore_current_pair_state(
            &record,
            &record_key,
            f.scope,
            &f.bob_trust,
            f.bob_user,
            f.bob_device,
            &f.alice_trust,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        let expected_self = expected_identity(&f.bob_trust, f.bob_user, f.bob_device).unwrap();
        let expected_peer =
            expected_identity(&f.alice_trust, f.alice_user, f.alice_device).unwrap();
        assert_eq!(restored.self_user_id, f.bob_user);
        assert_eq!(restored.self_device_id, f.bob_device);
        assert_eq!(restored.peer_user_id, f.alice_user);
        assert_eq!(restored.peer_device_id, f.alice_device);
        assert_eq!(restored.self_public_key, expected_self.public_key);
        assert_eq!(restored.peer_public_key, expected_peer.public_key);
        assert_eq!(restored.self_credential, expected_self.credential);
        assert_eq!(restored.peer_credential, expected_peer.credential);
        assert_eq!(restored.room_id, Some(f.room_id));
        assert_eq!(restored.group_id, f.group_id);
        assert_eq!(restored.group.epoch().as_u64(), epoch);
        assert_eq!(
            restored
                .bound_context(&f.bob_trust, &f.alice_trust)
                .unwrap(),
            (f.room_id, f.group_id, epoch, f.bob_device)
        );
        assert_eq!(restored.require_trust(&f.bob_trust, &f.alice_trust), Ok(()));

        assert_eq!(
            restored.decrypt_message(&f.bob_trust, &f.alice_trust, &consumed_aad, &consumed),
            Err(TrustedPairError::Rejected)
        );

        let from_alice_aad =
            canonical_aad(f.room_id, f.group_id, epoch, f.alice_device, [0x82; 16]);
        let from_alice_plaintext = b"post-restore native message from alice";
        let from_alice = alice
            .create_message(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                &from_alice_aad,
                from_alice_plaintext,
            )
            .unwrap();
        assert_eq!(
            restored
                .decrypt_message(&f.bob_trust, &f.alice_trust, &from_alice_aad, &from_alice)
                .unwrap(),
            from_alice_plaintext
        );
        assert!(
            restored
                .decrypt_message(&f.bob_trust, &f.alice_trust, &from_alice_aad, &from_alice)
                .is_err()
        );

        let from_bob_aad = canonical_aad(f.room_id, f.group_id, epoch, f.bob_device, [0x83; 16]);
        let from_bob_plaintext = b"post-restore native reply from bob";
        let from_bob = restored
            .create_message(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                &from_bob_aad,
                from_bob_plaintext,
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message(&f.alice_trust, &f.bob_trust, &from_bob_aad, &from_bob)
                .unwrap(),
            from_bob_plaintext
        );
    }

    #[test]
    fn native_pair_state_restore_rejects_context_tamper_trust_and_authenticated_bad_maps() {
        let f = fixture();
        let (alice, bob) = connect_room_bound(&f);
        let epoch = bob.group.epoch().as_u64();
        assert_eq!(alice.group.epoch().as_u64(), epoch);
        let generation = 29u64;
        let record_key = fresh_snapshot_key();
        let base_map = bounded_storage_snapshot(&bob.provider.storage().values).unwrap();
        let record = super::pair_state_snapshot::seal_current_pair_state(
            &bob,
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            generation,
            &record_key,
        )
        .unwrap();

        let restore = |record: &[u8],
                       record_key: &[u8; 32],
                       self_trust: &TrustAcceptor,
                       peer_trust: &TrustAcceptor,
                       room_id: [u8; 16],
                       group_id: [u8; 16],
                       expected_epoch: u64,
                       expected_generation: u64| {
            super::pair_state_snapshot::restore_current_pair_state(
                record,
                record_key,
                f.scope,
                self_trust,
                f.bob_user,
                f.bob_device,
                peer_trust,
                f.alice_user,
                f.alice_device,
                room_id,
                group_id,
                expected_epoch,
                expected_generation,
            )
        };
        let restore_expected = |record: &[u8], record_key: &[u8; 32]| {
            restore(
                record,
                record_key,
                &f.bob_trust,
                &f.alice_trust,
                f.room_id,
                f.group_id,
                epoch,
                generation,
            )
        };
        assert!(restore_expected(&record, &record_key).is_ok());

        let mut wrong_key = record_key;
        wrong_key[0] ^= 1;
        assert!(restore_expected(&record, &wrong_key).is_err());
        for offset in [0, 1, SNAPSHOT_HEADER_LEN, record.len() - 1] {
            let mut tampered = record.clone();
            tampered[offset] ^= 1;
            assert!(restore_expected(&tampered, &record_key).is_err());
        }

        let context_cases = [
            ("room", [0x42; 16], f.group_id, epoch, generation),
            ("group", f.room_id, [0x34; 16], epoch, generation),
            ("epoch", f.room_id, f.group_id, epoch + 1, generation),
            ("generation", f.room_id, f.group_id, epoch, generation + 1),
            ("zero generation", f.room_id, f.group_id, epoch, 0),
            (
                "overflow generation",
                f.room_id,
                f.group_id,
                epoch,
                (i64::MAX as u64) + 1,
            ),
        ];
        for (name, room_id, group_id, expected_epoch, expected_generation) in context_cases {
            assert!(
                restore(
                    &record,
                    &record_key,
                    &f.bob_trust,
                    &f.alice_trust,
                    room_id,
                    group_id,
                    expected_epoch,
                    expected_generation,
                )
                .is_err(),
                "accepted wrong {name}"
            );
        }

        let mut entries = f.bob_trust.state().unwrap().entries.clone();
        entries.push(device_entry([0x71; 16], &signing_key(0x71), false));
        let changed_self = trust_acceptor(f.bob_user, 1, entries, vec![]);
        let changed_peer = trust_acceptor(
            f.alice_user,
            1,
            f.alice_trust.state().unwrap().entries.clone(),
            vec![ChallengeTombstone {
                challenge: [0x73; 32],
                expires_at: 4_000_000_000,
            }],
        );
        let revoked_self = trust_acceptor(
            f.bob_user,
            1,
            vec![device_entry(f.bob_device, &f.bob_signer.key, true)],
            vec![],
        );
        let revoked_peer = trust_acceptor(
            f.alice_user,
            1,
            vec![device_entry(f.alice_device, &f.alice_signer.key, true)],
            vec![],
        );
        let trust_cases = [
            (
                "same-version changed self trust",
                &changed_self,
                &f.alice_trust,
            ),
            (
                "same-version changed peer trust",
                &f.bob_trust,
                &changed_peer,
            ),
            (
                "same-version revoked self trust",
                &revoked_self,
                &f.alice_trust,
            ),
            (
                "same-version revoked peer trust",
                &f.bob_trust,
                &revoked_peer,
            ),
        ];
        for (name, self_trust, peer_trust) in trust_cases {
            assert!(
                restore(
                    &record,
                    &record_key,
                    self_trust,
                    peer_trust,
                    f.room_id,
                    f.group_id,
                    epoch,
                    generation,
                )
                .is_err(),
                "restore accepted {name}"
            );
            assert!(
                super::pair_state_snapshot::seal_current_pair_state(
                    &bob,
                    self_trust,
                    peer_trust,
                    f.scope,
                    generation,
                    &record_key,
                )
                .is_err(),
                "seal accepted {name}"
            );
        }

        let typed_aad = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap()
        .aad()
        .unwrap();
        let seal_plaintext = |plaintext: &[u8]| {
            let wrapping_key = Zeroizing::new(record_key);
            super::pair_state_seal::seal(plaintext, &wrapping_key, &typed_aad).unwrap()
        };
        let seal_map = |map: &BTreeMap<Vec<u8>, Vec<u8>>| {
            let encoded = encode_bounded_snapshot_map(map).unwrap();
            seal_plaintext(&encoded[..])
        };

        let wrong_member_map = bounded_storage_snapshot(&alice.provider.storage().values).unwrap();
        let wrong_member_record = seal_map(&wrong_member_map);
        assert!(restore_expected(&wrong_member_record, &record_key).is_err());

        let mut other = fixture();
        other.room_id = [0x76; 16];
        let (_, other_bob) = connect_room_bound(&other);
        assert_eq!(other_bob.group.epoch().as_u64(), epoch);
        let wrong_room_map =
            bounded_storage_snapshot(&other_bob.provider.storage().values).unwrap();
        let wrong_room_record = seal_map(&wrong_room_map);
        assert!(restore_expected(&wrong_room_record, &record_key).is_err());

        let base_len = base_map.len();
        let mut partial_map = base_map;
        partial_map.retain(|key, _| !key.starts_with(b"MessageSecrets"));
        assert!(partial_map.len() < base_len);
        let partial_record = seal_map(&partial_map);
        assert!(restore_expected(&partial_record, &record_key).is_err());

        let malformed_map = snapshot_map_with_count(2, &framed_entry(b"k", b"v"));
        let malformed_record = seal_plaintext(&malformed_map);
        assert!(restore_expected(&malformed_record, &record_key).is_err());
    }

    #[test]
    fn prepare_pair_send_candidate_commits_next_generation_and_restores_pair_directions() {
        let f = fixture();
        let (alice, mut bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        assert_eq!(bob.group.epoch().as_u64(), epoch);
        let record_key = fresh_snapshot_key();
        assert_ne!(record_key, f.storage_key);

        let record = super::pair_state_snapshot::seal_current_pair_state(
            &alice,
            &f.alice_trust,
            &f.bob_trust,
            f.scope,
            1,
            &record_key,
        )
        .unwrap();
        let old_record = record.clone();
        drop(alice);

        let first_id = [0xe1; 16];
        let first_plaintext = b"first native pair candidate";
        let first = super::pair_state_snapshot::prepare_pair_send_candidate(
            &f.alice_trust,
            &f.bob_trust,
            f.alice_user,
            f.alice_device,
            f.bob_user,
            f.bob_device,
            f.room_id,
            f.group_id,
            epoch,
            f.scope,
            &record,
            1,
            &record_key,
            &f.alice_signer,
            first_id,
            first_plaintext,
        )
        .unwrap();
        assert_eq!(record, old_record);
        assert_eq!(first.next_generation, 2);
        assert!(!first.envelope.is_empty());
        assert_ne!(first.next_sealed, old_record);

        let restore_alice = |record: &[u8], generation: u64| {
            super::pair_state_snapshot::restore_current_pair_state(
                record,
                &record_key,
                f.scope,
                &f.alice_trust,
                f.alice_user,
                f.alice_device,
                &f.bob_trust,
                f.bob_user,
                f.bob_device,
                f.room_id,
                f.group_id,
                epoch,
                generation,
            )
        };
        assert!(restore_alice(&old_record, 1).is_ok());
        assert!(restore_alice(&old_record, 2).is_err());
        assert!(restore_alice(&first.next_sealed, 2).is_ok());
        assert!(restore_alice(&first.next_sealed, 1).is_err());
        assert!(restore_alice(&first.next_sealed, 3).is_err());

        let mut committed = SyntheticCommittedPair {
            generation: 1,
            record: old_record.clone(),
            outbox: BTreeMap::new(),
        };
        let stored_first = synthetic_commit_pair_state(
            &mut committed,
            1,
            &old_record,
            first.next_generation,
            first.next_sealed.clone(),
            first_id,
            first.envelope.clone(),
            false,
        )
        .unwrap();
        assert_eq!(stored_first, first.envelope);
        assert_eq!(committed.generation, 2);
        assert_eq!(committed.record, first.next_sealed);
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, first_id, &stored_first,)
                .unwrap(),
            first_plaintext
        );
        assert!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, first_id, &stored_first,)
                .is_err()
        );

        let second_id = [0xe2; 16];
        let second_plaintext = b"second native pair candidate";
        let second = super::pair_state_snapshot::prepare_pair_send_candidate(
            &f.alice_trust,
            &f.bob_trust,
            f.alice_user,
            f.alice_device,
            f.bob_user,
            f.bob_device,
            f.room_id,
            f.group_id,
            epoch,
            f.scope,
            &first.next_sealed,
            2,
            &record_key,
            &f.alice_signer,
            second_id,
            second_plaintext,
        )
        .unwrap();
        assert_eq!(committed.record, first.next_sealed);
        assert_eq!(second.next_generation, 3);

        let stored_second = synthetic_commit_pair_state(
            &mut committed,
            2,
            &first.next_sealed,
            second.next_generation,
            second.next_sealed.clone(),
            second_id,
            second.envelope.clone(),
            false,
        )
        .unwrap();
        assert_eq!(stored_second, second.envelope);
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, second_id, &stored_second,)
                .unwrap(),
            second_plaintext
        );

        let mut restored_alice = restore_alice(&committed.record, committed.generation).unwrap();
        let reply_id = [0xe3; 16];
        let reply_plaintext = b"reply to restored alice";
        let reply = bob
            .create_message_envelope(
                &f.bob_trust,
                &f.alice_trust,
                &f.bob_signer,
                reply_id,
                reply_plaintext,
            )
            .unwrap();
        assert_eq!(
            restored_alice
                .decrypt_message_envelope(&f.alice_trust, &f.bob_trust, reply_id, &reply,)
                .unwrap(),
            reply_plaintext
        );
    }

    #[test]
    fn prepare_pair_send_candidate_preflights_inputs_and_rejects_wrong_signer_without_candidate() {
        let f = fixture();
        let (alice, _bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        let record_key = fresh_snapshot_key();
        let record = super::pair_state_snapshot::seal_current_pair_state(
            &alice,
            &f.alice_trust,
            &f.bob_trust,
            f.scope,
            1,
            &record_key,
        )
        .unwrap();
        let baseline = record.clone();
        drop(alice);

        let oversized = vec![0x55; MAX_PLAINTEXT_SIZE + 1];
        let mut tampered = record.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let wrong_trust = trust_for(f.alice_user, f.alice_device, &signing_key(0x63));

        macro_rules! prepare_candidate {
            ($record:expr, $generation:expr, $scope:expr, $self_trust:expr, $peer_trust:expr, $signer:expr, $id:expr, $plaintext:expr) => {
                super::pair_state_snapshot::prepare_pair_send_candidate(
                    $self_trust,
                    $peer_trust,
                    f.alice_user,
                    f.alice_device,
                    f.bob_user,
                    f.bob_device,
                    f.room_id,
                    f.group_id,
                    epoch,
                    $scope,
                    $record,
                    $generation,
                    &record_key,
                    $signer,
                    $id,
                    $plaintext,
                )
            };
        }
        macro_rules! reject_before_signing {
            ($name:expr, $record:expr, $generation:expr, $scope:expr, $self_trust:expr, $peer_trust:expr, $id:expr, $plaintext:expr) => {{
                let result = prepare_candidate!(
                    $record,
                    $generation,
                    $scope,
                    $self_trust,
                    $peer_trust,
                    &PanicSigner,
                    $id,
                    $plaintext
                );
                assert_eq!(result.err(), Some(()), "accepted {}", $name);
            }};
        }

        reject_before_signing!(
            "nil message id",
            &record,
            1,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0u8; 16],
            b"valid"
        );
        reject_before_signing!(
            "empty plaintext",
            &record,
            1,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            b""
        );
        reject_before_signing!(
            "oversize plaintext",
            &record,
            1,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            &oversized
        );
        reject_before_signing!(
            "zero generation",
            &record,
            0,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            b"valid"
        );
        reject_before_signing!(
            "i64 max generation",
            &record,
            i64::MAX as u64,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            b"valid"
        );
        reject_before_signing!(
            "u64 max generation",
            &record,
            u64::MAX,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            b"valid"
        );
        reject_before_signing!(
            "wrong scope",
            &record,
            1,
            [0x72; 32],
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            b"valid"
        );
        reject_before_signing!(
            "wrong trust",
            &record,
            1,
            f.scope,
            &wrong_trust,
            &f.bob_trust,
            [0x11; 16],
            b"valid"
        );
        reject_before_signing!(
            "wrong record",
            &tampered,
            1,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            [0x11; 16],
            b"valid"
        );
        assert_eq!(record, baseline);

        let message_id = [0x12; 16];
        let plaintext = b"wrong signer leaves old record usable";
        let wrong_signer = prepare_candidate!(
            &record,
            1,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            &f.bob_signer,
            message_id,
            plaintext
        );
        assert_eq!(wrong_signer.err(), Some(()));
        assert_eq!(record, baseline);

        let candidate = prepare_candidate!(
            &record,
            1,
            f.scope,
            &f.alice_trust,
            &f.bob_trust,
            &f.alice_signer,
            message_id,
            plaintext
        )
        .unwrap();
        assert_eq!(candidate.next_generation, 2);
        assert_eq!(record, baseline);
    }

    // Test-only proposed inbox framing checks: no product receive path,
    // persistence, locking, release or atomic pre-commit is performed or claimed.
    struct InboxContext {
        envelope: Vec<u8>,
        client_id: [u8; 16],
        wire_digest: [u8; 32],
        epoch: u64,
        scope: super::pair_state_scope::PairStateScope,
    }

    fn inbox_wire_sha256(bytes: &[u8]) -> [u8; 32] {
        let provider = OpenMlsRustCrypto::default();
        let digest = provider
            .crypto()
            .hash(CIPHERSUITE.hash_algorithm(), bytes)
            .unwrap();
        assert_eq!(digest.len(), 32);
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_slice());
        out
    }

    fn inbox_context(
        f: &Fixture,
        generation: u64,
        client_id: [u8; 16],
        text: &[u8],
    ) -> InboxContext {
        let (mut alice, mut bob) = connect_room_bound(f);
        let envelope = alice
            .create_message_envelope(
                &f.alice_trust,
                &f.bob_trust,
                &f.alice_signer,
                client_id,
                text,
            )
            .unwrap();
        assert_eq!(
            bob.decrypt_message_envelope(&f.bob_trust, &f.alice_trust, client_id, &envelope)
                .unwrap()
                .as_slice(),
            text
        );
        let epoch = bob.group.epoch().as_u64();
        let wire_digest = inbox_wire_sha256(&envelope);
        let scope = super::pair_state_scope::PairStateScope::derive(
            &f.bob_trust,
            &f.alice_trust,
            f.scope,
            f.bob_user,
            f.bob_device,
            f.alice_user,
            f.alice_device,
            f.room_id,
            f.group_id,
            epoch,
            generation,
        )
        .unwrap();
        InboxContext {
            envelope,
            client_id,
            wire_digest,
            epoch,
            scope,
        }
    }

    fn mutated_record(record: &[u8], mutate: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut bytes = record.to_vec();
        mutate(&mut bytes);
        bytes
    }

    #[test]
    fn proposed_pair_inbox_record_round_trips_exact_aad_header_nonce_and_bounds() {
        let f = fixture();
        let generation = 17u64;
        let client_id = [0xd1; 16];
        let envelope_plaintext = b"genuine alice canonical text envelope for proposed inbox";
        let ctx = inbox_context(&f, generation, client_id, envelope_plaintext);
        assert!(ctx.envelope.len() > ENVELOPE_HEADER_SIZE);
        assert!(ctx.envelope.len() <= MAX_ENVELOPE_SIZE);

        let inbox_key = fresh_snapshot_key();
        assert_ne!(inbox_key, f.storage_key);
        let wire_digest = ctx.wire_digest;
        assert_ne!(wire_digest, inbox_wire_sha256(envelope_plaintext));

        let aad = ctx.scope.inbox_aad(ctx.client_id, wire_digest).unwrap();
        let state_aad = ctx.scope.aad().unwrap();
        assert_eq!(aad.len(), 371);
        assert_eq!(state_aad.len(), 323);
        assert_eq!(&aad[..29], b"vault-chat/e2ee/pair-inbox/v1".as_slice());
        assert_eq!(
            &state_aad[..29],
            b"vault-chat/e2ee/pair-state/v1".as_slice()
        );
        assert_eq!(aad[29], 2);
        assert_eq!(state_aad[29], 1);
        assert_eq!(aad[30], 1);
        assert_eq!(&aad[31..35], &1u32.to_be_bytes()[..]);
        assert_eq!(&aad[35..323], &state_aad[35..323]);
        assert_eq!(&aad[323..339], &ctx.client_id[..]);
        assert_eq!(&aad[339..371], &wire_digest[..]);
        assert_ne!(aad, state_aad);
        assert_ne!(&aad[..35], &state_aad[..35]);

        let self_identity = expected_identity(&f.bob_trust, f.bob_user, f.bob_device).unwrap();
        let peer_identity =
            expected_identity(&f.alice_trust, f.alice_user, f.alice_device).unwrap();
        let self_digest = snapshot_trust_state_digest(
            &f.bob_trust,
            b"vault-chat/e2ee/pair-state/v1/self-trust-state",
        )
        .unwrap();
        let peer_digest = snapshot_trust_state_digest(
            &f.alice_trust,
            b"vault-chat/e2ee/pair-state/v1/peer-trust-state",
        )
        .unwrap();
        let self_fingerprint = snapshot_public_key_fingerprint(&self_identity.public_key);
        let peer_fingerprint = snapshot_public_key_fingerprint(&peer_identity.public_key);
        let mut expected = Vec::with_capacity(371);
        expected.extend_from_slice(b"vault-chat/e2ee/pair-inbox/v1");
        expected.push(2);
        expected.push(1);
        expected.extend_from_slice(&1u32.to_be_bytes());
        expected.extend_from_slice(&f.scope);
        expected.extend_from_slice(&f.bob_user);
        expected.extend_from_slice(&f.bob_device);
        expected.extend_from_slice(&f.alice_user);
        expected.extend_from_slice(&f.alice_device);
        expected.extend_from_slice(&f.room_id);
        expected.extend_from_slice(&f.group_id);
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&self_digest);
        expected.extend_from_slice(&peer_digest);
        expected.extend_from_slice(&self_fingerprint);
        expected.extend_from_slice(&peer_fingerprint);
        expected.extend_from_slice(&ctx.epoch.to_be_bytes());
        expected.extend_from_slice(&generation.to_be_bytes());
        expected.extend_from_slice(&ctx.client_id);
        expected.extend_from_slice(&wire_digest);
        assert_eq!(expected.len(), 371);
        assert_eq!(aad, expected);

        let inbox_plaintext = b"proposed inbox row plaintext for exact open";
        let record = super::pair_state_inbox::seal_inbox_record(
            &ctx.scope,
            ctx.client_id,
            wire_digest,
            inbox_plaintext,
            &inbox_key,
        )
        .unwrap();
        assert_eq!(record.len(), 66 + inbox_plaintext.len());
        assert_eq!(record[0], 1);
        assert_eq!(&record[1..33], &wire_digest[..]);
        assert_eq!(record[33], 1);
        assert_eq!(
            &record[46..50],
            &((inbox_plaintext.len() + 16) as u32).to_be_bytes()[..]
        );
        assert!(!contains_subslice(&record, inbox_plaintext));
        let opened = super::pair_state_inbox::open_inbox_record(
            &ctx.scope,
            ctx.client_id,
            wire_digest,
            &record,
            &inbox_key,
        )
        .unwrap();
        assert_eq!(opened.as_slice(), &inbox_plaintext[..]);

        let second = super::pair_state_inbox::seal_inbox_record(
            &ctx.scope,
            ctx.client_id,
            wire_digest,
            inbox_plaintext,
            &inbox_key,
        )
        .unwrap();
        assert_ne!(&record[34..46], &second[34..46]);
        assert_ne!(record, second);
        assert_eq!(
            super::pair_state_inbox::open_inbox_record(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &second,
                &inbox_key,
            )
            .unwrap()
            .as_slice(),
            &inbox_plaintext[..]
        );

        assert_eq!(crate::group::MAX_PLAINTEXT_SIZE, 16 * 1024);
        let one = [0x5a];
        let one_record = super::pair_state_inbox::seal_inbox_record(
            &ctx.scope,
            ctx.client_id,
            wire_digest,
            &one,
            &inbox_key,
        )
        .unwrap();
        assert_eq!(one_record.len(), 67);
        assert_eq!(
            super::pair_state_inbox::open_inbox_record(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &one_record,
                &inbox_key,
            )
            .unwrap()
            .as_slice(),
            &one[..]
        );
        let max_plaintext = vec![0x5b; crate::group::MAX_PLAINTEXT_SIZE];
        let max_record = super::pair_state_inbox::seal_inbox_record(
            &ctx.scope,
            ctx.client_id,
            wire_digest,
            &max_plaintext,
            &inbox_key,
        )
        .unwrap();
        assert_eq!(max_record.len(), 66 + crate::group::MAX_PLAINTEXT_SIZE);
        assert_eq!(
            max_record.len(),
            super::pair_state_inbox::MAX_INBOX_RECORD_SIZE
        );
        assert_eq!(
            super::pair_state_inbox::open_inbox_record(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &max_record,
                &inbox_key,
            )
            .unwrap()
            .as_slice(),
            max_plaintext.as_slice()
        );
    }

    #[test]
    fn proposed_pair_inbox_record_rejects_wrong_context_tamper_bounds_and_state_domain() {
        let f = fixture();
        let generation = 29u64;
        let client_id = [0xe1; 16];
        let envelope_plaintext = b"genuine alice envelope for proposed inbox negatives";
        let ctx = inbox_context(&f, generation, client_id, envelope_plaintext);
        let inbox_key = fresh_snapshot_key();
        assert_ne!(inbox_key, f.storage_key);
        let wire_digest = ctx.wire_digest;
        let plaintext = b"proposed inbox negative plaintext";
        let record = super::pair_state_inbox::seal_inbox_record(
            &ctx.scope,
            ctx.client_id,
            wire_digest,
            plaintext,
            &inbox_key,
        )
        .unwrap();
        let open = |scope: &super::pair_state_scope::PairStateScope,
                    id: [u8; 16],
                    digest: [u8; 32],
                    bytes: &[u8],
                    key: &[u8; 32]| {
            super::pair_state_inbox::open_inbox_record(scope, id, digest, bytes, key)
        };
        assert_eq!(
            open(&ctx.scope, ctx.client_id, wire_digest, &record, &inbox_key)
                .unwrap()
                .as_slice(),
            &plaintext[..]
        );

        let mut wrong_key = inbox_key;
        wrong_key[0] ^= 1;
        assert!(open(&ctx.scope, ctx.client_id, wire_digest, &record, &wrong_key).is_err());
        let mut wrong_id = ctx.client_id;
        wrong_id[0] ^= 1;
        assert!(open(&ctx.scope, wrong_id, wire_digest, &record, &inbox_key).is_err());
        let mut wrong_digest = wire_digest;
        wrong_digest[0] ^= 1;
        assert!(open(&ctx.scope, ctx.client_id, wrong_digest, &record, &inbox_key).is_err());

        let derive = |self_trust: &TrustAcceptor,
                      peer_trust: &TrustAcceptor,
                      scope_digest: [u8; 32],
                      room_id: [u8; 16],
                      group_id: [u8; 16],
                      epoch: u64,
                      expected_generation: u64| {
            super::pair_state_scope::PairStateScope::derive(
                self_trust,
                peer_trust,
                scope_digest,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                room_id,
                group_id,
                epoch,
                expected_generation,
            )
            .unwrap()
        };
        let mut wrong_scopes = vec![
            (
                "storage scope",
                derive(
                    &f.bob_trust,
                    &f.alice_trust,
                    [0x72; 32],
                    f.room_id,
                    f.group_id,
                    ctx.epoch,
                    generation,
                ),
            ),
            (
                "room",
                derive(
                    &f.bob_trust,
                    &f.alice_trust,
                    f.scope,
                    [0x42; 16],
                    f.group_id,
                    ctx.epoch,
                    generation,
                ),
            ),
            (
                "group",
                derive(
                    &f.bob_trust,
                    &f.alice_trust,
                    f.scope,
                    f.room_id,
                    [0x34; 16],
                    ctx.epoch,
                    generation,
                ),
            ),
            (
                "epoch",
                derive(
                    &f.bob_trust,
                    &f.alice_trust,
                    f.scope,
                    f.room_id,
                    f.group_id,
                    ctx.epoch + 1,
                    generation,
                ),
            ),
            (
                "generation",
                derive(
                    &f.bob_trust,
                    &f.alice_trust,
                    f.scope,
                    f.room_id,
                    f.group_id,
                    ctx.epoch,
                    generation + 1,
                ),
            ),
        ];
        let mut entries = f.bob_trust.state().unwrap().entries.clone();
        entries.push(device_entry([0x71; 16], &signing_key(0x71), false));
        let changed_self = trust_acceptor(f.bob_user, 1, entries, vec![]);
        let changed_peer = trust_acceptor(
            f.alice_user,
            1,
            f.alice_trust.state().unwrap().entries.clone(),
            vec![ChallengeTombstone {
                challenge: [0x73; 32],
                expires_at: 4_000_000_000,
            }],
        );
        let newer_self = trust_acceptor(
            f.bob_user,
            2,
            f.bob_trust.state().unwrap().entries.clone(),
            vec![],
        );
        wrong_scopes.push((
            "changed self trust",
            derive(
                &changed_self,
                &f.alice_trust,
                f.scope,
                f.room_id,
                f.group_id,
                ctx.epoch,
                generation,
            ),
        ));
        wrong_scopes.push((
            "changed peer trust",
            derive(
                &f.bob_trust,
                &changed_peer,
                f.scope,
                f.room_id,
                f.group_id,
                ctx.epoch,
                generation,
            ),
        ));
        wrong_scopes.push((
            "newer self trust version",
            derive(
                &newer_self,
                &f.alice_trust,
                f.scope,
                f.room_id,
                f.group_id,
                ctx.epoch,
                generation,
            ),
        ));
        for (name, wrong_scope) in &wrong_scopes {
            assert!(
                open(wrong_scope, ctx.client_id, wire_digest, &record, &inbox_key).is_err(),
                "accepted wrong {name}"
            );
        }
        let revoked_self = trust_acceptor(
            f.bob_user,
            1,
            vec![device_entry(f.bob_device, &f.bob_signer.key, true)],
            vec![],
        );
        assert!(
            super::pair_state_scope::PairStateScope::derive(
                &revoked_self,
                &f.alice_trust,
                f.scope,
                f.bob_user,
                f.bob_device,
                f.alice_user,
                f.alice_device,
                f.room_id,
                f.group_id,
                ctx.epoch,
                generation,
            )
            .is_err()
        );

        let declared = u32::from_be_bytes(record[46..50].try_into().unwrap());
        let malformed: Vec<(&str, Vec<u8>)> = vec![
            (
                "header digest",
                mutated_record(&record, |bytes| bytes[1] ^= 1),
            ),
            (
                "outer version",
                mutated_record(&record, |bytes| bytes[0] = 2),
            ),
            (
                "inner version",
                mutated_record(&record, |bytes| bytes[33] = 2),
            ),
            (
                "inner nonce",
                mutated_record(&record, |bytes| bytes[34] ^= 1),
            ),
            (
                "tag",
                mutated_record(&record, |bytes| *bytes.last_mut().unwrap() ^= 1),
            ),
            (
                "short declared length",
                mutated_record(&record, |bytes| {
                    bytes[46..50].copy_from_slice(&(declared - 1).to_be_bytes())
                }),
            ),
            (
                "long declared length",
                mutated_record(&record, |bytes| {
                    bytes[46..50].copy_from_slice(&(declared + 1).to_be_bytes())
                }),
            ),
            (
                "zero declared length",
                mutated_record(&record, |bytes| {
                    bytes[46..50].copy_from_slice(&0u32.to_be_bytes())
                }),
            ),
            (
                "oversized declared length",
                mutated_record(&record, |bytes| {
                    bytes[46..50].copy_from_slice(
                        &((crate::group::MAX_PLAINTEXT_SIZE as u32) + 16 + 1).to_be_bytes(),
                    )
                }),
            ),
            (
                "trailing byte",
                mutated_record(&record, |bytes| bytes.push(0)),
            ),
            (
                "truncation",
                mutated_record(&record, |bytes| {
                    bytes.pop();
                }),
            ),
            (
                "header only",
                mutated_record(&record, |bytes| bytes.truncate(33)),
            ),
            ("empty", mutated_record(&record, |bytes| bytes.clear())),
            (
                "oversize",
                mutated_record(&record, |bytes| {
                    bytes.resize(super::pair_state_inbox::MAX_INBOX_RECORD_SIZE + 1, 0)
                }),
            ),
        ];
        for (name, bytes) in &malformed {
            assert!(
                open(&ctx.scope, ctx.client_id, wire_digest, bytes, &inbox_key).is_err(),
                "accepted {name}"
            );
        }

        assert!(ctx.scope.inbox_aad([0u8; 16], wire_digest).is_err());
        assert!(ctx.scope.inbox_aad(ctx.client_id, [0u8; 32]).is_err());
        assert!(
            super::pair_state_inbox::seal_inbox_record(
                &ctx.scope,
                [0u8; 16],
                wire_digest,
                plaintext,
                &inbox_key,
            )
            .is_err()
        );
        assert!(
            super::pair_state_inbox::seal_inbox_record(
                &ctx.scope,
                ctx.client_id,
                [0u8; 32],
                plaintext,
                &inbox_key,
            )
            .is_err()
        );
        assert!(open(&ctx.scope, [0u8; 16], wire_digest, &record, &inbox_key).is_err());
        assert!(open(&ctx.scope, ctx.client_id, [0u8; 32], &record, &inbox_key).is_err());
        assert!(
            super::pair_state_inbox::seal_inbox_record(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &[],
                &inbox_key,
            )
            .is_err()
        );
        let oversized_plaintext = vec![0x5c; crate::group::MAX_PLAINTEXT_SIZE + 1];
        assert!(
            super::pair_state_inbox::seal_inbox_record(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &oversized_plaintext,
                &inbox_key,
            )
            .is_err()
        );
        let aad = ctx.scope.inbox_aad(ctx.client_id, wire_digest).unwrap();
        let oversized_sealed =
            super::pair_state_seal::seal(&oversized_plaintext, &inbox_key, &aad).unwrap();
        let mut oversized_frame = vec![1u8];
        oversized_frame.extend_from_slice(&wire_digest);
        oversized_frame.extend_from_slice(&oversized_sealed);
        assert!(
            open(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &oversized_frame,
                &inbox_key,
            )
            .is_err()
        );

        let state_aad = ctx.scope.aad().unwrap();
        assert_eq!(state_aad.len(), 323);
        assert_ne!(aad, state_aad);
        assert!(super::pair_state_seal::open(&record[33..], &inbox_key, &state_aad).is_err());
        let state_sealed = super::pair_state_seal::seal(plaintext, &inbox_key, &state_aad).unwrap();
        let mut forged_inbox = vec![1u8];
        forged_inbox.extend_from_slice(&wire_digest);
        forged_inbox.extend_from_slice(&state_sealed);
        assert!(
            open(
                &ctx.scope,
                ctx.client_id,
                wire_digest,
                &forged_inbox,
                &inbox_key,
            )
            .is_err()
        );
        assert_eq!(
            super::pair_state_seal::open(&state_sealed, &inbox_key, &state_aad)
                .unwrap()
                .as_slice(),
            &plaintext[..]
        );
    }

    #[test]
    fn receive_candidate_prepare_commits_next_generation_and_opens_inbox() {
        let f = fixture();
        let (mut alice, bob) = connect_room_bound(&f);
        let ep = bob.group.epoch().as_u64();
        let sk = fresh_snapshot_key();
        let ik = fresh_snapshot_key();
        assert_ne!(sk, ik);
        let at = &f.alice_trust;
        let bt = &f.bob_trust;
        let (bu, bd, au, ad) = (f.bob_user, f.bob_device, f.alice_user, f.alice_device);
        let (rm, gr, sd) = (f.room_id, f.group_id, f.scope);
        let seal = super::pair_state_snapshot::seal_current_pair_state;
        let prepare_fn = super::pair_state_snapshot::prepare_pair_receive_candidate;
        let restore_fn = super::pair_state_snapshot::restore_current_pair_state;
        let derive = super::pair_state_scope::PairStateScope::derive;
        let open_fn = super::pair_state_inbox::open_inbox_record;

        let old = seal(&bob, bt, at, sd, 1, &sk).unwrap();
        let base = old.clone();
        drop(bob);
        let cid = [0xa1; 16];
        let txt = b"genuine canonical text for pair receive candidate";
        let env = alice
            .create_message_envelope(at, bt, &f.alice_signer, cid, txt)
            .unwrap();
        let prepare = |r: &[u8], g, s: &[u8; 32], i: &[u8; 32], c, e: &[u8]| {
            prepare_fn(bt, at, bu, bd, au, ad, rm, gr, ep, sd, r, g, s, i, c, e)
        };
        let restore =
            |r: &[u8], s: &[u8; 32], g| restore_fn(r, s, sd, bt, bu, bd, at, au, ad, rm, gr, ep, g);

        let first = prepare(&old, 1, &sk, &ik, cid, &env).unwrap();
        assert_eq!(old, base);
        drop(first);
        assert!(restore(&old, &sk, 1).is_ok());
        let cand = prepare(&old, 1, &sk, &ik, cid, &env).unwrap();
        assert_eq!(old, base);
        assert_eq!(cand.next_generation, 2);
        assert_eq!(cand.exact_wire_digest, inbox_wire_sha256(&env));
        assert!(!contains_subslice(&cand.next_sealed, txt));
        assert!(!contains_subslice(&cand.sealed_inbox, txt));

        // Model the caller's committed tuple only; actual SQLite atomicity is
        // tested separately. The input wire digest is independently computed.
        let committed_digest = inbox_wire_sha256(&env);
        let (committed_gen, committed_state, committed_inbox) =
            (cand.next_generation, cand.next_sealed, cand.sealed_inbox);
        assert_eq!(committed_gen, 2);
        let crec = &committed_state;

        let post = derive(bt, at, sd, bu, bd, au, ad, rm, gr, ep, committed_gen).unwrap();
        let open = |d, k: &[u8; 32]| open_fn(&post, cid, d, &committed_inbox, k);
        assert_eq!(open(committed_digest, &ik).unwrap().as_slice(), &txt[..]);
        let mut bad_ik = ik;
        bad_ik[0] ^= 1;
        assert!(open(committed_digest, &bad_ik).is_err());
        let mut bad_digest = committed_digest;
        bad_digest[0] ^= 1;
        assert!(open(bad_digest, &ik).is_err());
        let mut bad_sk = sk;
        bad_sk[0] ^= 1;
        assert!(restore(crec, &bad_sk, 2).is_err());
        assert!(restore(crec, &sk, 2).is_ok());
        assert!(prepare(crec, 2, &sk, &ik, cid, &env).is_err());

        let lid = [0xa2; 16];
        let ltxt = b"later genuine canonical text from alice";
        let lenv = alice
            .create_message_envelope(at, bt, &f.alice_signer, lid, ltxt)
            .unwrap();
        let later = prepare(crec, 2, &sk, &ik, lid, &lenv).unwrap();
        assert_eq!(later.next_generation, 3);
        assert_eq!(later.exact_wire_digest, inbox_wire_sha256(&lenv));
        let mut restored = restore(&later.next_sealed, &sk, 3).unwrap();
        let reverse_id = [0xa3; 16];
        let reverse = restored
            .create_message_envelope(
                bt,
                at,
                &f.bob_signer,
                reverse_id,
                b"reverse after committed receive",
            )
            .unwrap();
        assert_eq!(
            alice
                .decrypt_message_envelope(at, bt, reverse_id, &reverse)
                .unwrap()
                .as_slice(),
            b"reverse after committed receive"
        );
    }

    #[test]
    fn receive_candidate_prepare_rejects_invalid_inputs_and_keeps_old_record() {
        let f = fixture();
        let (mut alice, bob) = connect_room_bound(&f);
        let ep = bob.group.epoch().as_u64();
        let sk = fresh_snapshot_key();
        let ik = fresh_snapshot_key();
        let at = &f.alice_trust;
        let bt = &f.bob_trust;
        let (bu, bd, au, ad) = (f.bob_user, f.bob_device, f.alice_user, f.alice_device);
        let (rm, gr, sd) = (f.room_id, f.group_id, f.scope);
        let seal = super::pair_state_snapshot::seal_current_pair_state;
        let prepare_fn = super::pair_state_snapshot::prepare_pair_receive_candidate;
        let old = seal(&bob, bt, at, sd, 1, &sk).unwrap();
        let base = old.clone();
        drop(bob);
        let cid = [0xc1; 16];
        let txt = b"genuine canonical text for receive preflight";
        let env = alice
            .create_message_envelope(at, bt, &f.alice_signer, cid, txt)
            .unwrap();
        let prepare = |g,
                       s: &[u8; 32],
                       i: &[u8; 32],
                       c,
                       e: &[u8],
                       q,
                       x,
                       y,
                       z,
                       u: &TrustAcceptor,
                       v: &TrustAcceptor| {
            prepare_fn(u, v, bu, bd, au, ad, x, y, z, q, &old, g, s, i, c, e)
        };
        macro_rules! reject {
            ($name:expr, $g:expr, $s:expr, $i:expr, $c:expr, $e:expr) => {
                assert!(
                    prepare($g, $s, $i, $c, $e, sd, rm, gr, ep, bt, at).is_err(),
                    "accepted {}",
                    $name
                );
            };
        }
        macro_rules! reject_ctx {
            ($name:expr, $q:expr, $x:expr, $y:expr, $z:expr, $u:expr, $v:expr) => {
                assert!(
                    prepare(1, &sk, &ik, cid, &env, $q, $x, $y, $z, $u, $v).is_err(),
                    "accepted {}",
                    $name
                );
            };
        }
        let mut bad_sk = sk;
        bad_sk[0] ^= 1;
        let mut tampered = env.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let header_only = vec![0u8; 78];
        let oversize = vec![0u8; MAX_ENVELOPE_SIZE + 1];
        reject!("zero generation", 0, &sk, &ik, cid, &env);
        reject!("i64 max generation", i64::MAX as u64, &sk, &ik, cid, &env);
        reject!("u64 max generation", u64::MAX, &sk, &ik, cid, &env);
        reject!("nil client id", 1, &sk, &ik, [0u8; 16], &env);
        reject!("wrong client id", 1, &sk, &ik, [0xc2; 16], &env);
        reject!("equal keys", 1, &sk, &sk, cid, &env);
        reject!("incorrect state key", 1, &bad_sk, &ik, cid, &env);
        reject!("empty envelope", 1, &sk, &ik, cid, b"");
        reject!("78-byte envelope", 1, &sk, &ik, cid, &header_only);
        reject!("oversize envelope", 1, &sk, &ik, cid, &oversize);
        reject!("tampered wire", 1, &sk, &ik, cid, &tampered);
        let ws = trust_for(bu, bd, &signing_key(0x63));
        let wp = trust_for(au, ad, &signing_key(0x64));
        reject_ctx!("wrong scope", [0xc3; 32], rm, gr, ep, bt, at);
        reject_ctx!("wrong room", sd, [0xc4; 16], gr, ep, bt, at);
        reject_ctx!("wrong group", sd, rm, [0xc5; 16], ep, bt, at);
        reject_ctx!("wrong epoch", sd, rm, gr, ep + 1, bt, at);
        reject_ctx!("wrong self trust", sd, rm, gr, ep, &ws, at);
        reject_ctx!("wrong peer trust", sd, rm, gr, ep, bt, &wp);
        assert_eq!(old, base);
        let cand = prepare(1, &sk, &ik, cid, &env, sd, rm, gr, ep, bt, at).unwrap();
        assert_eq!(cand.next_generation, 2);
        assert_eq!(cand.exact_wire_digest, inbox_wire_sha256(&env));
        assert_eq!(old, base);
    }

    #[test]
    fn initial_journal_restores_pair_sides_and_exchanges_canonical_envelopes() {
        let f = fixture();
        let (at, bt, rm, gr, scope) =
            (&f.alice_trust, &f.bob_trust, f.room_id, f.group_id, f.scope);
        let (au, ad, bu, bd) = (f.alice_user, f.alice_device, f.bob_user, f.bob_device);
        let (alice, bob) = connect_room_bound(&f);
        let epoch = alice.group.epoch().as_u64();
        assert_eq!(bob.group.epoch().as_u64(), epoch);
        let alice_key = fresh_snapshot_key();
        let bob_key = fresh_snapshot_key();
        assert_ne!(alice_key, bob_key);
        assert_ne!(alice_key, f.storage_key);
        assert_ne!(bob_key, f.storage_key);
        let (alice_epoch, alice_record) = alice
            .into_initial_journal_sealed(at, bt, scope, &alice_key)
            .unwrap();
        let (bob_epoch, bob_record) = bob
            .into_initial_journal_sealed(bt, at, scope, &bob_key)
            .unwrap();
        assert_eq!((alice_epoch, bob_epoch), (epoch, epoch));
        assert!(!alice_record.is_empty() && alice_record.len() <= MAX_SNAPSHOT_RECORD_SIZE);
        assert!(!bob_record.is_empty() && bob_record.len() <= MAX_SNAPSHOT_RECORD_SIZE);
        let mut wrong_alice_key = alice_key;
        wrong_alice_key[0] ^= 1;
        let mut wrong_bob_key = bob_key;
        wrong_bob_key[0] ^= 1;
        let mut wrong_scope = scope;
        wrong_scope[0] ^= 1;
        let restore = |record, key, sc, expected_epoch, generation, alice_side| {
            let (st, su, sdev, pt, pu, pdev) = if alice_side {
                (at, au, ad, bt, bu, bd)
            } else {
                (bt, bu, bd, at, au, ad)
            };
            super::pair_state_snapshot::restore_current_pair_state(
                record,
                key,
                sc,
                st,
                su,
                sdev,
                pt,
                pu,
                pdev,
                rm,
                gr,
                expected_epoch,
                generation,
            )
        };
        assert!(restore(&alice_record, &wrong_alice_key, scope, alice_epoch, 1, true).is_err());
        assert!(restore(&bob_record, &wrong_bob_key, scope, bob_epoch, 1, false).is_err());
        assert!(restore(&alice_record, &alice_key, wrong_scope, alice_epoch, 1, true).is_err());
        assert!(restore(&bob_record, &bob_key, wrong_scope, bob_epoch, 1, false).is_err());
        assert!(restore(&alice_record, &alice_key, scope, alice_epoch, 2, true).is_err());
        assert!(restore(&bob_record, &bob_key, scope, bob_epoch, 2, false).is_err());
        let mut alice_restored =
            restore(&alice_record, &alice_key, scope, alice_epoch, 1, true).unwrap();
        let mut bob_restored = restore(&bob_record, &bob_key, scope, bob_epoch, 1, false).unwrap();
        assert_eq!(
            alice_restored.bound_context(at, bt).unwrap(),
            (rm, gr, alice_epoch, ad)
        );
        assert_eq!(
            bob_restored.bound_context(bt, at).unwrap(),
            (rm, gr, bob_epoch, bd)
        );
        assert_eq!(alice_restored.require_trust(at, bt), Ok(()));
        assert_eq!(bob_restored.require_trust(bt, at), Ok(()));
        assert_eq!(
            (alice_restored.self_user_id, alice_restored.self_device_id),
            (au, ad)
        );
        assert_eq!(
            (alice_restored.peer_user_id, alice_restored.peer_device_id),
            (bu, bd)
        );
        assert_eq!(
            (bob_restored.self_user_id, bob_restored.self_device_id),
            (bu, bd)
        );
        assert_eq!(
            (bob_restored.peer_user_id, bob_restored.peer_device_id),
            (au, ad)
        );
        let alice_id = [0x91; 16];
        let alice_aad = canonical_aad(rm, gr, alice_epoch, ad, alice_id);
        let alice_env = alice_restored
            .create_message_envelope(at, bt, &f.alice_signer, alice_id, b"journal alice")
            .unwrap();
        assert_eq!(&alice_env[..AAD_WIRE_SIZE], alice_aad.as_slice());
        assert_eq!(
            bob_restored
                .decrypt_message_envelope(bt, at, alice_id, &alice_env)
                .unwrap(),
            b"journal alice"
        );
        let bob_id = [0x92; 16];
        let bob_aad = canonical_aad(rm, gr, bob_epoch, bd, bob_id);
        let bob_env = bob_restored
            .create_message_envelope(bt, at, &f.bob_signer, bob_id, b"journal bob")
            .unwrap();
        assert_eq!(&bob_env[..AAD_WIRE_SIZE], bob_aad.as_slice());
        assert_eq!(
            alice_restored
                .decrypt_message_envelope(at, bt, bob_id, &bob_env)
                .unwrap(),
            b"journal bob"
        );
    }

    #[test]
    fn fresh_owner_journal_candidate_authenticates_exact_delivery_and_recipient_join() {
        struct OwnerCallback(SigningKey);
        impl crate::PairSessionSigner for OwnerCallback {
            fn sign(&self, payload: Vec<u8>) -> Option<Vec<u8>> {
                Some(
                    ed25519_dalek::Signer::sign(&self.0, &payload)
                        .to_bytes()
                        .to_vec(),
                )
            }
        }
        let f = fixture();
        let owner_json = f.alice_trust.to_state_json().unwrap();
        let recipient_json = f.bob_trust.to_state_json().unwrap();
        let uuid = |v| uuid::Uuid::from_bytes(v).to_string();
        let provider = OpenMlsRustCrypto::default();
        let hash = |bytes: &[u8]| {
            hex::encode(
                provider
                    .crypto()
                    .hash(CIPHERSUITE.hash_algorithm(), bytes)
                    .unwrap(),
            )
        };
        let delivery = crate::PairJournalOwnerDelivery {
            binding: "a1".repeat(32),
            room_id: uuid(f.room_id),
            group_id: uuid(f.group_id),
            owner_user_id: uuid(f.alice_user),
            owner_device_id: uuid(f.alice_device),
            recipient_user_id: uuid(f.bob_user),
            recipient_device_id: uuid(f.bob_device),
            owner_trust_version: 1,
            recipient_trust_version: 1,
            reference: hex::encode(f.reference),
            wire_digest: hash(&f.wire),
        };
        let key = [0x81; 32];
        let scope = [0x82; 32];
        let prepare = |d: crate::PairJournalOwnerDelivery, k: [u8; 32], sc: [u8; 32]| {
            crate::prepare_room_bound_pair_journal_owner(
                &owner_json,
                &recipient_json,
                d,
                f.wire.clone(),
                k.to_vec(),
                sc.to_vec(),
                Box::new(OwnerCallback(f.alice_signer.key.clone())),
            )
        };
        for wrong in [
            crate::PairJournalOwnerDelivery {
                reference: "ab".repeat(32),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                wire_digest: "ab".repeat(32),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                recipient_trust_version: 2,
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                owner_device_id: uuid([0x83; 16]),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                recipient_device_id: uuid([0x84; 16]),
                ..delivery.clone()
            },
        ] {
            assert!(prepare(wrong, key, scope).is_err());
        }
        assert!(prepare(delivery.clone(), [0; 32], scope).is_err());
        assert!(prepare(delivery.clone(), key, [0; 32]).is_err());
        let candidate = prepare(delivery.clone(), key, scope).unwrap();
        assert_eq!((candidate.generation, candidate.epoch), (1, 1));
        assert_eq!(candidate.manifest_digest.len(), 64);
        let authenticate = |d: crate::PairJournalOwnerDelivery,
                            manifest: &str,
                            record: &[u8],
                            k: [u8; 32],
                            sc: [u8; 32]| {
            crate::authenticate_room_bound_pair_journal_owner(
                &owner_json,
                &recipient_json,
                d,
                manifest,
                record.to_vec(),
                k.to_vec(),
                sc.to_vec(),
            )
        };
        let verified = authenticate(
            delivery.clone(),
            &candidate.manifest_digest,
            &candidate.sealed,
            key,
            scope,
        )
        .unwrap();
        assert_eq!(verified, hash(&candidate.sealed));
        assert_eq!(
            authenticate(
                delivery.clone(),
                &candidate.manifest_digest,
                &candidate.sealed,
                key,
                scope
            )
            .unwrap(),
            verified
        );
        for wrong in [
            crate::PairJournalOwnerDelivery {
                binding: "ab".repeat(32),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                reference: "ab".repeat(32),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                wire_digest: "ab".repeat(32),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                room_id: uuid([0x85; 16]),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                group_id: uuid([0x86; 16]),
                ..delivery.clone()
            },
            crate::PairJournalOwnerDelivery {
                owner_trust_version: 2,
                ..delivery.clone()
            },
        ] {
            assert!(
                authenticate(
                    wrong,
                    &candidate.manifest_digest,
                    &candidate.sealed,
                    key,
                    scope
                )
                .is_err()
            );
        }
        assert!(
            authenticate(
                delivery.clone(),
                &"ff".repeat(32),
                &candidate.sealed,
                key,
                scope
            )
            .is_err()
        );
        assert!(
            authenticate(
                delivery.clone(),
                &candidate.manifest_digest,
                &candidate.sealed,
                [0x87; 32],
                scope
            )
            .is_err()
        );
        assert!(
            authenticate(
                delivery.clone(),
                &candidate.manifest_digest,
                &candidate.sealed,
                key,
                [0x88; 32]
            )
            .is_err()
        );
        let mut tampered = candidate.sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(
            authenticate(
                delivery.clone(),
                &candidate.manifest_digest,
                &tampered,
                key,
                scope
            )
            .is_err()
        );
        // The artifacts from this exact sealed owner operation still join the
        // original native recipient package. No data-plane or admission here.
        let recipient_key = [0x89; 32];
        let recipient_scope = [0x8a; 32];
        let joined = crate::prepare_room_bound_pair_journal_join(
            &recipient_json,
            &delivery.recipient_user_id,
            &delivery.recipient_device_id,
            &owner_json,
            &delivery.owner_user_id,
            &delivery.owner_device_id,
            &delivery.group_id,
            &delivery.room_id,
            f.sealed,
            f.storage_key.to_vec(),
            f.scope.to_vec(),
            &delivery.reference,
            candidate.welcome,
            candidate.ratchet_tree,
            recipient_key.to_vec(),
            recipient_scope.to_vec(),
        )
        .unwrap();
        assert_eq!((joined.generation, joined.epoch), (1, candidate.epoch));
        assert!(
            crate::authenticate_room_bound_pair_journal_join(
                &recipient_json,
                &delivery.recipient_user_id,
                &delivery.recipient_device_id,
                &owner_json,
                &delivery.owner_user_id,
                &delivery.owner_device_id,
                &delivery.group_id,
                &delivery.room_id,
                joined.sealed.clone(),
                recipient_key.to_vec(),
                recipient_scope.to_vec(),
                joined.epoch,
            )
            .is_ok()
        );
        // Recipient sealed state cannot authenticate as owner pending.
        assert!(
            authenticate(
                delivery,
                &candidate.manifest_digest,
                &joined.sealed,
                recipient_key,
                recipient_scope
            )
            .is_err()
        );
    }

    #[test]
    fn fresh_welcome_binding_returns_only_authenticated_initial_journal_candidate() {
        let f = fixture();
        let (at, bt, rm, gr) = (&f.alice_trust, &f.bob_trust, f.room_id, f.group_id);
        let (mut owner, addition) = TrustedPairSession::create_room_bound(
            at,
            f.alice_user,
            f.alice_device,
            &f.alice_signer,
            bt,
            f.bob_user,
            f.bob_device,
            &f.wire,
            gr,
            rm,
        )
        .unwrap();
        let epoch = owner.group.epoch().as_u64();
        let key = [0x82; 32];
        let scope = [0x83; 32];
        let reference = hex::encode(f.reference);
        let prepared = crate::prepare_room_bound_pair_journal_join(
            &bt.to_state_json().unwrap(),
            &uuid::Uuid::from_bytes(f.bob_user).to_string(),
            &uuid::Uuid::from_bytes(f.bob_device).to_string(),
            &at.to_state_json().unwrap(),
            &uuid::Uuid::from_bytes(f.alice_user).to_string(),
            &uuid::Uuid::from_bytes(f.alice_device).to_string(),
            &uuid::Uuid::from_bytes(gr).to_string(),
            &uuid::Uuid::from_bytes(rm).to_string(),
            f.sealed,
            f.storage_key.to_vec(),
            f.scope.to_vec(),
            &reference,
            addition.welcome,
            addition.ratchet_tree,
            key.to_vec(),
            scope.to_vec(),
        )
        .unwrap();
        assert_eq!(prepared.consumed_reference, reference);
        assert_eq!(prepared.generation, 1);
        assert_eq!(prepared.epoch, epoch);
        let authenticate = |record: &[u8], key: [u8; 32], scope: [u8; 32], epoch| {
            crate::authenticate_room_bound_pair_journal_join(
                &bt.to_state_json().unwrap(),
                &uuid::Uuid::from_bytes(f.bob_user).to_string(),
                &uuid::Uuid::from_bytes(f.bob_device).to_string(),
                &at.to_state_json().unwrap(),
                &uuid::Uuid::from_bytes(f.alice_user).to_string(),
                &uuid::Uuid::from_bytes(f.alice_device).to_string(),
                &uuid::Uuid::from_bytes(gr).to_string(),
                &uuid::Uuid::from_bytes(rm).to_string(),
                record.to_vec(),
                key.to_vec(),
                scope.to_vec(),
                epoch,
            )
        };
        let ack = authenticate(&prepared.sealed, key, scope, epoch).unwrap();
        assert_eq!(ack.len(), 64);
        assert_eq!(
            ack,
            authenticate(&prepared.sealed, key, scope, epoch).unwrap()
        );
        assert!(authenticate(&prepared.sealed, f.storage_key, scope, epoch).is_err());
        assert!(authenticate(&prepared.sealed, key, f.scope, epoch).is_err());
        assert!(authenticate(&prepared.sealed, key, scope, epoch + 1).is_err());
        let mut tampered = prepared.sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(authenticate(&tampered, key, scope, epoch).is_err());
        let restore = |key, scope, generation| {
            super::pair_state_snapshot::restore_current_pair_state(
                &prepared.sealed,
                key,
                scope,
                bt,
                f.bob_user,
                f.bob_device,
                at,
                f.alice_user,
                f.alice_device,
                rm,
                gr,
                epoch,
                generation,
            )
        };
        assert!(restore(&f.storage_key, scope, 1).is_err());
        assert!(restore(&key, f.scope, 1).is_err());
        assert!(restore(&key, scope, 2).is_err());
        let mut joined = restore(&key, scope, 1).unwrap();
        let message_id = [0x96; 16];
        let envelope = owner
            .create_message_envelope(at, bt, &f.alice_signer, message_id, b"binding candidate")
            .unwrap();
        assert_eq!(
            joined
                .decrypt_message_envelope(bt, at, message_id, &envelope)
                .unwrap(),
            b"binding candidate"
        );
    }

    #[test]
    fn initial_journal_rejects_legacy_bad_trust_and_zero_scope() {
        let reject = |f, st, pt, sc, legacy| {
            let (alice, _) = if legacy {
                connect(f)
            } else {
                connect_room_bound(f)
            };
            let key = fresh_snapshot_key();
            assert_eq!(
                alice.into_initial_journal_sealed(st, pt, sc, &key).err(),
                Some(TrustedPairError::Rejected)
            );
        };
        let f = fixture();
        reject(&f, &f.alice_trust, &f.bob_trust, f.scope, true);
        let f = fixture();
        let revoked_self = trust_acceptor(
            f.alice_user,
            1,
            vec![device_entry(f.alice_device, &f.alice_signer.key, true)],
            vec![],
        );
        reject(&f, &revoked_self, &f.bob_trust, f.scope, false);
        let f = fixture();
        let revoked_peer = trust_acceptor(
            f.bob_user,
            1,
            vec![device_entry(f.bob_device, &f.bob_signer.key, true)],
            vec![],
        );
        reject(&f, &f.alice_trust, &revoked_peer, f.scope, false);
        let f = fixture();
        let wrong_self = trust_for(f.alice_user, f.alice_device, &signing_key(0x63));
        reject(&f, &wrong_self, &f.bob_trust, f.scope, false);
        let f = fixture();
        let wrong_peer = trust_for(f.bob_user, f.bob_device, &signing_key(0x64));
        reject(&f, &f.alice_trust, &wrong_peer, f.scope, false);
        let f = fixture();
        reject(&f, &f.alice_trust, &f.bob_trust, [0u8; 32], false);
    }
}
