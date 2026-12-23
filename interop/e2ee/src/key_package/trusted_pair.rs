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
    CIPHERSUITE, CREDENTIAL_DOMAIN, KeyPackageError, RestoredKeyPackage, SealedKeyPackageError,
    VerifiedSigner, local_unix_seconds, restore_key_package, trusted_device_public_key,
    validate_key_package, verified_key_package_supports_room_context,
};
use crate::device_identity::TrustAcceptor;
use crate::envelope::decode_strict_aad;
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
        let wrapped_signer = VerifiedSigner {
            inner: signer,
            verifying_key: self.self_verifying_key.clone(),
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
    use crate::device_identity::DeviceEntry;
    use crate::key_package::{IssuedKeyPackage, issue_key_package};
    use ed25519_dalek::SigningKey;
    use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage, Lifetime};
    use openmls_traits::signatures::{Signer, SignerError};
    use openmls_traits::types::SignatureScheme;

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

    fn trust_for(user_id: [u8; 16], device_id: [u8; 16], key: &SigningKey) -> TrustAcceptor {
        TrustAcceptor::from_explicit_trust(
            user_id,
            1,
            vec![DeviceEntry {
                device_id,
                public_key: key.verifying_key().to_bytes(),
                revoked: false,
            }],
        )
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
}
