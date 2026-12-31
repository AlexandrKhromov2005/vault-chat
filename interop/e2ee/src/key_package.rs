//! Validation and native issuance of a TLS-serialized MLS KeyPackage against an
//! explicitly established local `TrustAcceptor` state (ADR 0012).
//!
//! This module is a prerequisite for future room membership work. It does not
//! create or mutate trust, authorize room membership, bind a KeyPackage to a
//! room, or enforce single-use delivery across devices or transport.

use crate::device_identity::{TrustAcceptor, decode_uuid};
use crate::group::MAX_KEY_PACKAGE_SIZE;
#[cfg(not(target_arch = "wasm32"))]
use crate::room_context::ROOM_CONTEXT_EXTENSION_ID;
#[cfg(not(target_arch = "wasm32"))]
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
#[cfg(not(target_arch = "wasm32"))]
use aes_gcm::{Aes256Gcm, Nonce};
#[cfg(not(target_arch = "wasm32"))]
use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(not(target_arch = "wasm32"))]
use openmls::key_packages::KeyPackageBundle;
#[cfg(not(target_arch = "wasm32"))]
use openmls::prelude::ExtensionType;
#[cfg(not(target_arch = "wasm32"))]
use openmls::prelude::{BasicCredential, CredentialWithKey, Lifetime};
use openmls::prelude::{
    Ciphersuite, CredentialType, KeyPackage, KeyPackageIn, OpenMlsCrypto, OpenMlsProvider,
    ProtocolVersion,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
#[cfg(not(target_arch = "wasm32"))]
use openmls_traits::signatures::{Signer, SignerError};
#[cfg(not(target_arch = "wasm32"))]
use openmls_traits::storage::StorageProvider as _;
#[cfg(not(target_arch = "wasm32"))]
use openmls_traits::types::SignatureScheme;
use serde::Serialize;
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
use tls_codec::Deserialize as _;
#[cfg(not(target_arch = "wasm32"))]
use tls_codec::Serialize as _;
use uuid::Uuid;
#[cfg(not(target_arch = "wasm32"))]
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
mod native_pair_binding;
#[cfg(not(target_arch = "wasm32"))]
mod trusted_pair;
#[cfg(not(target_arch = "wasm32"))]
pub use native_pair_binding::{
    PairJournalJoinCandidate, PairJournalOwnerCandidate, PairJournalOwnerDelivery, PairSession,
    PairSessionCreateResult, PairSessionError, PairSessionSigner, RoomBoundContext,
    authenticate_room_bound_pair_journal_join, authenticate_room_bound_pair_journal_owner,
    create_pair_session, create_room_bound_pair_session, join_pair_session,
    join_room_bound_pair_session, prepare_room_bound_pair_journal_join,
    prepare_room_bound_pair_journal_owner,
};
#[cfg(not(target_arch = "wasm32"))]
pub use trusted_pair::{TrustedPairAddition, TrustedPairError, TrustedPairSession};

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const CIPHERSUITE_ID: u16 = 1;
const CREDENTIAL_DOMAIN: &[u8] = b"vault-device-v1";
const KEY_PACKAGE_REF_LEN: usize = 32;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const MAX_KEY_PACKAGE_LIFETIME_SECONDS: u64 = 28 * SECONDS_PER_DAY;
const MIN_KEY_PACKAGE_REMAINING_SECONDS: u64 = SECONDS_PER_DAY;
#[cfg(not(target_arch = "wasm32"))]
const KEY_PACKAGE_ISSUE_LIFETIME_SECONDS: u64 = 7 * SECONDS_PER_DAY;
#[cfg(not(target_arch = "wasm32"))]
const MAX_SIGNER_PAYLOAD_SIZE: usize = 16 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const ED25519_SIGNATURE_LEN: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
const RECORD_VERSION: u8 = 1;
#[cfg(not(target_arch = "wasm32"))]
const RECORD_NONCE_LEN: usize = 12;
#[cfg(not(target_arch = "wasm32"))]
const RECORD_TAG_LEN: usize = 16;
#[cfg(not(target_arch = "wasm32"))]
const RECORD_HEADER_LEN: usize = 1 + RECORD_NONCE_LEN;
#[cfg(not(target_arch = "wasm32"))]
const RECORD_OVERHEAD: usize = RECORD_HEADER_LEN + RECORD_TAG_LEN;
#[cfg(not(target_arch = "wasm32"))]
const MAX_RECORD_SIZE: usize = 64 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_RECORD_PLAINTEXT_SIZE: usize = MAX_RECORD_SIZE - RECORD_OVERHEAD;
#[cfg(not(target_arch = "wasm32"))]
const RECORD_AAD_DOMAIN: &[u8] = b"vault-chat/e2ee/key-package-record";
#[cfg(not(target_arch = "wasm32"))]
const RECORD_AAD_SIZE: usize = RECORD_AAD_DOMAIN.len() + 1 + 32 + 16 + 16 + 8 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPackageError {
    InvalidInput,
    InvalidTrust,
    IdentityMismatch,
    UnknownDevice,
    RevokedDevice,
    UnsupportedCiphersuite,
    UnsupportedSignatureScheme,
    InvalidCredential,
    InvalidSignatureKey,
    InvalidLifetime,
    Rejected,
}

impl fmt::Display for KeyPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidInput => "invalid key package input",
            Self::InvalidTrust => "invalid trust state",
            Self::IdentityMismatch => "key package identity mismatch",
            Self::UnknownDevice => "unknown device",
            Self::RevokedDevice => "revoked device",
            Self::UnsupportedCiphersuite => "unsupported ciphersuite",
            Self::UnsupportedSignatureScheme => "unsupported signature scheme",
            Self::InvalidCredential => "invalid device credential",
            Self::InvalidSignatureKey => "invalid key package signature key",
            Self::InvalidLifetime => "invalid key package lifetime",
            Self::Rejected => "key package rejected",
        };
        f.write_str(message)
    }
}

impl std::error::Error for KeyPackageError {}

pub struct VerifiedKeyPackage {
    key_package: KeyPackage,
    user_id: [u8; 16],
    device_id: [u8; 16],
}

impl VerifiedKeyPackage {
    pub fn key_package(&self) -> &KeyPackage {
        &self.key_package
    }

    pub fn user_id(&self) -> [u8; 16] {
        self.user_id
    }

    pub fn device_id(&self) -> [u8; 16] {
        self.device_id
    }

    pub fn into_key_package(self) -> KeyPackage {
        self.key_package
    }
}

/// Report whether a validated KeyPackage's signed LeafNode advertises the
/// private-use room-context extension capability. This inspects LeafNode
/// capabilities, not KeyPackage extensions, and performs no room binding.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn verified_key_package_supports_room_context(verified: &VerifiedKeyPackage) -> bool {
    verified
        .key_package()
        .leaf_node()
        .capabilities()
        .extensions()
        .contains(&ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID))
}

fn trusted_device_public_key(
    trust: &TrustAcceptor,
    expected_user_id: [u8; 16],
    expected_device_id: [u8; 16],
) -> Result<[u8; 32], KeyPackageError> {
    if expected_user_id == [0u8; 16] || expected_device_id == [0u8; 16] {
        return Err(KeyPackageError::IdentityMismatch);
    }
    let state = trust.state().ok_or(KeyPackageError::InvalidTrust)?;
    if state.user_id == [0u8; 16] || state.user_id != expected_user_id {
        return Err(KeyPackageError::IdentityMismatch);
    }
    let device = state
        .entries
        .iter()
        .find(|entry| entry.device_id == expected_device_id)
        .ok_or(KeyPackageError::UnknownDevice)?;
    if device.revoked {
        return Err(KeyPackageError::RevokedDevice);
    }
    Ok(device.public_key)
}

#[cfg(not(target_arch = "wasm32"))]
fn local_unix_seconds() -> Result<u64, KeyPackageError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| KeyPackageError::InvalidLifetime)
}

pub fn validate_key_package(
    trust: &TrustAcceptor,
    expected_user_id: [u8; 16],
    expected_device_id: [u8; 16],
    key_package_bytes: &[u8],
    now: u64,
) -> Result<VerifiedKeyPackage, KeyPackageError> {
    let trusted_public_key =
        trusted_device_public_key(trust, expected_user_id, expected_device_id)?;

    if key_package_bytes.is_empty() || key_package_bytes.len() > MAX_KEY_PACKAGE_SIZE {
        return Err(KeyPackageError::InvalidInput);
    }
    let key_package_in = KeyPackageIn::tls_deserialize_exact(key_package_bytes)
        .map_err(|_| KeyPackageError::InvalidInput)?;
    let provider = OpenMlsRustCrypto::default();
    let key_package = key_package_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| KeyPackageError::Rejected)?;
    if key_package.ciphersuite() != CIPHERSUITE {
        return Err(KeyPackageError::UnsupportedCiphersuite);
    }

    let leaf_node = key_package.leaf_node();
    let credential = leaf_node.credential();
    if credential.credential_type() != CredentialType::Basic {
        return Err(KeyPackageError::InvalidCredential);
    }
    let fingerprint = provider
        .crypto()
        .hash(CIPHERSUITE.hash_algorithm(), &trusted_public_key)
        .map_err(|_| KeyPackageError::Rejected)?;
    if fingerprint.len() != 32 {
        return Err(KeyPackageError::Rejected);
    }
    let mut expected_credential =
        Vec::with_capacity(CREDENTIAL_DOMAIN.len() + 16 + 16 + fingerprint.len());
    expected_credential.extend_from_slice(CREDENTIAL_DOMAIN);
    expected_credential.extend_from_slice(&expected_user_id);
    expected_credential.extend_from_slice(&expected_device_id);
    expected_credential.extend_from_slice(&fingerprint);
    if credential.serialized_content() != expected_credential.as_slice() {
        return Err(KeyPackageError::InvalidCredential);
    }

    let signature_key = leaf_node.signature_key().as_slice();
    if signature_key != &trusted_public_key[..] {
        return Err(KeyPackageError::InvalidSignatureKey);
    }

    let lifetime = key_package.life_time();
    let not_before = lifetime.not_before();
    let not_after = lifetime.not_after();
    if now < not_before || now >= not_after {
        return Err(KeyPackageError::InvalidLifetime);
    }
    let total = not_after
        .checked_sub(not_before)
        .ok_or(KeyPackageError::InvalidLifetime)?;
    if total == 0 || total > MAX_KEY_PACKAGE_LIFETIME_SECONDS {
        return Err(KeyPackageError::InvalidLifetime);
    }
    let remaining = not_after
        .checked_sub(now)
        .ok_or(KeyPackageError::InvalidLifetime)?;
    if remaining < MIN_KEY_PACKAGE_REMAINING_SECONDS {
        return Err(KeyPackageError::InvalidLifetime);
    }

    Ok(VerifiedKeyPackage {
        key_package,
        user_id: expected_user_id,
        device_id: expected_device_id,
    })
}

#[cfg(not(target_arch = "wasm32"))]
struct VerifiedSigner<'a, S: Signer> {
    inner: &'a S,
    verifying_key: VerifyingKey,
    max_payload_size: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl<S: Signer> Signer for VerifiedSigner<'_, S> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.len() > self.max_payload_size {
            return Err(SignerError::InvalidSignature);
        }
        if self.inner.signature_scheme() != CIPHERSUITE.signature_algorithm() {
            return Err(SignerError::InvalidSignature);
        }
        let signature_bytes = self.inner.sign(payload)?;
        if signature_bytes.len() != ED25519_SIGNATURE_LEN {
            return Err(SignerError::InvalidSignature);
        }
        let signature =
            Signature::from_slice(&signature_bytes).map_err(|_| SignerError::InvalidSignature)?;
        self.verifying_key
            .verify_strict(payload, &signature)
            .map_err(|_| SignerError::InvalidSignature)?;
        Ok(signature_bytes)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        CIPHERSUITE.signature_algorithm()
    }
}

/// Opaque result of issuing one ordinary MLS KeyPackage for the device identity.
///
/// This is a testable in-memory prerequisite only: it is not durable protected
/// storage, does not bridge asynchronous browser WebCrypto signers, and does not
/// enable operational E2EE. The private provider holds the ephemeral KeyPackage
/// bundle and is dropped on error. It is intentionally not `Clone` or `Debug`,
/// exports no provider or key material, and claims no unsafe zeroization.
#[cfg(not(target_arch = "wasm32"))]
pub struct IssuedKeyPackage {
    _provider: OpenMlsRustCrypto,
    wire: Vec<u8>,
    reference: [u8; KEY_PACKAGE_REF_LEN],
    user_id: [u8; 16],
    device_id: [u8; 16],
    trust_version: u64,
}

#[cfg(not(target_arch = "wasm32"))]
impl IssuedKeyPackage {
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn reference(&self) -> &[u8; 32] {
        &self.reference
    }
}

/// Issue one ordinary MLS KeyPackage signed by an externally held synchronous
/// device identity signer. No raw identity secret or private key enters Rust.
///
/// Trust and canonical IDs are validated, the credential is derived from the
/// trusted public key, and the fixed seven-day lifetime comes from local
/// `SystemTime`. The signer wrapper bounds every MLS payload, requires 64-byte
/// Ed25519 signatures, and verifies them strictly against the trusted key. The
/// result holds its own private in-memory OpenMLS provider and only exposes
/// public wire bytes and the standard OpenMLS hash reference.
#[cfg(not(target_arch = "wasm32"))]
pub fn issue_key_package(
    trust: &TrustAcceptor,
    expected_user_id: [u8; 16],
    expected_device_id: [u8; 16],
    signer: &impl Signer,
) -> Result<IssuedKeyPackage, KeyPackageError> {
    let trusted_public_key =
        trusted_device_public_key(trust, expected_user_id, expected_device_id)?;
    let trust_version = trust.state().ok_or(KeyPackageError::InvalidTrust)?.version;
    if signer.signature_scheme() != CIPHERSUITE.signature_algorithm() {
        return Err(KeyPackageError::UnsupportedSignatureScheme);
    }
    let verifying_key =
        VerifyingKey::from_bytes(&trusted_public_key).map_err(|_| KeyPackageError::InvalidTrust)?;
    if verifying_key.is_weak() || verifying_key.to_bytes() != trusted_public_key {
        return Err(KeyPackageError::InvalidTrust);
    }

    let now = local_unix_seconds()?;
    let not_after = now
        .checked_add(KEY_PACKAGE_ISSUE_LIFETIME_SECONDS)
        .ok_or(KeyPackageError::InvalidLifetime)?;
    let provider = OpenMlsRustCrypto::default();
    let fingerprint = provider
        .crypto()
        .hash(CIPHERSUITE.hash_algorithm(), &trusted_public_key)
        .map_err(|_| KeyPackageError::Rejected)?;
    if fingerprint.len() != KEY_PACKAGE_REF_LEN {
        return Err(KeyPackageError::Rejected);
    }
    let mut credential_bytes =
        Vec::with_capacity(CREDENTIAL_DOMAIN.len() + 16 + 16 + fingerprint.len());
    credential_bytes.extend_from_slice(CREDENTIAL_DOMAIN);
    credential_bytes.extend_from_slice(&expected_user_id);
    credential_bytes.extend_from_slice(&expected_device_id);
    credential_bytes.extend_from_slice(&fingerprint);
    let credential = CredentialWithKey {
        credential: BasicCredential::new(credential_bytes).into(),
        signature_key: trusted_public_key.as_slice().into(),
    };
    let wrapped_signer = VerifiedSigner {
        inner: signer,
        verifying_key,
        max_payload_size: MAX_SIGNER_PAYLOAD_SIZE,
    };
    let bundle = KeyPackage::builder()
        .key_package_lifetime(Lifetime::init(now, not_after))
        .leaf_node_capabilities(crate::room_context::room_context_capabilities())
        .build(CIPHERSUITE, &provider, &wrapped_signer, credential)
        .map_err(|_| KeyPackageError::Rejected)?;
    if bundle.key_package().last_resort() {
        return Err(KeyPackageError::Rejected);
    }
    let wire = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|_| KeyPackageError::Rejected)?;
    if wire.is_empty() || wire.len() > MAX_KEY_PACKAGE_SIZE {
        return Err(KeyPackageError::InvalidInput);
    }
    let verified = validate_key_package(
        trust,
        expected_user_id,
        expected_device_id,
        &wire,
        local_unix_seconds()?,
    )?;
    if verified.key_package().last_resort() {
        return Err(KeyPackageError::Rejected);
    }
    if !verified_key_package_supports_room_context(&verified) {
        return Err(KeyPackageError::Rejected);
    }
    let reference = verified
        .key_package()
        .hash_ref(provider.crypto())
        .map_err(|_| KeyPackageError::Rejected)?;
    let reference_bytes = reference.as_slice();
    if reference_bytes.len() != KEY_PACKAGE_REF_LEN {
        return Err(KeyPackageError::Rejected);
    }
    let mut reference_array = [0u8; KEY_PACKAGE_REF_LEN];
    reference_array.copy_from_slice(reference_bytes);
    Ok(IssuedKeyPackage {
        _provider: provider,
        wire,
        reference: reference_array,
        user_id: expected_user_id,
        device_id: expected_device_id,
        trust_version,
    })
}

/// Authenticated encrypted storage record error. Every variant has a fixed
/// generic display message and never echoes keys, trust bytes, or record data.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedKeyPackageError {
    InvalidInput,
    InvalidTrust,
    IdentityMismatch,
    AuthenticationFailed,
    Rejected,
}

#[cfg(not(target_arch = "wasm32"))]
impl fmt::Display for SealedKeyPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid sealed key package input",
            Self::InvalidTrust => "invalid trust state",
            Self::IdentityMismatch => "key package identity mismatch",
            Self::AuthenticationFailed => "sealed key package authentication failed",
            Self::Rejected => "sealed key package rejected",
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::error::Error for SealedKeyPackageError {}

#[cfg(not(target_arch = "wasm32"))]
fn checked_reference(reference: &[u8]) -> Result<[u8; KEY_PACKAGE_REF_LEN], SealedKeyPackageError> {
    if reference.len() != KEY_PACKAGE_REF_LEN {
        return Err(SealedKeyPackageError::Rejected);
    }
    let mut bytes = [0u8; KEY_PACKAGE_REF_LEN];
    bytes.copy_from_slice(reference);
    Ok(bytes)
}

#[cfg(not(target_arch = "wasm32"))]
fn map_sealed_validation_error(error: KeyPackageError) -> SealedKeyPackageError {
    match error {
        KeyPackageError::InvalidTrust => SealedKeyPackageError::InvalidTrust,
        KeyPackageError::IdentityMismatch => SealedKeyPackageError::IdentityMismatch,
        _ => SealedKeyPackageError::Rejected,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn build_record_aad(
    version: u8,
    scope: &[u8; 32],
    user_id: &[u8; 16],
    device_id: &[u8; 16],
    trust_version: u64,
    reference: &[u8; 32],
) -> [u8; RECORD_AAD_SIZE] {
    let mut aad = [0u8; RECORD_AAD_SIZE];
    let mut offset = 0usize;
    for part in [
        RECORD_AAD_DOMAIN,
        &[version][..],
        &scope[..],
        &user_id[..],
        &device_id[..],
        &trust_version.to_be_bytes()[..],
        &reference[..],
    ] {
        aad[offset..offset + part.len()].copy_from_slice(part);
        offset += part.len();
    }
    debug_assert_eq!(offset, RECORD_AAD_SIZE);
    aad
}

/// Opaque authenticated encrypted KeyPackage storage record. It deliberately
/// has no `Clone` or `Debug` implementation and no plaintext accessor.
#[cfg(not(target_arch = "wasm32"))]
pub struct SealedKeyPackageRecord {
    bytes: Vec<u8>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SealedKeyPackageRecord {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Opaque restored KeyPackage handle. It owns a fresh private OpenMLS
/// provider, exposes only public wire bytes and hash reference, and is
/// intentionally not `Clone` or `Debug`.
#[cfg(not(target_arch = "wasm32"))]
pub struct RestoredKeyPackage {
    _provider: OpenMlsRustCrypto,
    wire: Vec<u8>,
    reference: [u8; KEY_PACKAGE_REF_LEN],
}

#[cfg(not(target_arch = "wasm32"))]
impl RestoredKeyPackage {
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn reference(&self) -> &[u8; KEY_PACKAGE_REF_LEN] {
        &self.reference
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl IssuedKeyPackage {
    /// Seal this issued ordinary KeyPackage into an authenticated encrypted
    /// storage record. This consumes the in-memory issuance handle.
    ///
    /// The package is revalidated against the currently accepted trust state,
    /// the exact issuance trust version, the expected canonical IDs, and the
    /// actual local clock before the typed OpenMLS bundle is serialized.
    /// `storage_key` is a caller-protected 32-byte storage wrapping key, not
    /// the device identity key. `scope` is a nonzero opaque 32-byte hash of
    /// the local server/account namespace. The returned record contains only
    /// the version byte, fresh random 96-bit nonce, and AES-256-GCM ciphertext.
    pub fn seal(
        self,
        trust: &TrustAcceptor,
        expected_user_id: [u8; 16],
        expected_device_id: [u8; 16],
        storage_key: [u8; 32],
        scope: [u8; 32],
    ) -> Result<SealedKeyPackageRecord, SealedKeyPackageError> {
        let storage_key = Zeroizing::new(storage_key);
        if scope == [0u8; 32] {
            return Err(SealedKeyPackageError::InvalidInput);
        }
        if self.user_id == [0u8; 16]
            || self.device_id == [0u8; 16]
            || expected_user_id != self.user_id
            || expected_device_id != self.device_id
        {
            return Err(SealedKeyPackageError::IdentityMismatch);
        }
        let state = trust.state().ok_or(SealedKeyPackageError::InvalidTrust)?;
        if state.version != self.trust_version || state.user_id != self.user_id {
            return Err(SealedKeyPackageError::InvalidTrust);
        }

        let now = local_unix_seconds().map_err(|_| SealedKeyPackageError::InvalidInput)?;
        let verified =
            validate_key_package(trust, expected_user_id, expected_device_id, &self.wire, now)
                .map_err(map_sealed_validation_error)?;
        if verified.key_package().last_resort() {
            return Err(SealedKeyPackageError::Rejected);
        }
        let reference = verified
            .key_package()
            .hash_ref(self._provider.crypto())
            .map_err(|_| SealedKeyPackageError::Rejected)?;
        if checked_reference(reference.as_slice())? != self.reference {
            return Err(SealedKeyPackageError::Rejected);
        }

        // Fetch only the typed bundle through OpenMLS' stable typed storage
        // provider API, keyed by the validated canonical hash reference.
        let bundle: KeyPackageBundle = self
            ._provider
            .storage()
            .key_package(&reference)
            .map_err(|_| SealedKeyPackageError::Rejected)?
            .ok_or(SealedKeyPackageError::Rejected)?;
        let bundle_reference = bundle
            .key_package()
            .hash_ref(self._provider.crypto())
            .map_err(|_| SealedKeyPackageError::Rejected)?;
        let bundle_wire = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| SealedKeyPackageError::Rejected)?;
        if checked_reference(bundle_reference.as_slice())? != self.reference
            || bundle_wire != self.wire
            || bundle.key_package().last_resort()
        {
            return Err(SealedKeyPackageError::Rejected);
        }

        let mut plaintext = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *plaintext, &bundle)
            .map_err(|_| SealedKeyPackageError::Rejected)?;
        if plaintext.is_empty() || plaintext.len() > MAX_RECORD_PLAINTEXT_SIZE {
            return Err(SealedKeyPackageError::InvalidInput);
        }

        let mut rng = OsRng;
        let mut nonce = [0u8; RECORD_NONCE_LEN];
        rng.try_fill_bytes(&mut nonce)
            .map_err(|_| SealedKeyPackageError::InvalidInput)?;
        let aad = build_record_aad(
            RECORD_VERSION,
            &scope,
            &expected_user_id,
            &expected_device_id,
            state.version,
            &self.reference,
        );
        let cipher = Aes256Gcm::new_from_slice(&storage_key[..])
            .map_err(|_| SealedKeyPackageError::InvalidInput)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext[..],
                    aad: &aad,
                },
            )
            .map_err(|_| SealedKeyPackageError::Rejected)?;
        if ciphertext.is_empty() || ciphertext.len() > MAX_RECORD_SIZE - RECORD_HEADER_LEN {
            return Err(SealedKeyPackageError::InvalidInput);
        }

        let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + ciphertext.len());
        bytes.push(RECORD_VERSION);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ciphertext);
        Ok(SealedKeyPackageRecord { bytes })
    }
}

/// Restore an authenticated encrypted storage record into a fresh private
/// OpenMLS provider. The caller supplies the locally protected wrapping key,
/// nonzero local server/account scope hash, expected canonical user/device and
/// hash reference and accepted trust state; the local system clock is used.
///
/// The record is authenticated before any serde decoding. Only a typed
/// validated ordinary KeyPackageBundle with the expected canonical hash
/// reference is stored in the new provider. This codec alone does not prevent
/// replay of a saved valid record across restarts; platform storage must own
/// single-owner locking and atomic durable consume+journal before use.
#[cfg(not(target_arch = "wasm32"))]
pub fn restore_key_package(
    record: &[u8],
    storage_key: [u8; 32],
    scope: [u8; 32],
    trust: &TrustAcceptor,
    expected_user_id: [u8; 16],
    expected_device_id: [u8; 16],
    expected_reference: [u8; KEY_PACKAGE_REF_LEN],
) -> Result<RestoredKeyPackage, SealedKeyPackageError> {
    let now = local_unix_seconds().map_err(|_| SealedKeyPackageError::InvalidInput)?;
    let storage_key = Zeroizing::new(storage_key);
    if scope == [0u8; 32] || expected_reference == [0u8; KEY_PACKAGE_REF_LEN] {
        return Err(SealedKeyPackageError::InvalidInput);
    }
    if expected_user_id == [0u8; 16] || expected_device_id == [0u8; 16] {
        return Err(SealedKeyPackageError::IdentityMismatch);
    }
    if record.len() < RECORD_OVERHEAD + 1 || record.len() > MAX_RECORD_SIZE {
        return Err(SealedKeyPackageError::InvalidInput);
    }
    if record[0] != RECORD_VERSION {
        return Err(SealedKeyPackageError::InvalidInput);
    }
    let state = trust.state().ok_or(SealedKeyPackageError::InvalidTrust)?;
    let version = state.version;
    let aad = build_record_aad(
        record[0],
        &scope,
        &expected_user_id,
        &expected_device_id,
        version,
        &expected_reference,
    );
    let nonce = &record[1..RECORD_HEADER_LEN];
    let cipher = Aes256Gcm::new_from_slice(&storage_key[..])
        .map_err(|_| SealedKeyPackageError::InvalidInput)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: &record[RECORD_HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| SealedKeyPackageError::AuthenticationFailed)?,
    );
    if plaintext.is_empty() || plaintext.len() > MAX_RECORD_PLAINTEXT_SIZE {
        return Err(SealedKeyPackageError::InvalidInput);
    }

    let bundle: KeyPackageBundle =
        serde_json::from_slice(&plaintext[..]).map_err(|_| SealedKeyPackageError::Rejected)?;
    if bundle.key_package().last_resort() {
        return Err(SealedKeyPackageError::Rejected);
    }
    let wire = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|_| SealedKeyPackageError::Rejected)?;
    if wire.is_empty() || wire.len() > MAX_KEY_PACKAGE_SIZE {
        return Err(SealedKeyPackageError::InvalidInput);
    }
    let verified = validate_key_package(trust, expected_user_id, expected_device_id, &wire, now)
        .map_err(map_sealed_validation_error)?;
    if verified.key_package().last_resort() {
        return Err(SealedKeyPackageError::Rejected);
    }

    let provider = OpenMlsRustCrypto::default();
    let hash_ref = verified
        .key_package()
        .hash_ref(provider.crypto())
        .map_err(|_| SealedKeyPackageError::Rejected)?;
    if checked_reference(hash_ref.as_slice())? != expected_reference {
        return Err(SealedKeyPackageError::Rejected);
    }
    let bundle_reference = bundle
        .key_package()
        .hash_ref(provider.crypto())
        .map_err(|_| SealedKeyPackageError::Rejected)?;
    if checked_reference(bundle_reference.as_slice())? != expected_reference {
        return Err(SealedKeyPackageError::Rejected);
    }
    provider
        .storage()
        .write_key_package(&hash_ref, &bundle)
        .map_err(|_| SealedKeyPackageError::Rejected)?;

    Ok(RestoredKeyPackage {
        _provider: provider,
        wire,
        reference: expected_reference,
    })
}

/// Synchronous native callback for Ed25519 signing of the exact MLS signing
/// payload built by the native KeyPackage issuer.
///
/// Returning `None` refuses signing. The adapter bounds the payload before
/// invoking the callback and strictly verifies every returned 64-byte
/// signature against the active trusted device public key before any record is
/// produced.
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export(callback_interface)]
pub trait KeyPackageSigner: Send + Sync {
    fn sign(&self, payload: Vec<u8>) -> Option<Vec<u8>>;
}

#[cfg(not(target_arch = "wasm32"))]
struct CallbackSigner<'a> {
    callback: &'a dyn KeyPackageSigner,
}

#[cfg(not(target_arch = "wasm32"))]
impl Signer for CallbackSigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.len() > MAX_SIGNER_PAYLOAD_SIZE {
            return Err(SignerError::InvalidSignature);
        }
        let signature = self
            .callback
            .sign(payload.to_vec())
            .ok_or(SignerError::SigningError)?;
        if signature.len() != ED25519_SIGNATURE_LEN {
            return Err(SignerError::InvalidSignature);
        }
        Ok(signature)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        CIPHERSUITE.signature_algorithm()
    }
}

/// Public output of one native KeyPackage issue+seal operation.
///
/// `sealed` is opaque authenticated ciphertext; no private key, provider,
/// plaintext or restore handle crosses this interface.
#[cfg(not(target_arch = "wasm32"))]
#[derive(uniffi::Record)]
pub struct IssuedKeyPackageRecord {
    pub wire: Vec<u8>,
    pub reference: String,
    pub trust_version: String,
    pub sealed: Vec<u8>,
}

/// Typed binding error with a fixed generic message. It never echoes inputs,
/// trust state, keys, signatures or payloads.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum KeyPackageIssueError {
    Rejected,
}

#[cfg(not(target_arch = "wasm32"))]
impl fmt::Display for KeyPackageIssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => f.write_str("key package issue rejected"),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::error::Error for KeyPackageIssueError {}

/// Issue and seal one ordinary MLS KeyPackage for the active trusted device
/// through an externally held synchronous Ed25519 signing callback.
///
/// `state_json` must be the caller's protected accepted local TrustState, not
/// remote input. Canonical lowercase user/device UUIDs, a nonzero opaque
/// 32-byte server/account scope, a caller-protected 32-byte wrapping key (not
/// the identity key) and the signing callback are validated before the signer
/// is invoked. The local clock supplies the fixed issuance lifetime. The
/// result contains only public wire/reference/trust-version fields and the
/// opaque sealed record, and is returned only after native sealing succeeds.
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
pub fn issue_sealed_key_package(
    state_json: &str,
    expected_user_id: &str,
    expected_device_id: &str,
    scope: Vec<u8>,
    wrapping_key: Vec<u8>,
    signer: Box<dyn KeyPackageSigner>,
) -> Result<IssuedKeyPackageRecord, KeyPackageIssueError> {
    let wrapping_key = Zeroizing::new(wrapping_key);
    if wrapping_key.len() != 32 {
        return Err(KeyPackageIssueError::Rejected);
    }
    let scope: [u8; 32] = scope
        .try_into()
        .map_err(|_| KeyPackageIssueError::Rejected)?;
    if scope == [0u8; 32] {
        return Err(KeyPackageIssueError::Rejected);
    }
    let mut wrapping_key_bytes = [0u8; 32];
    wrapping_key_bytes.copy_from_slice(&wrapping_key);
    let wrapping_key_bytes = Zeroizing::new(wrapping_key_bytes);

    let trust =
        TrustAcceptor::from_state_json(state_json).map_err(|_| KeyPackageIssueError::Rejected)?;
    let expected_user_id =
        decode_uuid(expected_user_id).map_err(|_| KeyPackageIssueError::Rejected)?;
    let expected_device_id =
        decode_uuid(expected_device_id).map_err(|_| KeyPackageIssueError::Rejected)?;
    let callback_signer = CallbackSigner {
        callback: signer.as_ref(),
    };
    let issued = issue_key_package(
        &trust,
        expected_user_id,
        expected_device_id,
        &callback_signer,
    )
    .map_err(|_| KeyPackageIssueError::Rejected)?;
    let wire = issued.wire().to_vec();
    let reference = hex::encode(issued.reference());
    let trust_version = trust
        .state()
        .map(|state| state.version.to_string())
        .ok_or(KeyPackageIssueError::Rejected)?;
    let sealed = issued
        .seal(
            &trust,
            expected_user_id,
            expected_device_id,
            *wrapping_key_bytes,
            scope,
        )
        .map_err(|_| KeyPackageIssueError::Rejected)?;
    Ok(IssuedKeyPackageRecord {
        wire,
        reference,
        trust_version,
        sealed: sealed.as_bytes().to_vec(),
    })
}

/// Typed binding error with a fixed generic display message. It never echoes
/// input bytes, keys, trust state, or validation details.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum KeyPackageMetadataError {
    InvalidKeyPackage(String),
}

impl fmt::Display for KeyPackageMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyPackage(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for KeyPackageMetadataError {}

fn key_package_metadata_error() -> KeyPackageMetadataError {
    KeyPackageMetadataError::InvalidKeyPackage("invalid key package".to_string())
}

#[derive(Serialize)]
struct KeyPackageMetadataJson {
    r#ref: String,
    user_id: String,
    device_id: String,
    trust_version: String,
    ciphersuite: u16,
    not_before: String,
    not_after: String,
    last_resort: bool,
}

fn lowercase_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_key_package_hex(input: &str) -> Result<Vec<u8>, KeyPackageMetadataError> {
    let encoded = input.as_bytes();
    if encoded.is_empty() || encoded.len() > MAX_KEY_PACKAGE_SIZE * 2 || encoded.len() % 2 != 0 {
        return Err(key_package_metadata_error());
    }
    let mut decoded = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.chunks_exact(2) {
        let high = lowercase_hex_nibble(pair[0]).ok_or_else(key_package_metadata_error)?;
        let low = lowercase_hex_nibble(pair[1]).ok_or_else(key_package_metadata_error)?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

/// Validate a caller-supplied KeyPackage against accepted local TrustState and
/// return only its public MLS hash reference and metadata as canonical JSON.
///
/// `state_json` must be the caller's protected accepted TrustState, never
/// remote wire input or TOFU. This is not room membership authorization, a
/// consumption record, or a Welcome binding.
#[uniffi::export]
pub fn key_package_metadata(
    state_json: &str,
    expected_user_id: &str,
    expected_device_id: &str,
    key_package_hex: &str,
    now: u64,
) -> Result<String, KeyPackageMetadataError> {
    let trust =
        TrustAcceptor::from_state_json(state_json).map_err(|_| key_package_metadata_error())?;
    let user_id = decode_uuid(expected_user_id).map_err(|_| key_package_metadata_error())?;
    let device_id = decode_uuid(expected_device_id).map_err(|_| key_package_metadata_error())?;
    let key_package_bytes = decode_key_package_hex(key_package_hex)?;
    let verified = validate_key_package(&trust, user_id, device_id, &key_package_bytes, now)
        .map_err(|_| key_package_metadata_error())?;

    let provider = OpenMlsRustCrypto::default();
    let reference = verified
        .key_package()
        .hash_ref(provider.crypto())
        .map_err(|_| key_package_metadata_error())?;
    let reference_bytes = reference.as_slice();
    if reference_bytes.len() != KEY_PACKAGE_REF_LEN {
        return Err(key_package_metadata_error());
    }
    let lifetime = verified.key_package().life_time();
    let trust_version = trust
        .state()
        .map(|state| state.version.to_string())
        .ok_or_else(key_package_metadata_error)?;
    let metadata = KeyPackageMetadataJson {
        r#ref: hex::encode(reference_bytes),
        user_id: Uuid::from_bytes(verified.user_id()).to_string(),
        device_id: Uuid::from_bytes(verified.device_id()).to_string(),
        trust_version,
        ciphersuite: CIPHERSUITE_ID,
        not_before: lifetime.not_before().to_string(),
        not_after: lifetime.not_after().to_string(),
        last_resort: verified.key_package().last_resort(),
    };
    serde_json::to_string(&metadata).map_err(|_| key_package_metadata_error())
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_arch = "wasm32"))]
    use super::verified_key_package_supports_room_context;
    use super::{
        CIPHERSUITE, KeyPackageError, KeyPackageMetadataError, MAX_KEY_PACKAGE_LIFETIME_SECONDS,
        MIN_KEY_PACKAGE_REMAINING_SECONDS, key_package_metadata, validate_key_package,
    };
    use crate::device_identity::{DeviceEntry, MAX_WIRE_BYTES, TrustAcceptor};
    use crate::group::MAX_KEY_PACKAGE_SIZE;
    use crate::room_context::ROOM_CONTEXT_EXTENSION_ID;
    use openmls::prelude::{
        BasicCredential, Ciphersuite, CredentialWithKey, ExtensionType, KeyPackage, KeyPackageIn,
        Lifetime, OpenMlsCrypto, OpenMlsProvider, ProtocolVersion,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use tls_codec::{Deserialize as _, Serialize as _};
    use uuid::Uuid;

    const DAY: u64 = 24 * 60 * 60;

    struct Fixture {
        user: [u8; 16],
        device: [u8; 16],
        signer: SignatureKeyPair,
        base: u64,
    }

    impl Fixture {
        fn new() -> Self {
            let mut user = [0u8; 16];
            user[0] = 0x11;
            user[15] = 1;
            let mut device = [0u8; 16];
            device[0] = 0x22;
            device[15] = 2;
            let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
            let base = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            Self {
                user,
                device,
                signer,
                base,
            }
        }

        fn public_key(&self) -> [u8; 32] {
            public_key_bytes(&self.signer)
        }

        fn credential(&self) -> Vec<u8> {
            canonical_credential(self.user, self.device, self.public_key())
        }

        fn lifetime(&self) -> Lifetime {
            Lifetime::init(self.base, self.base + MAX_KEY_PACKAGE_LIFETIME_SECONDS)
        }

        fn package(&self) -> Vec<u8> {
            build_key_package(&self.signer, self.credential(), self.lifetime())
        }

        fn trust(&self) -> TrustAcceptor {
            trust_with(self.user, vec![entry(self.device, &self.signer, false)])
        }
    }

    fn public_key_bytes(signer: &SignatureKeyPair) -> [u8; 32] {
        let mut key = [0u8; 32];
        key.copy_from_slice(signer.public());
        key
    }

    fn entry(device_id: [u8; 16], signer: &SignatureKeyPair, revoked: bool) -> DeviceEntry {
        DeviceEntry {
            device_id,
            public_key: public_key_bytes(signer),
            revoked,
        }
    }

    fn trust_with(user_id: [u8; 16], entries: Vec<DeviceEntry>) -> TrustAcceptor {
        TrustAcceptor::from_explicit_trust(user_id, 1, entries).unwrap()
    }

    fn trust_with_version(
        user_id: [u8; 16],
        version: u64,
        entries: Vec<DeviceEntry>,
    ) -> TrustAcceptor {
        TrustAcceptor::from_explicit_trust(user_id, version, entries).unwrap()
    }

    fn canonical_credential(
        user_id: [u8; 16],
        device_id: [u8; 16],
        public_key: [u8; 32],
    ) -> Vec<u8> {
        let provider = OpenMlsRustCrypto::default();
        let fingerprint = provider
            .crypto()
            .hash(CIPHERSUITE.hash_algorithm(), &public_key)
            .unwrap();
        let mut credential = Vec::new();
        credential.extend_from_slice(b"vault-device-v1");
        credential.extend_from_slice(&user_id);
        credential.extend_from_slice(&device_id);
        credential.extend_from_slice(&fingerprint);
        credential
    }

    fn try_build_key_package(
        suite: Ciphersuite,
        signer: &SignatureKeyPair,
        credential_bytes: Vec<u8>,
        lifetime: Lifetime,
    ) -> Result<Vec<u8>, ()> {
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage()).map_err(|_| ())?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(credential_bytes).into(),
            signature_key: signer.public().into(),
        };
        let bundle = KeyPackage::builder()
            .key_package_lifetime(lifetime)
            .build(suite, &provider, signer, credential)
            .map_err(|_| ())?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| ())
    }

    fn build_key_package_with(
        suite: Ciphersuite,
        signer: &SignatureKeyPair,
        credential_bytes: Vec<u8>,
        lifetime: Lifetime,
    ) -> Vec<u8> {
        try_build_key_package(suite, signer, credential_bytes, lifetime).unwrap()
    }

    fn build_key_package(
        signer: &SignatureKeyPair,
        credential_bytes: Vec<u8>,
        lifetime: Lifetime,
    ) -> Vec<u8> {
        build_key_package_with(CIPHERSUITE, signer, credential_bytes, lifetime)
    }

    fn assert_reject(
        trust: &TrustAcceptor,
        user_id: [u8; 16],
        device_id: [u8; 16],
        bytes: &[u8],
        now: u64,
        expected: KeyPackageError,
    ) {
        let result = validate_key_package(trust, user_id, device_id, bytes, now);
        assert_eq!(result.err(), Some(expected));
    }

    #[test]
    fn accepts_canonical_trusted_key_package_without_mutating_trust() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let before = trust.state().cloned();
        let bytes = fixture.package();

        let verified = validate_key_package(&trust, user, device, &bytes, base).unwrap();
        assert_eq!(verified.user_id(), user);
        assert_eq!(verified.device_id(), device);
        assert_eq!(trust.state().cloned(), before);
    }

    #[test]
    fn legacy_valid_package_is_accepted_but_lacks_room_context_capability() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let legacy = fixture.package();

        let verified = validate_key_package(&trust, user, device, &legacy, base).unwrap();
        assert!(!verified.key_package().last_resort());
        assert!(
            !verified
                .key_package()
                .leaf_node()
                .capabilities()
                .extensions()
                .contains(&ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID))
        );
        #[cfg(not(target_arch = "wasm32"))]
        assert!(!verified_key_package_supports_room_context(&verified));
    }

    #[test]
    fn rejects_missing_or_wrong_trust_user_and_nil_ids() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let bytes = fixture.package();

        let empty = TrustAcceptor::empty();
        assert_reject(
            &empty,
            user,
            device,
            &bytes,
            base,
            KeyPackageError::InvalidTrust,
        );
        let mut other_user = [0u8; 16];
        other_user[0] = 0x33;
        assert_reject(
            &trust,
            other_user,
            device,
            &bytes,
            base,
            KeyPackageError::IdentityMismatch,
        );
        assert_reject(
            &trust,
            [0u8; 16],
            device,
            &bytes,
            base,
            KeyPackageError::IdentityMismatch,
        );
        assert_reject(
            &trust,
            user,
            [0u8; 16],
            &bytes,
            base,
            KeyPackageError::IdentityMismatch,
        );
    }

    #[test]
    fn rejects_unknown_and_revoked_devices() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let bytes = fixture.package();

        let mut unknown_device = device;
        unknown_device[15] = 9;
        assert_reject(
            &trust,
            user,
            unknown_device,
            &bytes,
            base,
            KeyPackageError::UnknownDevice,
        );
        let revoked = trust_with(user, vec![entry(device, &fixture.signer, true)]);
        assert_reject(
            &revoked,
            user,
            device,
            &bytes,
            base,
            KeyPackageError::RevokedDevice,
        );
    }

    #[test]
    fn rejects_packages_for_wrong_user_or_device() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();

        let mut other_user = user;
        other_user[15] = 8;
        let wrong_user = canonical_credential(other_user, device, fixture.public_key());
        let wrong_user_bytes = build_key_package(&fixture.signer, wrong_user, fixture.lifetime());
        assert_reject(
            &trust,
            user,
            device,
            &wrong_user_bytes,
            base,
            KeyPackageError::InvalidCredential,
        );

        let mut other_device = device;
        other_device[15] = 7;
        let wrong_device = canonical_credential(user, other_device, fixture.public_key());
        let wrong_device_bytes =
            build_key_package(&fixture.signer, wrong_device, fixture.lifetime());
        assert_reject(
            &trust,
            user,
            device,
            &wrong_device_bytes,
            base,
            KeyPackageError::InvalidCredential,
        );
        assert_reject(
            &trust,
            user,
            other_device,
            &wrong_device_bytes,
            base,
            KeyPackageError::UnknownDevice,
        );
    }

    #[test]
    fn rejects_independently_signed_impostor_with_copied_credential() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let impostor = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
        let bytes = build_key_package(&impostor, fixture.credential(), fixture.lifetime());

        assert_reject(
            &trust,
            user,
            device,
            &bytes,
            base,
            KeyPackageError::InvalidSignatureKey,
        );
    }

    #[test]
    fn rejects_wrong_public_key_fingerprint() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let other = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
        let credential = canonical_credential(user, device, public_key_bytes(&other));
        let bytes = build_key_package(&fixture.signer, credential, fixture.lifetime());

        assert_reject(
            &trust,
            user,
            device,
            &bytes,
            base,
            KeyPackageError::InvalidCredential,
        );
    }

    #[test]
    fn rejects_old_pair_spike_credential_and_noncanonical_bytes() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();

        let spike = build_key_package(&fixture.signer, device.to_vec(), fixture.lifetime());
        assert_reject(
            &trust,
            user,
            device,
            &spike,
            base,
            KeyPackageError::InvalidCredential,
        );

        let mut extended = fixture.credential();
        extended.push(0);
        let extended_bytes = build_key_package(&fixture.signer, extended, fixture.lifetime());
        assert_reject(
            &trust,
            user,
            device,
            &extended_bytes,
            base,
            KeyPackageError::InvalidCredential,
        );

        let canonical = fixture.credential();
        let mut wrong_domain = b"vault-device-v2".to_vec();
        wrong_domain.extend_from_slice(&canonical[b"vault-device-v1".len()..]);
        let wrong_domain_bytes =
            build_key_package(&fixture.signer, wrong_domain, fixture.lifetime());
        assert_reject(
            &trust,
            user,
            device,
            &wrong_domain_bytes,
            base,
            KeyPackageError::InvalidCredential,
        );
    }

    #[test]
    fn rejects_malformed_trailing_tampered_and_oversized_packages() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let bytes = fixture.package();

        assert_reject(
            &trust,
            user,
            device,
            &[],
            base,
            KeyPackageError::InvalidInput,
        );
        assert_reject(
            &trust,
            user,
            device,
            b"not a key package",
            base,
            KeyPackageError::InvalidInput,
        );

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_reject(
            &trust,
            user,
            device,
            &trailing,
            base,
            KeyPackageError::InvalidInput,
        );

        let mut truncated = bytes.clone();
        truncated.pop();
        assert_reject(
            &trust,
            user,
            device,
            &truncated,
            base,
            KeyPackageError::InvalidInput,
        );

        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_reject(
            &trust,
            user,
            device,
            &tampered,
            base,
            KeyPackageError::Rejected,
        );

        let oversized = vec![0u8; MAX_KEY_PACKAGE_SIZE + 1];
        assert_reject(
            &trust,
            user,
            device,
            &oversized,
            base,
            KeyPackageError::InvalidInput,
        );
    }

    #[test]
    fn rejects_other_ciphersuites() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let other_suite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
        let bytes = build_key_package_with(
            other_suite,
            &fixture.signer,
            fixture.credential(),
            fixture.lifetime(),
        );

        assert_reject(
            &trust,
            user,
            device,
            &bytes,
            base,
            KeyPackageError::UnsupportedCiphersuite,
        );
    }

    #[test]
    fn enforces_provided_lifetime_window_and_duration_limits() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();

        let max_bytes = fixture.package();
        assert!(validate_key_package(&trust, user, device, &max_bytes, base).is_ok());

        let exact_24h_remaining =
            base + MAX_KEY_PACKAGE_LIFETIME_SECONDS - MIN_KEY_PACKAGE_REMAINING_SECONDS;
        assert!(
            validate_key_package(&trust, user, device, &max_bytes, exact_24h_remaining).is_ok()
        );
        let too_late_remaining = exact_24h_remaining + 1;
        assert_reject(
            &trust,
            user,
            device,
            &max_bytes,
            too_late_remaining,
            KeyPackageError::InvalidLifetime,
        );
        assert_reject(
            &trust,
            user,
            device,
            &max_bytes,
            base + MAX_KEY_PACKAGE_LIFETIME_SECONDS,
            KeyPackageError::InvalidLifetime,
        );
        assert_reject(
            &trust,
            user,
            device,
            &max_bytes,
            base - 1,
            KeyPackageError::InvalidLifetime,
        );

        let too_long = Lifetime::init(base, base + MAX_KEY_PACKAGE_LIFETIME_SECONDS + 1);
        let too_long_bytes = build_key_package(&fixture.signer, fixture.credential(), too_long);
        assert_reject(
            &trust,
            user,
            device,
            &too_long_bytes,
            base,
            KeyPackageError::InvalidLifetime,
        );

        let min_total = Lifetime::init(base, base + DAY);
        let min_total_bytes = build_key_package(&fixture.signer, fixture.credential(), min_total);
        assert!(validate_key_package(&trust, user, device, &min_total_bytes, base).is_ok());

        let too_short = Lifetime::init(base, base + DAY - 1);
        let too_short_bytes = build_key_package(&fixture.signer, fixture.credential(), too_short);
        assert_reject(
            &trust,
            user,
            device,
            &too_short_bytes,
            base,
            KeyPackageError::InvalidLifetime,
        );
    }

    fn metadata_reject(
        state_json: &str,
        user_id: &str,
        device_id: &str,
        key_package_hex: &str,
        now: u64,
    ) {
        let error =
            key_package_metadata(state_json, user_id, device_id, key_package_hex, now).unwrap_err();
        assert_eq!(error.to_string(), "invalid key package");
        assert_eq!(
            error,
            KeyPackageMetadataError::InvalidKeyPackage("invalid key package".to_string())
        );
    }

    #[test]
    fn metadata_returns_canonical_public_ref_and_fields_without_private_material() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let state_json = trust.to_state_json().unwrap();
        let bytes = fixture.package();
        let key_package_hex = hex::encode(&bytes);
        let user_id = Uuid::from_bytes(user).to_string();
        let device_id = Uuid::from_bytes(device).to_string();

        let provider = OpenMlsRustCrypto::default();
        let parsed = KeyPackageIn::tls_deserialize_exact(&bytes)
            .unwrap()
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        let reference = parsed.hash_ref(provider.crypto()).unwrap();
        let reference_bytes = reference.as_slice();
        assert_eq!(reference_bytes.len(), 32);
        let expected_ref = hex::encode(reference_bytes);
        let not_after = base + MAX_KEY_PACKAGE_LIFETIME_SECONDS;
        let expected = format!(
            "{{\"ref\":\"{expected_ref}\",\"user_id\":\"{user_id}\",\"device_id\":\"{device_id}\",\"trust_version\":\"1\",\"ciphersuite\":1,\"not_before\":\"{base}\",\"not_after\":\"{not_after}\",\"last_resort\":false}}"
        );

        let metadata =
            key_package_metadata(&state_json, &user_id, &device_id, &key_package_hex, base)
                .unwrap();
        assert_eq!(metadata, expected);
        assert_eq!(metadata.matches("\"ref\"").count(), 1);
        assert!(!metadata.contains("private"));
        assert!(!metadata.contains("signature"));
        assert!(!metadata.contains("secret"));
    }

    #[test]
    fn metadata_reports_actual_last_resort_extension() {
        let fixture = Fixture::new();
        let provider = OpenMlsRustCrypto::default();
        fixture.signer.store(provider.storage()).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(fixture.credential()).into(),
            signature_key: fixture.signer.public().into(),
        };
        let bundle = KeyPackage::builder()
            .mark_as_last_resort()
            .leaf_node_capabilities(openmls::prelude::Capabilities::new(
                None,
                None,
                Some(&[openmls::prelude::ExtensionType::LastResort]),
                None,
                None,
            ))
            .key_package_lifetime(fixture.lifetime())
            .build(CIPHERSUITE, &provider, &fixture.signer, credential)
            .unwrap();
        let package = bundle.key_package();
        assert!(package.last_resort());
        let bytes = package.tls_serialize_detached().unwrap();
        let metadata = key_package_metadata(
            &fixture.trust().to_state_json().unwrap(),
            &Uuid::from_bytes(fixture.user).to_string(),
            &Uuid::from_bytes(fixture.device).to_string(),
            &hex::encode(bytes),
            fixture.base,
        )
        .unwrap();
        assert!(metadata.contains("\"last_resort\":true"));
    }

    #[test]
    fn metadata_keeps_large_u64_trust_version_and_timestamps_lossless() {
        let fixture = Fixture::new();
        let (user, device) = (fixture.user, fixture.device);
        let version = 9_007_199_254_740_993u64;
        // Upstream OpenMLS independently validates wall-clock lifetime.
        let before = fixture.base;
        let after = before + MAX_KEY_PACKAGE_LIFETIME_SECONDS;
        let trust = trust_with_version(user, version, vec![entry(device, &fixture.signer, false)]);
        let state_json = trust.to_state_json().unwrap();
        let bytes = build_key_package(
            &fixture.signer,
            fixture.credential(),
            Lifetime::init(before, after),
        );
        let user_id = Uuid::from_bytes(user).to_string();
        let device_id = Uuid::from_bytes(device).to_string();
        let metadata = key_package_metadata(
            &state_json,
            &user_id,
            &device_id,
            &hex::encode(&bytes),
            before,
        )
        .unwrap();
        assert!(metadata.contains(&format!("\"trust_version\":\"{version}\"")));
        assert!(metadata.contains(&format!("\"not_before\":\"{before}\"")));
        assert!(metadata.contains(&format!("\"not_after\":\"{after}\"")));
    }

    #[test]
    fn metadata_rejects_wrong_trust_identity_lifetime_and_malformed_input() {
        let fixture = Fixture::new();
        let (user, device, base) = (fixture.user, fixture.device, fixture.base);
        let trust = fixture.trust();
        let state_json = trust.to_state_json().unwrap();
        let bytes = fixture.package();
        let key_hex = hex::encode(&bytes);
        let user_id = Uuid::from_bytes(user).to_string();
        let device_id = Uuid::from_bytes(device).to_string();
        let mut other_user_bytes = user;
        other_user_bytes[15] = 9;
        let other_user_id = Uuid::from_bytes(other_user_bytes).to_string();
        let mut other_device_bytes = device;
        other_device_bytes[15] = 9;
        let other_device_id = Uuid::from_bytes(other_device_bytes).to_string();

        metadata_reject(&state_json, &other_user_id, &device_id, &key_hex, base);
        metadata_reject(&state_json, &user_id, &other_device_id, &key_hex, base);
        metadata_reject(
            &state_json,
            "00000000-0000-0000-0000-000000000000",
            &device_id,
            &key_hex,
            base,
        );
        metadata_reject(
            &state_json,
            &format!("{}A", &user_id[..user_id.len() - 1]),
            &device_id,
            &key_hex,
            base,
        );
        metadata_reject(
            &state_json,
            &user_id.replace('-', ""),
            &device_id,
            &key_hex,
            base,
        );

        let revoked_state = trust_with(user, vec![entry(device, &fixture.signer, true)])
            .to_state_json()
            .unwrap();
        metadata_reject(&revoked_state, &user_id, &device_id, &key_hex, base);
        let wrong_user_trust = trust_with(
            other_user_bytes,
            vec![entry(device, &fixture.signer, false)],
        )
        .to_state_json()
        .unwrap();
        metadata_reject(&wrong_user_trust, &user_id, &device_id, &key_hex, base);
        let unknown_device_trust = trust_with(
            user,
            vec![entry(other_device_bytes, &fixture.signer, false)],
        )
        .to_state_json()
        .unwrap();
        metadata_reject(&unknown_device_trust, &user_id, &device_id, &key_hex, base);
        let oversized_state = " ".repeat(MAX_WIRE_BYTES * 4 + 1);
        for invalid_state in ["", "not json", "{}", oversized_state.as_str()] {
            metadata_reject(invalid_state, &user_id, &device_id, &key_hex, base);
        }

        let wrong_user_package = build_key_package(
            &fixture.signer,
            canonical_credential(other_user_bytes, device, fixture.public_key()),
            fixture.lifetime(),
        );
        metadata_reject(
            &state_json,
            &user_id,
            &device_id,
            &hex::encode(wrong_user_package),
            base,
        );
        let wrong_device_package = build_key_package(
            &fixture.signer,
            canonical_credential(user, other_device_bytes, fixture.public_key()),
            fixture.lifetime(),
        );
        metadata_reject(
            &state_json,
            &user_id,
            &device_id,
            &hex::encode(wrong_device_package),
            base,
        );
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        metadata_reject(
            &state_json,
            &user_id,
            &device_id,
            &hex::encode(tampered),
            base,
        );
        let expired_now = base + MAX_KEY_PACKAGE_LIFETIME_SECONDS;
        metadata_reject(&state_json, &user_id, &device_id, &key_hex, expired_now);

        let malformed_hex = hex::encode(b"not a key package");
        let odd_hex = &key_hex[..key_hex.len() - 1];
        let uppercase_hex = format!("{}A", &key_hex[..key_hex.len() - 1]);
        let oversized_hex = "00".repeat(MAX_KEY_PACKAGE_SIZE + 1);
        for invalid_hex in [
            "",
            "zz",
            malformed_hex.as_str(),
            odd_hex,
            uppercase_hex.as_str(),
            oversized_hex.as_str(),
        ] {
            metadata_reject(&state_json, &user_id, &device_id, invalid_hex, base);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod issuance {
        use super::super::{
            KEY_PACKAGE_ISSUE_LIFETIME_SECONDS, KeyPackageIssueError, KeyPackageSigner,
            MAX_RECORD_SIZE, MAX_SIGNER_PAYLOAD_SIZE, RECORD_HEADER_LEN, RECORD_NONCE_LEN,
            RECORD_OVERHEAD, RECORD_VERSION, SealedKeyPackageError, VerifiedSigner,
            build_record_aad, issue_key_package, issue_sealed_key_package, local_unix_seconds,
            restore_key_package,
        };
        use super::*;
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};
        use ed25519_dalek::SigningKey;
        use openmls::prelude::{
            MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, RatchetTreeIn, StagedWelcome,
        };
        use openmls_traits::signatures::{Signer as MlsSigner, SignerError};
        use openmls_traits::types::SignatureScheme;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[derive(Clone, Copy)]
        enum SignerBehavior {
            Valid,
            Truncated,
            Malformed,
            Refuse,
        }

        struct TestDeviceSigner {
            key: SigningKey,
            scheme: SignatureScheme,
            behavior: SignerBehavior,
            calls: AtomicUsize,
        }

        impl TestDeviceSigner {
            fn new(key: SigningKey) -> Self {
                Self {
                    key,
                    scheme: CIPHERSUITE.signature_algorithm(),
                    behavior: SignerBehavior::Valid,
                    calls: AtomicUsize::new(0),
                }
            }

            fn with_behavior(key: SigningKey, behavior: SignerBehavior) -> Self {
                Self {
                    behavior,
                    ..Self::new(key)
                }
            }

            fn calls(&self) -> usize {
                self.calls.load(Ordering::SeqCst)
            }
        }

        impl MlsSigner for TestDeviceSigner {
            fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match self.behavior {
                    SignerBehavior::Valid => Ok(ed25519_dalek::Signer::sign(&self.key, payload)
                        .to_bytes()
                        .to_vec()),
                    SignerBehavior::Truncated => {
                        let mut signature = ed25519_dalek::Signer::sign(&self.key, payload)
                            .to_bytes()
                            .to_vec();
                        signature.pop();
                        Ok(signature)
                    }
                    SignerBehavior::Malformed => Ok(vec![0u8; 64]),
                    SignerBehavior::Refuse => Err(SignerError::SigningError),
                }
            }

            fn signature_scheme(&self) -> SignatureScheme {
                self.scheme
            }
        }

        #[derive(Clone, Copy)]
        enum CallbackBehavior {
            Valid,
            Truncated,
            Malformed,
            Refuse,
        }

        struct TestCallbackSigner {
            key: SigningKey,
            behavior: CallbackBehavior,
            calls: Arc<AtomicUsize>,
        }

        impl TestCallbackSigner {
            fn new(key: SigningKey) -> (Self, Arc<AtomicUsize>) {
                Self::with_behavior(key, CallbackBehavior::Valid)
            }

            fn with_behavior(
                key: SigningKey,
                behavior: CallbackBehavior,
            ) -> (Self, Arc<AtomicUsize>) {
                let calls = Arc::new(AtomicUsize::new(0));
                (
                    Self {
                        key,
                        behavior,
                        calls: Arc::clone(&calls),
                    },
                    calls,
                )
            }
        }

        impl KeyPackageSigner for TestCallbackSigner {
            fn sign(&self, payload: Vec<u8>) -> Option<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match self.behavior {
                    CallbackBehavior::Valid => Some(
                        ed25519_dalek::Signer::sign(&self.key, &payload)
                            .to_bytes()
                            .to_vec(),
                    ),
                    CallbackBehavior::Truncated => {
                        let mut signature = ed25519_dalek::Signer::sign(&self.key, &payload)
                            .to_bytes()
                            .to_vec();
                        signature.pop();
                        Some(signature)
                    }
                    CallbackBehavior::Malformed => Some(vec![0u8; 64]),
                    CallbackBehavior::Refuse => None,
                }
            }
        }

        fn signing_key(seed: u8) -> SigningKey {
            let mut bytes = [0u8; 32];
            bytes[0] = seed;
            bytes[31] = seed.wrapping_mul(17).wrapping_add(3);
            SigningKey::from_bytes(&bytes)
        }

        fn public_key_of(key: &SigningKey) -> [u8; 32] {
            key.verifying_key().to_bytes()
        }

        fn entry_for_public(
            device_id: [u8; 16],
            public_key: [u8; 32],
            revoked: bool,
        ) -> DeviceEntry {
            DeviceEntry {
                device_id,
                public_key,
                revoked,
            }
        }

        #[test]
        fn issues_validated_ordinary_package_with_matching_ref_distinctness_and_no_secret_exposure()
        {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x41);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let before = trust.state().cloned();
            let signer = TestDeviceSigner::new(key);
            let before_time = local_unix_seconds().unwrap();
            let issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let after_time = local_unix_seconds().unwrap();

            assert!(!issued.wire().is_empty());
            assert!(issued.wire().len() <= MAX_KEY_PACKAGE_SIZE);
            let verified =
                validate_key_package(&trust, user, device, issued.wire(), after_time).unwrap();
            let lifetime = verified.key_package().life_time();
            assert_eq!(
                lifetime.not_after().checked_sub(lifetime.not_before()),
                Some(KEY_PACKAGE_ISSUE_LIFETIME_SECONDS)
            );
            assert!(lifetime.not_before() >= before_time);
            assert!(lifetime.not_before() <= after_time);
            assert_eq!(verified.key_package().ciphersuite(), CIPHERSUITE);
            assert!(!verified.key_package().last_resort());

            let provider = OpenMlsRustCrypto::default();
            let expected_ref = verified.key_package().hash_ref(provider.crypto()).unwrap();
            let expected_ref: [u8; 32] = expected_ref.as_slice().try_into().unwrap();
            assert_eq!(issued.reference(), &expected_ref);
            assert_eq!(trust.state().cloned(), before);

            let secret = signer.key.to_bytes();
            assert!(
                !issued
                    .wire()
                    .windows(secret.len())
                    .any(|window| window == secret)
            );

            let second = issue_key_package(&trust, user, device, &signer).unwrap();
            assert_ne!(issued.wire(), second.wire());
            assert_ne!(issued.reference(), second.reference());
            assert_eq!(trust.state().cloned(), before);
        }

        #[test]
        fn issued_sealed_and_restored_package_advertise_room_context_capability() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x4a);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let signer = TestDeviceSigner::new(key);
            let storage_key = [0x67; 32];
            let scope = [0x77; 32];
            let room_context = ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID);

            let issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let wire = issued.wire().to_vec();
            let reference = *issued.reference();
            let verified =
                validate_key_package(&trust, user, device, &wire, local_unix_seconds().unwrap())
                    .unwrap();
            assert!(
                verified
                    .key_package()
                    .leaf_node()
                    .capabilities()
                    .extensions()
                    .contains(&room_context)
            );
            assert!(verified_key_package_supports_room_context(&verified));
            assert!(!verified.key_package().last_resort());

            let record = issued
                .seal(&trust, user, device, storage_key, scope)
                .unwrap();
            let restored = restore_key_package(
                record.as_bytes(),
                storage_key,
                scope,
                &trust,
                user,
                device,
                reference,
            )
            .unwrap();
            assert_eq!(restored.wire(), wire.as_slice());
            assert_eq!(restored.reference(), &reference);
            let verified_restored = validate_key_package(
                &trust,
                user,
                device,
                restored.wire(),
                local_unix_seconds().unwrap(),
            )
            .unwrap();
            assert!(
                verified_restored
                    .key_package()
                    .leaf_node()
                    .capabilities()
                    .extensions()
                    .contains(&room_context)
            );
            assert!(verified_key_package_supports_room_context(
                &verified_restored
            ));
            assert!(!verified_restored.key_package().last_resort());
        }

        #[test]
        fn provider_held_package_completes_real_welcome_join_and_is_single_use() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x42);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let signer = TestDeviceSigner::new(key);
            let issued = issue_key_package(&trust, user, device, &signer).unwrap();

            let group_id = [0x77; 16];
            let mut alice = crate::group::Participant::new([0x01; 16]).unwrap();
            alice.create_group(group_id).unwrap();
            let addition = alice.add_recipient(issued.wire()).unwrap();

            let join = |provider: &OpenMlsRustCrypto| -> Result<(), ()> {
                let message =
                    MlsMessageIn::tls_deserialize_exact(&addition.welcome).map_err(|_| ())?;
                let welcome = match message.extract() {
                    MlsMessageBodyIn::Welcome(welcome) => welcome,
                    _ => return Err(()),
                };
                let ratchet_tree =
                    RatchetTreeIn::tls_deserialize_exact(&addition.ratchet_tree).map_err(|_| ())?;
                let staged = StagedWelcome::new_from_welcome(
                    provider,
                    &MlsGroupJoinConfig::builder().build(),
                    welcome,
                    Some(ratchet_tree),
                )
                .map_err(|_| ())?;
                assert_eq!(staged.group_context().group_id().as_slice(), &group_id);
                staged.into_group(provider).map_err(|_| ())?;
                Ok(())
            };

            join(&issued._provider).unwrap();
            assert!(
                join(&issued._provider).is_err(),
                "the ordinary one-use KeyPackage must be consumed by the first Welcome"
            );
        }

        #[test]
        fn signer_wrapper_bounds_payload_before_calling_device_signer() {
            let key = signing_key(0x43);
            let verifying_key = key.verifying_key();
            let signer = TestDeviceSigner::new(key);
            let wrapped = VerifiedSigner {
                inner: &signer,
                verifying_key,
                max_payload_size: MAX_SIGNER_PAYLOAD_SIZE,
            };

            let oversized = vec![0u8; MAX_SIGNER_PAYLOAD_SIZE + 1];
            assert!(MlsSigner::sign(&wrapped, &oversized).is_err());
            assert_eq!(signer.calls(), 0);

            let max_payload = vec![0u8; MAX_SIGNER_PAYLOAD_SIZE];
            let signature = MlsSigner::sign(&wrapped, &max_payload).unwrap();
            assert_eq!(signature.len(), 64);
            assert_eq!(signer.calls(), 1);
        }

        #[test]
        fn expanded_signer_wrapper_enforces_budget_before_calling_device_signer() {
            let key = signing_key(0x47);
            let verifying_key = key.verifying_key();
            let max_payload_size = crate::group::MAX_PLAINTEXT_SIZE + 2 * 1024;

            let mut wrong_scheme = TestDeviceSigner::new(key.clone());
            wrong_scheme.scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
            let wrong_wrapped = VerifiedSigner {
                inner: &wrong_scheme,
                verifying_key,
                max_payload_size,
            };
            assert!(MlsSigner::sign(&wrong_wrapped, b"wrong scheme").is_err());
            assert_eq!(wrong_scheme.calls(), 0);

            let signer = TestDeviceSigner::new(key);
            let wrapped = VerifiedSigner {
                inner: &signer,
                verifying_key,
                max_payload_size,
            };
            let oversized = vec![0u8; max_payload_size + 1];
            assert!(MlsSigner::sign(&wrapped, &oversized).is_err());
            assert_eq!(signer.calls(), 0);

            let max_payload = vec![0u8; max_payload_size];
            let signature = MlsSigner::sign(&wrapped, &max_payload).unwrap();
            assert_eq!(signature.len(), 64);
            assert_eq!(signer.calls(), 1);
        }

        #[test]
        fn rejects_wrong_signer_scheme_key_signature_and_refusal() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let trusted_key = signing_key(0x44);
            let trust = trust_with(
                user,
                vec![entry_for_public(device, public_key_of(&trusted_key), false)],
            );
            let before = trust.state().cloned();

            let mut wrong_scheme = TestDeviceSigner::new(signing_key(0x45));
            wrong_scheme.scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
            assert_eq!(
                issue_key_package(&trust, user, device, &wrong_scheme).err(),
                Some(KeyPackageError::UnsupportedSignatureScheme)
            );
            assert_eq!(wrong_scheme.calls(), 0);

            let wrong_key = TestDeviceSigner::new(signing_key(0x46));
            assert!(issue_key_package(&trust, user, device, &wrong_key).is_err());
            assert!(wrong_key.calls() > 0);

            for behavior in [SignerBehavior::Truncated, SignerBehavior::Malformed] {
                let malformed = TestDeviceSigner::with_behavior(trusted_key.clone(), behavior);
                assert!(issue_key_package(&trust, user, device, &malformed).is_err());
                assert!(malformed.calls() > 0);
            }

            let refusing =
                TestDeviceSigner::with_behavior(trusted_key.clone(), SignerBehavior::Refuse);
            assert!(issue_key_package(&trust, user, device, &refusing).is_err());
            assert!(refusing.calls() > 0);
            assert_eq!(trust.state().cloned(), before);
        }

        #[test]
        fn rejects_invalid_trust_and_ids_before_calling_signer() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x49);
            let trust = trust_with(
                user,
                vec![entry_for_public(device, public_key_of(&key), false)],
            );
            let revoked = trust_with(
                user,
                vec![entry_for_public(device, public_key_of(&key), true)],
            );
            let mut other_user = user;
            other_user[15] = 9;
            let mut other_device = device;
            other_device[15] = 9;
            let unknown_device = trust_with(
                user,
                vec![entry_for_public(other_device, public_key_of(&key), false)],
            );
            let signer = TestDeviceSigner::new(key);
            let wrong_user_trust = trust_with(
                other_user,
                vec![entry_for_public(device, public_key_of(&signer.key), false)],
            );
            let empty = TrustAcceptor::empty();
            let cases: [(&TrustAcceptor, [u8; 16], [u8; 16], KeyPackageError); 8] = [
                (&empty, user, device, KeyPackageError::InvalidTrust),
                (&trust, [0u8; 16], device, KeyPackageError::IdentityMismatch),
                (&trust, user, [0u8; 16], KeyPackageError::IdentityMismatch),
                (
                    &trust,
                    other_user,
                    device,
                    KeyPackageError::IdentityMismatch,
                ),
                (&trust, user, other_device, KeyPackageError::UnknownDevice),
                (&revoked, user, device, KeyPackageError::RevokedDevice),
                (
                    &unknown_device,
                    user,
                    device,
                    KeyPackageError::UnknownDevice,
                ),
                (
                    &wrong_user_trust,
                    user,
                    device,
                    KeyPackageError::IdentityMismatch,
                ),
            ];
            for (trust, expected_user, expected_device, expected_error) in cases {
                assert_eq!(
                    issue_key_package(trust, expected_user, expected_device, &signer).err(),
                    Some(expected_error)
                );
            }
            assert_eq!(signer.calls(), 0);
        }

        struct SealedFixture {
            user: [u8; 16],
            device: [u8; 16],
            public_key: [u8; 32],
            trust: TrustAcceptor,
            storage_key: [u8; 32],
            scope: [u8; 32],
            record: Vec<u8>,
            reference: [u8; 32],
        }

        fn sealed_fixture() -> SealedFixture {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x51);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let signer = TestDeviceSigner::new(key);
            let issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let reference = *issued.reference();
            let storage_key = [0x61; 32];
            let scope = [0x71; 32];
            let record = issued
                .seal(&trust, user, device, storage_key, scope)
                .unwrap();
            SealedFixture {
                user,
                device,
                public_key,
                trust,
                storage_key,
                scope,
                record: record.as_bytes().to_vec(),
                reference,
            }
        }

        fn restore_error(
            record: &[u8],
            storage_key: [u8; 32],
            scope: [u8; 32],
            trust: &TrustAcceptor,
            user: [u8; 16],
            device: [u8; 16],
            reference: [u8; 32],
        ) -> Option<SealedKeyPackageError> {
            restore_key_package(record, storage_key, scope, trust, user, device, reference).err()
        }

        #[test]
        fn restored_provider_completes_real_welcome_and_is_single_use() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x52);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let signer = TestDeviceSigner::new(key);
            let issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let wire = issued.wire().to_vec();
            let reference = *issued.reference();
            let storage_key = [0x62; 32];
            let scope = [0x72; 32];
            let record = issued
                .seal(&trust, user, device, storage_key, scope)
                .unwrap();

            let restored = restore_key_package(
                record.as_bytes(),
                storage_key,
                scope,
                &trust,
                user,
                device,
                reference,
            )
            .unwrap();
            assert_eq!(restored.wire(), wire.as_slice());
            assert_eq!(restored.reference(), &reference);

            let group_id = [0x78; 16];
            let mut alice = crate::group::Participant::new([0x02; 16]).unwrap();
            alice.create_group(group_id).unwrap();
            let addition = alice.add_recipient(restored.wire()).unwrap();
            let join = |provider: &OpenMlsRustCrypto| -> Result<(), ()> {
                let message =
                    MlsMessageIn::tls_deserialize_exact(&addition.welcome).map_err(|_| ())?;
                let welcome = match message.extract() {
                    MlsMessageBodyIn::Welcome(welcome) => welcome,
                    _ => return Err(()),
                };
                let ratchet_tree =
                    RatchetTreeIn::tls_deserialize_exact(&addition.ratchet_tree).map_err(|_| ())?;
                let staged = StagedWelcome::new_from_welcome(
                    provider,
                    &MlsGroupJoinConfig::builder().build(),
                    welcome,
                    Some(ratchet_tree),
                )
                .map_err(|_| ())?;
                assert_eq!(staged.group_context().group_id().as_slice(), &group_id);
                staged.into_group(provider).map_err(|_| ())?;
                Ok(())
            };

            join(&restored._provider).unwrap();
            assert!(
                join(&restored._provider).is_err(),
                "the restored provider must consume its private KeyPackage on the first Welcome"
            );
        }

        #[test]
        fn rejects_restore_with_wrong_key_scope_identity_ref_version_and_revocation() {
            let f = sealed_fixture();
            let wrong_key = [0x63; 32];
            let wrong_scope = [0x73; 32];
            let mut wrong_user = f.user;
            wrong_user[15] = 9;
            let mut wrong_device = f.device;
            wrong_device[15] = 9;
            let mut wrong_reference = f.reference;
            wrong_reference[31] ^= 1;
            let updated_trust = trust_with_version(
                f.user,
                2,
                vec![entry_for_public(f.device, f.public_key, false)],
            );
            let revoked_trust = trust_with_version(
                f.user,
                1,
                vec![entry_for_public(f.device, f.public_key, true)],
            );

            assert_eq!(
                restore_error(
                    &f.record,
                    wrong_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    wrong_scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    wrong_user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    wrong_device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    wrong_reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    f.scope,
                    &updated_trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    f.scope,
                    &revoked_trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::Rejected)
            );
            assert_eq!(
                restore_error(
                    &f.record,
                    f.storage_key,
                    [0u8; 32],
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::InvalidInput)
            );
        }

        #[test]
        fn rejects_wrong_version_tampered_nonce_or_ciphertext_truncated_and_oversized_records() {
            let f = sealed_fixture();

            let mut wrong_version = f.record.clone();
            wrong_version[0] = RECORD_VERSION + 1;
            assert_eq!(
                restore_error(
                    &wrong_version,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::InvalidInput)
            );

            let mut tampered_nonce = f.record.clone();
            tampered_nonce[1] ^= 1;
            assert_eq!(
                restore_error(
                    &tampered_nonce,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );

            let mut tampered_ciphertext = f.record.clone();
            tampered_ciphertext[RECORD_HEADER_LEN] ^= 1;
            assert_eq!(
                restore_error(
                    &tampered_ciphertext,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::AuthenticationFailed)
            );

            let truncated = &f.record[..RECORD_OVERHEAD];
            assert_eq!(
                restore_error(
                    truncated,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::InvalidInput)
            );

            let oversized = vec![0u8; MAX_RECORD_SIZE + 1];
            assert_eq!(
                restore_error(
                    &oversized,
                    f.storage_key,
                    f.scope,
                    &f.trust,
                    f.user,
                    f.device,
                    f.reference,
                ),
                Some(SealedKeyPackageError::InvalidInput)
            );
        }

        #[test]
        fn seal_rejects_wrong_expected_identity_zero_scope_and_stale_trust() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x53);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let signer = TestDeviceSigner::new(key);
            let storage_key = [0x64; 32];
            let scope = [0x74; 32];
            let mut other_user = user;
            other_user[15] = 9;
            let mut other_device = device;
            other_device[15] = 9;

            for (expected_user, expected_device) in [(other_user, device), (user, other_device)] {
                let issued = issue_key_package(&trust, user, device, &signer).unwrap();
                assert_eq!(
                    issued
                        .seal(&trust, expected_user, expected_device, storage_key, scope,)
                        .err(),
                    Some(SealedKeyPackageError::IdentityMismatch)
                );
            }

            let issued = issue_key_package(&trust, user, device, &signer).unwrap();
            assert_eq!(
                issued
                    .seal(&trust, user, device, storage_key, [0u8; 32])
                    .err(),
                Some(SealedKeyPackageError::InvalidInput)
            );

            let issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let updated_trust =
                trust_with_version(user, 2, vec![entry_for_public(device, public_key, false)]);
            assert_eq!(
                issued
                    .seal(&updated_trust, user, device, storage_key, scope)
                    .err(),
                Some(SealedKeyPackageError::InvalidTrust)
            );
        }

        #[test]
        fn freshly_issued_records_use_distinct_random_nonces() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x54);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let signer = TestDeviceSigner::new(key);
            let storage_key = [0x65; 32];
            let scope = [0x75; 32];

            let first_issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let first = first_issued
                .seal(&trust, user, device, storage_key, scope)
                .unwrap();
            let second_issued = issue_key_package(&trust, user, device, &signer).unwrap();
            let second = second_issued
                .seal(&trust, user, device, storage_key, scope)
                .unwrap();
            let first_bytes = first.as_bytes();
            let second_bytes = second.as_bytes();

            assert_ne!(
                &first_bytes[1..RECORD_HEADER_LEN],
                &second_bytes[1..RECORD_HEADER_LEN]
            );
            assert_ne!(first_bytes, second_bytes);
        }

        #[test]
        fn rejects_authenticated_malformed_bundle_payload() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x55);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let storage_key = [0x66; 32];
            let scope = [0x76; 32];
            let mut reference = [0u8; 32];
            reference[0] = 0x44;
            let aad = build_record_aad(RECORD_VERSION, &scope, &user, &device, 1, &reference);
            // Test-only deterministic nonce; production sealing uses OsRng.
            let nonce = [0x77; RECORD_NONCE_LEN];
            let cipher = Aes256Gcm::new_from_slice(&storage_key).unwrap();
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: b"not a serialized key package bundle",
                        aad: &aad,
                    },
                )
                .unwrap();
            let mut record = Vec::with_capacity(RECORD_HEADER_LEN + ciphertext.len());
            record.push(RECORD_VERSION);
            record.extend_from_slice(&nonce);
            record.extend_from_slice(&ciphertext);

            assert_eq!(
                restore_error(&record, storage_key, scope, &trust, user, device, reference,),
                Some(SealedKeyPackageError::Rejected)
            );
        }

        #[test]
        fn ffi_issue_returns_sealed_record_that_restores_joins_welcome_and_matches_metadata() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let key = signing_key(0x56);
            let public_key = public_key_of(&key);
            let trust_version = 9_007_199_254_740_993u64;
            let trust = trust_with_version(
                user,
                trust_version,
                vec![entry_for_public(device, public_key, false)],
            );
            let state_json = trust.to_state_json().unwrap();
            let user_uuid = Uuid::from_bytes(user).to_string();
            let device_uuid = Uuid::from_bytes(device).to_string();
            let scope = [0x71u8; 32];
            let wrapping_key = [0x61u8; 32];
            let before = trust.state().cloned();
            let (signer, calls) = TestCallbackSigner::new(key.clone());
            let record = issue_sealed_key_package(
                &state_json,
                &user_uuid,
                &device_uuid,
                scope.to_vec(),
                wrapping_key.to_vec(),
                Box::new(signer),
            )
            .unwrap();

            assert_eq!(trust.state().cloned(), before);
            assert!(calls.load(Ordering::SeqCst) > 0);
            assert!(!record.wire.is_empty() && record.wire.len() <= MAX_KEY_PACKAGE_SIZE);
            assert_eq!(record.reference.len(), 64);
            assert!(
                record
                    .reference
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert_eq!(record.trust_version, trust_version.to_string());
            assert!(!record.sealed.is_empty() && record.sealed.len() <= MAX_RECORD_SIZE);
            assert_eq!(record.sealed[0], RECORD_VERSION);
            let secret = key.to_bytes();
            assert!(
                !record
                    .wire
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
            assert!(
                !record
                    .sealed
                    .windows(secret.len())
                    .any(|window| window == secret)
            );

            let now = local_unix_seconds().unwrap();
            let verified = validate_key_package(&trust, user, device, &record.wire, now).unwrap();
            let room_context = ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID);
            assert!(
                verified
                    .key_package()
                    .leaf_node()
                    .capabilities()
                    .extensions()
                    .contains(&room_context)
            );
            assert!(verified_key_package_supports_room_context(&verified));
            let lifetime = verified.key_package().life_time();
            let provider = OpenMlsRustCrypto::default();
            let reference = verified.key_package().hash_ref(provider.crypto()).unwrap();
            assert_eq!(hex::encode(reference.as_slice()), record.reference);
            let metadata = key_package_metadata(
                &state_json,
                &user_uuid,
                &device_uuid,
                &hex::encode(&record.wire),
                now,
            )
            .unwrap();
            let expected_metadata = format!(
                "{{\"ref\":\"{}\",\"user_id\":\"{}\",\"device_id\":\"{}\",\"trust_version\":\"{}\",\"ciphersuite\":1,\"not_before\":\"{}\",\"not_after\":\"{}\",\"last_resort\":false}}",
                record.reference,
                user_uuid,
                device_uuid,
                record.trust_version,
                lifetime.not_before(),
                lifetime.not_after(),
            );
            assert_eq!(metadata, expected_metadata);

            let reference_bytes: [u8; 32] =
                hex::decode(&record.reference).unwrap().try_into().unwrap();
            let restored = restore_key_package(
                &record.sealed,
                wrapping_key,
                scope,
                &trust,
                user,
                device,
                reference_bytes,
            )
            .unwrap();
            assert_eq!(restored.wire(), record.wire.as_slice());
            assert_eq!(restored.reference(), &reference_bytes);
            let verified_restored =
                validate_key_package(&trust, user, device, restored.wire(), now).unwrap();
            assert!(verified_key_package_supports_room_context(
                &verified_restored
            ));

            let group_id = [0x79; 16];
            let mut alice = crate::group::Participant::new([0x03; 16]).unwrap();
            alice.create_group(group_id).unwrap();
            let addition = alice.add_recipient(restored.wire()).unwrap();
            let join = |provider: &OpenMlsRustCrypto| -> Result<(), ()> {
                let message =
                    MlsMessageIn::tls_deserialize_exact(&addition.welcome).map_err(|_| ())?;
                let welcome = match message.extract() {
                    MlsMessageBodyIn::Welcome(welcome) => welcome,
                    _ => return Err(()),
                };
                let ratchet_tree =
                    RatchetTreeIn::tls_deserialize_exact(&addition.ratchet_tree).map_err(|_| ())?;
                let staged = StagedWelcome::new_from_welcome(
                    provider,
                    &MlsGroupJoinConfig::builder().build(),
                    welcome,
                    Some(ratchet_tree),
                )
                .map_err(|_| ())?;
                assert_eq!(staged.group_context().group_id().as_slice(), &group_id);
                staged.into_group(provider).map_err(|_| ())?;
                Ok(())
            };

            join(&restored._provider).unwrap();
            assert!(
                join(&restored._provider).is_err(),
                "the restored provider must consume its private KeyPackage on the first Welcome"
            );
        }

        #[test]
        fn ffi_issue_rejects_wrong_signer_malformed_and_refusal_without_record() {
            let user = [0x11; 16];
            let device = [0x22; 16];
            let trusted_key = signing_key(0x57);
            let trust = trust_with(
                user,
                vec![entry_for_public(device, public_key_of(&trusted_key), false)],
            );
            let state_json = trust.to_state_json().unwrap();
            let user_uuid = Uuid::from_bytes(user).to_string();
            let device_uuid = Uuid::from_bytes(device).to_string();
            let scope = [0x72u8; 32];
            let wrapping_key = [0x62u8; 32];
            let before = trust.state().cloned();

            let cases = [
                (signing_key(0x58), CallbackBehavior::Valid),
                (trusted_key.clone(), CallbackBehavior::Truncated),
                (trusted_key.clone(), CallbackBehavior::Malformed),
                (trusted_key.clone(), CallbackBehavior::Refuse),
            ];
            for (key, behavior) in cases {
                let (signer, calls) = TestCallbackSigner::with_behavior(key, behavior);
                let result = issue_sealed_key_package(
                    &state_json,
                    &user_uuid,
                    &device_uuid,
                    scope.to_vec(),
                    wrapping_key.to_vec(),
                    Box::new(signer),
                );
                assert_eq!(result.err(), Some(KeyPackageIssueError::Rejected));
                assert!(calls.load(Ordering::SeqCst) > 0);
            }
            assert_eq!(trust.state().cloned(), before);
        }

        #[test]
        fn ffi_issue_rejects_invalid_trust_ids_scope_and_key_without_calling_signer() {
            let user = [0x1a; 16];
            let device = [0x2b; 16];
            let mut other_user = user;
            other_user[15] = 9;
            let mut other_device = device;
            other_device[15] = 9;
            let key = signing_key(0x59);
            let public_key = public_key_of(&key);
            let trust = trust_with(user, vec![entry_for_public(device, public_key, false)]);
            let state_json = trust.to_state_json().unwrap();
            let user_uuid = Uuid::from_bytes(user).to_string();
            let device_uuid = Uuid::from_bytes(device).to_string();
            let other_user_uuid = Uuid::from_bytes(other_user).to_string();
            let other_device_uuid = Uuid::from_bytes(other_device).to_string();
            let scope = [0x73u8; 32];
            let wrapping_key = [0x63u8; 32];
            let revoked_state = trust_with(user, vec![entry_for_public(device, public_key, true)])
                .to_state_json()
                .unwrap();
            let unknown_device_state = trust_with(
                user,
                vec![entry_for_public(other_device, public_key, false)],
            )
            .to_state_json()
            .unwrap();
            let wrong_user_state = trust_with(
                other_user,
                vec![entry_for_public(device, public_key, false)],
            )
            .to_state_json()
            .unwrap();
            let oversized_state = " ".repeat(MAX_WIRE_BYTES * 4 + 1);
            let before = trust.state().cloned();

            let assert_rejected = |state: &str,
                                   expected_user: &str,
                                   expected_device: &str,
                                   candidate_scope: &[u8],
                                   candidate_key: &[u8]| {
                let (signer, calls) = TestCallbackSigner::new(key.clone());
                let result = issue_sealed_key_package(
                    state,
                    expected_user,
                    expected_device,
                    candidate_scope.to_vec(),
                    candidate_key.to_vec(),
                    Box::new(signer),
                );
                assert_eq!(result.err(), Some(KeyPackageIssueError::Rejected));
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            };

            for invalid_state in ["", "not json", "{}", oversized_state.as_str()] {
                assert_rejected(
                    invalid_state,
                    &user_uuid,
                    &device_uuid,
                    &scope,
                    &wrapping_key,
                );
            }
            assert_rejected(
                &revoked_state,
                &user_uuid,
                &device_uuid,
                &scope,
                &wrapping_key,
            );
            assert_rejected(
                &unknown_device_state,
                &user_uuid,
                &device_uuid,
                &scope,
                &wrapping_key,
            );
            assert_rejected(
                &wrong_user_state,
                &user_uuid,
                &device_uuid,
                &scope,
                &wrapping_key,
            );

            for invalid_user in [
                user_uuid.to_uppercase(),
                user_uuid.replace('-', ""),
                "00000000-0000-0000-0000-000000000000".to_string(),
                other_user_uuid,
            ] {
                assert_rejected(
                    &state_json,
                    &invalid_user,
                    &device_uuid,
                    &scope,
                    &wrapping_key,
                );
            }
            for invalid_device in [
                device_uuid.to_uppercase(),
                device_uuid.replace('-', ""),
                "00000000-0000-0000-0000-000000000000".to_string(),
                other_device_uuid,
            ] {
                assert_rejected(
                    &state_json,
                    &user_uuid,
                    &invalid_device,
                    &scope,
                    &wrapping_key,
                );
            }
            for invalid_scope in [
                Vec::<u8>::new(),
                vec![0x71; 31],
                vec![0x71; 33],
                vec![0u8; 32],
            ] {
                assert_rejected(
                    &state_json,
                    &user_uuid,
                    &device_uuid,
                    &invalid_scope,
                    &wrapping_key,
                );
            }
            for invalid_key in [Vec::<u8>::new(), vec![0x61; 31], vec![0x61; 33]] {
                assert_rejected(&state_json, &user_uuid, &device_uuid, &scope, &invalid_key);
            }
            assert_eq!(trust.state().cloned(), before);
        }
    }
}
