//! Standalone validation of a TLS-serialized MLS KeyPackage against an
//! explicitly established local `TrustAcceptor` state (ADR 0012).
//!
//! This module is a prerequisite for future room membership work. It does not
//! create or mutate trust, authorize a room membership, bind a KeyPackage to a
//! room, or consume/enforce single-use delivery.

use crate::device_identity::{TrustAcceptor, decode_uuid};
use crate::group::MAX_KEY_PACKAGE_SIZE;
use openmls::prelude::{
    Ciphersuite, CredentialType, KeyPackage, KeyPackageIn, OpenMlsCrypto, OpenMlsProvider,
    ProtocolVersion,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::Serialize;
use std::fmt;
use tls_codec::Deserialize as _;
use uuid::Uuid;

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const CIPHERSUITE_ID: u16 = 1;
const CREDENTIAL_DOMAIN: &[u8] = b"vault-device-v1";
const KEY_PACKAGE_REF_LEN: usize = 32;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const MAX_KEY_PACKAGE_LIFETIME_SECONDS: u64 = 28 * SECONDS_PER_DAY;
const MIN_KEY_PACKAGE_REMAINING_SECONDS: u64 = SECONDS_PER_DAY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPackageError {
    InvalidInput,
    InvalidTrust,
    IdentityMismatch,
    UnknownDevice,
    RevokedDevice,
    UnsupportedCiphersuite,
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

pub fn validate_key_package(
    trust: &TrustAcceptor,
    expected_user_id: [u8; 16],
    expected_device_id: [u8; 16],
    key_package_bytes: &[u8],
    now: u64,
) -> Result<VerifiedKeyPackage, KeyPackageError> {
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
    let trusted_public_key = device.public_key;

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
    use super::{
        CIPHERSUITE, KeyPackageError, KeyPackageMetadataError, MAX_KEY_PACKAGE_LIFETIME_SECONDS,
        MIN_KEY_PACKAGE_REMAINING_SECONDS, key_package_metadata, validate_key_package,
    };
    use crate::device_identity::{DeviceEntry, MAX_WIRE_BYTES, TrustAcceptor};
    use crate::group::MAX_KEY_PACKAGE_SIZE;
    use openmls::prelude::{
        BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, KeyPackageIn, Lifetime,
        OpenMlsCrypto, OpenMlsProvider, ProtocolVersion,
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
}
