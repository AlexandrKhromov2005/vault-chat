mod attachment;
mod device_identity;
mod envelope;
mod group;
mod key_package;
mod message_protection;
pub mod room_context;
mod secret_tree;
mod session;

pub use device_identity::*;
pub use key_package::{
    KeyPackageError, KeyPackageMetadataError, VerifiedKeyPackage, key_package_metadata,
    validate_key_package,
};

#[cfg(not(target_arch = "wasm32"))]
pub use key_package::{
    IssuedKeyPackage, IssuedKeyPackageRecord, KeyPackageIssueError, KeyPackageSigner,
    PairJournalJoinCandidate, PairJournalOwnerCandidate, PairJournalOwnerDelivery, PairSession,
    PairSessionCreateResult, PairSessionError, PairSessionSigner, RestoredKeyPackage,
    RoomBoundContext, SealedKeyPackageError, SealedKeyPackageRecord, TrustedPairAddition,
    TrustedPairError, TrustedPairSession, authenticate_room_bound_pair_journal_join,
    authenticate_room_bound_pair_journal_owner, create_pair_session,
    create_room_bound_pair_session, issue_key_package, issue_sealed_key_package, join_pair_session,
    join_room_bound_pair_session, prepare_room_bound_pair_journal_join,
    prepare_room_bound_pair_journal_owner, restore_key_package,
};

use openmls::prelude::{Ciphersuite, OpenMlsCrypto, OpenMlsProvider, hash_ref};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::HpkeCiphertext;
use serde::Deserialize;
use tls_codec::{Serialize as _, TlsSerialize, TlsSize, VLBytes};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefHash {
    label: String,
    value: String,
    out: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpandWithLabel {
    secret: String,
    label: String,
    context: String,
    length: u16,
    out: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeriveSecret {
    secret: String,
    label: String,
    out: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeriveTreeSecret {
    secret: String,
    label: String,
    generation: u32,
    length: u16,
    out: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignWithLabel {
    r#priv: String,
    r#pub: String,
    label: String,
    content: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptWithLabel {
    r#priv: String,
    r#pub: String,
    label: String,
    context: String,
    plaintext: String,
    kem_output: String,
    ciphertext: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CryptoBasicsTestCase {
    cipher_suite: u16,
    ref_hash: RefHash,
    expand_with_label: ExpandWithLabel,
    derive_secret: DeriveSecret,
    derive_tree_secret: DeriveTreeSecret,
    sign_with_label: SignWithLabel,
    encrypt_with_label: EncryptWithLabel,
}

#[derive(TlsSerialize, TlsSize)]
struct KdfLabel {
    length: u16,
    label: VLBytes,
    context: VLBytes,
}

#[derive(TlsSerialize, TlsSize)]
struct SignContent {
    label: VLBytes,
    content: VLBytes,
}

#[derive(TlsSerialize, TlsSize)]
struct EncryptContext {
    label: VLBytes,
    context: VLBytes,
}

fn decode(value: String) -> Result<Vec<u8>, String> {
    hex::decode(value).map_err(|e| e.to_string())
}

fn kdf_expand_label(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    secret: String,
    label: String,
    context: Vec<u8>,
    length: u16,
) -> Result<Vec<u8>, String> {
    let info = KdfLabel {
        length,
        label: format!("MLS 1.0 {label}").into_bytes().into(),
        context: context.into(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    Ok(provider
        .crypto()
        .hkdf_expand(
            ciphersuite.hash_algorithm(),
            &decode(secret)?,
            &info,
            length.into(),
        )
        .map_err(|e| e.to_string())?
        .as_slice()
        .to_vec())
}

fn verify(test: CryptoBasicsTestCase) -> Result<(), String> {
    if test.cipher_suite != 1 {
        return Ok(());
    }
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;

    let reference = hash_ref::HashReference::new(
        &decode(test.ref_hash.value)?,
        ciphersuite,
        provider.crypto(),
        test.ref_hash.label.as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    if reference.as_slice() != decode(test.ref_hash.out)? {
        return Err("ref_hash mismatch".into());
    }

    let expanded = kdf_expand_label(
        &provider,
        ciphersuite,
        test.expand_with_label.secret,
        test.expand_with_label.label,
        decode(test.expand_with_label.context)?,
        test.expand_with_label.length,
    )?;
    if expanded != decode(test.expand_with_label.out)? {
        return Err("expand_with_label mismatch".into());
    }

    let derived = kdf_expand_label(
        &provider,
        ciphersuite,
        test.derive_secret.secret,
        test.derive_secret.label,
        Vec::new(),
        ciphersuite.hash_length() as u16,
    )?;
    if derived != decode(test.derive_secret.out)? {
        return Err("derive_secret mismatch".into());
    }

    let tree_secret = kdf_expand_label(
        &provider,
        ciphersuite,
        test.derive_tree_secret.secret,
        test.derive_tree_secret.label,
        test.derive_tree_secret.generation.to_be_bytes().to_vec(),
        test.derive_tree_secret.length,
    )?;
    if tree_secret != decode(test.derive_tree_secret.out)? {
        return Err("derive_tree_secret mismatch".into());
    }

    let sign_content = SignContent {
        label: format!("MLS 1.0 {}", test.sign_with_label.label)
            .into_bytes()
            .into(),
        content: decode(test.sign_with_label.content)?.into(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    let signature = provider
        .crypto()
        .sign(
            ciphersuite.signature_algorithm(),
            &sign_content,
            &decode(test.sign_with_label.r#priv)?,
        )
        .map_err(|e| e.to_string())?;
    if signature != decode(test.sign_with_label.signature)? {
        return Err("sign_with_label mismatch".into());
    }
    provider
        .crypto()
        .verify_signature(
            ciphersuite.signature_algorithm(),
            &sign_content,
            &decode(test.sign_with_label.r#pub)?,
            &signature,
        )
        .map_err(|e| e.to_string())?;

    let plaintext = decode(test.encrypt_with_label.plaintext)?;
    let private = decode(test.encrypt_with_label.r#priv)?;
    let public = decode(test.encrypt_with_label.r#pub)?;
    let context = EncryptContext {
        label: format!("MLS 1.0 {}", test.encrypt_with_label.label)
            .into_bytes()
            .into(),
        context: decode(test.encrypt_with_label.context)?.into(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    let decrypted = provider
        .crypto()
        .hpke_open(
            ciphersuite.hpke_config(),
            &HpkeCiphertext {
                kem_output: decode(test.encrypt_with_label.kem_output)?.into(),
                ciphertext: decode(test.encrypt_with_label.ciphertext)?.into(),
            },
            &private,
            &context,
            &[],
        )
        .map_err(|e| e.to_string())?;
    if decrypted != plaintext {
        return Err("decrypt_with_label mismatch".into());
    }
    let encrypted = provider
        .crypto()
        .hpke_seal(
            ciphersuite.hpke_config(),
            &public,
            &context,
            &[],
            &plaintext,
        )
        .map_err(|e| e.to_string())?;
    let round_trip = provider
        .crypto()
        .hpke_open(
            ciphersuite.hpke_config(),
            &encrypted,
            &private,
            &context,
            &[],
        )
        .map_err(|e| e.to_string())?;
    if round_trip != plaintext {
        return Err("encrypt_with_label round trip mismatch".into());
    }
    Ok(())
}

#[derive(Debug, uniffi::Error)]
pub enum InteropError {
    InvalidVector(String),
}

impl std::fmt::Display for InteropError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidVector(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for InteropError {}

impl From<String> for InteropError {
    fn from(value: String) -> Self {
        Self::InvalidVector(value)
    }
}

impl From<&str> for InteropError {
    fn from(value: &str) -> Self {
        Self::InvalidVector(value.to_string())
    }
}

#[uniffi::export]
pub fn verify_crypto_basics(input: &str) -> Result<u32, InteropError> {
    let tests: Vec<CryptoBasicsTestCase> =
        serde_json::from_str(input).map_err(|e| e.to_string())?;
    let mut verified = 0;
    for test in tests {
        if test.cipher_suite == 1 {
            verify(test)?;
            verified += 1;
        }
    }
    if verified == 0 {
        return Err("no ciphersuite 1 vectors".into());
    }
    Ok(verified)
}

#[uniffi::export]
pub fn verify_secret_tree(input: &str) -> Result<u32, InteropError> {
    secret_tree::verify(input).map_err(Into::into)
}

#[uniffi::export]
pub fn verify_message_protection(input: &str) -> Result<u32, InteropError> {
    message_protection::verify(input).map_err(Into::into)
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn verify_crypto_basics_wasm(input: &str) -> Result<u32, wasm_bindgen::JsError> {
    verify_crypto_basics(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn envelope_encode_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    envelope::encode_envelope(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn envelope_decode_wasm(
    input: &str,
    expected_room_id: Option<String>,
) -> Result<String, wasm_bindgen::JsError> {
    envelope::decode_envelope(input, expected_room_id)
        .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn envelope_aad_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    envelope::envelope_aad(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn verify_secret_tree_wasm(input: &str) -> Result<u32, wasm_bindgen::JsError> {
    verify_secret_tree(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn verify_message_protection_wasm(input: &str) -> Result<u32, wasm_bindgen::JsError> {
    verify_message_protection(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn device_link_signing_payload_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    device_link_signing_payload(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn device_link_assemble_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    device_link_assemble(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn device_list_signing_payload_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    device_list_signing_payload(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn device_list_assemble_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    device_list_assemble(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn encode_device_link_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    encode_device_link(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn encode_device_list_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    encode_device_list(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn decode_device_link_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    decode_device_link(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn decode_device_list_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    decode_device_list(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn trust_bootstrap_wasm(input: &str) -> Result<String, wasm_bindgen::JsError> {
    trust_bootstrap(input).map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn trust_accept_add_wasm(
    state_json: &str,
    link_hex: &str,
    list_hex: &str,
    now: u64,
) -> Result<String, wasm_bindgen::JsError> {
    trust_accept_add(state_json, link_hex, list_hex, now)
        .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn trust_accept_revoke_or_update_wasm(
    state_json: &str,
    list_hex: &str,
    now: u64,
) -> Result<String, wasm_bindgen::JsError> {
    trust_accept_revoke_or_update(state_json, list_hex, now)
        .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn key_package_metadata_wasm(
    state_json: &str,
    expected_user_id: &str,
    expected_device_id: &str,
    key_package_hex: &str,
    now: u64,
) -> Result<String, wasm_bindgen::JsError> {
    key_package_metadata(
        state_json,
        expected_user_id,
        expected_device_id,
        key_package_hex,
        now,
    )
    .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct SealedAttachmentWasm {
    key: Vec<u8>,
    ciphertext: Vec<u8>,
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl SealedAttachmentWasm {
    #[wasm_bindgen::prelude::wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }

    #[wasm_bindgen::prelude::wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn seal_attachment_wasm(
    room_id: &str,
    group_id: &str,
    sender_device_id: &str,
    client_content_id: &str,
    plaintext: &[u8],
) -> Result<SealedAttachmentWasm, wasm_bindgen::JsError> {
    let sealed = attachment::seal(
        room_id,
        group_id,
        sender_device_id,
        client_content_id,
        plaintext,
    )
    .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))?;
    Ok(SealedAttachmentWasm {
        key: sealed.key,
        ciphertext: sealed.ciphertext,
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn open_attachment_wasm(
    room_id: &str,
    group_id: &str,
    sender_device_id: &str,
    client_content_id: &str,
    key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, wasm_bindgen::JsError> {
    attachment::open(
        room_id,
        group_id,
        sender_device_id,
        client_content_id,
        key,
        ciphertext,
    )
    .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn official_crypto_basics_vectors() {
        let input = include_str!("../test-vectors/crypto-basics.json");
        assert!(super::verify_crypto_basics(input).unwrap() > 0);
    }

    #[test]
    fn official_secret_tree_vectors() {
        let input = include_str!("../test-vectors/secret-tree.json");
        assert!(super::verify_secret_tree(input).unwrap() > 0);
    }

    #[test]
    fn official_message_protection_application_vector() {
        let input = include_str!("../test-vectors/message-protection.json");
        assert_eq!(super::verify_message_protection(input).unwrap(), 1);
    }

    fn crypto_basics_with_tampered_field(section: &str, field: &str) -> String {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/crypto-basics.json")).unwrap();
        input[0][section][field] = serde_json::Value::String("00".into());
        serde_json::to_string(&input).unwrap()
    }

    #[test]
    fn crypto_basics_rejects_tampered_signature() {
        let input = crypto_basics_with_tampered_field("sign_with_label", "signature");
        assert!(super::verify_crypto_basics(&input).is_err());
    }

    #[test]
    fn crypto_basics_rejects_tampered_tree_secret() {
        let input = crypto_basics_with_tampered_field("derive_tree_secret", "out");
        assert!(super::verify_crypto_basics(&input).is_err());
    }

    #[test]
    fn crypto_basics_rejects_unknown_fields() {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/crypto-basics.json")).unwrap();
        input[0]["unexpected"] = serde_json::Value::Null;
        let input = serde_json::to_string(&input).unwrap();
        assert!(super::verify_crypto_basics(&input).is_err());
    }

    #[test]
    fn secret_tree_rejects_tampered_leaf_key() {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/secret-tree.json")).unwrap();
        input[0]["leaves"][0][0]["application_key"] = serde_json::Value::String("00".into());
        let input = serde_json::to_string(&input).unwrap();
        assert!(super::verify_secret_tree(&input).is_err());
    }

    #[test]
    fn secret_tree_rejects_unknown_fields() {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/secret-tree.json")).unwrap();
        input[0]["unexpected"] = serde_json::Value::Null;
        let input = serde_json::to_string(&input).unwrap();
        assert!(super::verify_secret_tree(&input).is_err());
    }

    #[test]
    fn message_protection_rejects_tampered_application() {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/message-protection.json")).unwrap();
        let encoded = input[0]["application_priv"].as_str().unwrap();
        let mut bytes = hex::decode(encoded).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        input[0]["application_priv"] = serde_json::Value::String(hex::encode(bytes));
        let input = serde_json::to_string(&input).unwrap();
        assert!(super::verify_message_protection(&input).is_err());
    }

    fn message_protection_with_flipped_last_byte(field: &str) -> String {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/message-protection.json")).unwrap();
        assert_eq!(input[0]["cipher_suite"].as_u64(), Some(1));
        let encoded = input[0][field].as_str().unwrap();
        let mut bytes = hex::decode(encoded).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        input[0][field] = serde_json::Value::String(hex::encode(bytes));
        serde_json::to_string(&input).unwrap()
    }

    #[test]
    fn message_protection_rejects_tampered_proposal_pub() {
        let input = message_protection_with_flipped_last_byte("proposal_pub");
        assert!(super::verify_message_protection(&input).is_err());
    }

    #[test]
    fn message_protection_rejects_tampered_proposal_priv() {
        let input = message_protection_with_flipped_last_byte("proposal_priv");
        assert!(super::verify_message_protection(&input).is_err());
    }

    #[test]
    fn message_protection_rejects_tampered_commit_pub() {
        let input = message_protection_with_flipped_last_byte("commit_pub");
        assert!(super::verify_message_protection(&input).is_err());
    }

    #[test]
    fn message_protection_rejects_tampered_commit_priv() {
        let input = message_protection_with_flipped_last_byte("commit_priv");
        assert!(super::verify_message_protection(&input).is_err());
    }

    #[test]
    fn message_protection_rejects_wrong_signature_key() {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/message-protection.json")).unwrap();
        input[0]["signature_pub"] = serde_json::Value::String("00".repeat(32));
        let input = serde_json::to_string(&input).unwrap();
        assert!(super::verify_message_protection(&input).is_err());
    }

    #[test]
    fn message_protection_rejects_unknown_fields() {
        let mut input: serde_json::Value =
            serde_json::from_str(include_str!("../test-vectors/message-protection.json")).unwrap();
        input[0]["unexpected"] = serde_json::Value::Null;
        let input = serde_json::to_string(&input).unwrap();
        assert!(super::verify_message_protection(&input).is_err());
    }
}

uniffi::setup_scaffolding!();
