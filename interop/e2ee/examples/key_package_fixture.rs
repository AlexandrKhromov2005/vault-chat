//! Generate a fresh public synthetic KeyPackage metadata fixture for the Node
//! WASM and Kotlin UniFFI tests. Only public keys, trust state, the TLS
//! KeyPackage and expected canonical metadata are emitted; the fresh signing
//! key stays in memory and is never serialized.

use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, Lifetime, OpenMlsCrypto,
    OpenMlsProvider,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tls_codec::Serialize as _;
use uuid::Uuid;
use vault_e2ee::{DeviceEntry, TrustAcceptor};

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const USER_ID: &str = "00000000-0000-4000-8000-0000000001ab";
const DEVICE_ID: &str = "00000000-0000-4000-8000-0000000002cd";
const TRUST_VERSION: u64 = 7;
const LIFETIME_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Serialize)]
struct ExpectedMetadata {
    r#ref: String,
    user_id: String,
    device_id: String,
    trust_version: String,
    ciphersuite: u16,
    not_before: String,
    not_after: String,
    last_resort: bool,
}

#[derive(Serialize)]
struct Fixture {
    state_json: String,
    expected_user_id: String,
    expected_device_id: String,
    key_package_hex: String,
    now: String,
    expected_metadata_json: String,
}

fn main() {
    let user_id = *Uuid::parse_str(USER_ID).unwrap().as_bytes();
    let device_id = *Uuid::parse_str(DEVICE_ID).unwrap().as_bytes();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now;
    let not_after = now.checked_add(LIFETIME_SECONDS).unwrap();

    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
    signer.store(provider.storage()).unwrap();
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(signer.public());

    let fingerprint = provider
        .crypto()
        .hash(CIPHERSUITE.hash_algorithm(), &public_key)
        .unwrap();
    let mut credential_bytes = Vec::new();
    credential_bytes.extend_from_slice(b"vault-device-v1");
    credential_bytes.extend_from_slice(&user_id);
    credential_bytes.extend_from_slice(&device_id);
    credential_bytes.extend_from_slice(&fingerprint);
    let credential = CredentialWithKey {
        credential: BasicCredential::new(credential_bytes).into(),
        signature_key: signer.public().into(),
    };
    let bundle = KeyPackage::builder()
        .key_package_lifetime(Lifetime::init(not_before, not_after))
        .build(CIPHERSUITE, &provider, &signer, credential)
        .unwrap();
    let key_package = bundle.key_package();
    let reference = key_package.hash_ref(provider.crypto()).unwrap();
    let reference_bytes = reference.as_slice();
    assert_eq!(reference_bytes.len(), 32);
    let key_package_hex = hex::encode(key_package.tls_serialize_detached().unwrap());

    let trust = TrustAcceptor::from_explicit_trust(
        user_id,
        TRUST_VERSION,
        vec![DeviceEntry {
            device_id,
            public_key,
            revoked: false,
        }],
    )
    .unwrap();
    let state_json = trust.to_state_json().unwrap();
    let expected_metadata = ExpectedMetadata {
        r#ref: hex::encode(reference_bytes),
        user_id: USER_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        trust_version: TRUST_VERSION.to_string(),
        ciphersuite: 1,
        not_before: not_before.to_string(),
        not_after: not_after.to_string(),
        last_resort: key_package.last_resort(),
    };
    let fixture = Fixture {
        state_json,
        expected_user_id: USER_ID.to_string(),
        expected_device_id: DEVICE_ID.to_string(),
        key_package_hex,
        now: now.to_string(),
        expected_metadata_json: serde_json::to_string(&expected_metadata).unwrap(),
    };
    let output = serde_json::to_string_pretty(&fixture).unwrap();
    if let Some(path) = std::env::args().nth(1) {
        let path = std::path::PathBuf::from(path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).unwrap();
            }
        }
        std::fs::write(path, format!("{output}\n")).unwrap();
    } else {
        println!("{output}");
    }
}
