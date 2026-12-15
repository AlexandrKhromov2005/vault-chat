use openmls::prelude::{
    Ciphersuite, ContentType, Extensions, GroupId, LeafNodeIndex, OpenMlsCrypto, OpenMlsProvider,
    ProtocolVersion, Sender, WireFormat,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::Deserialize;
use tls_codec::{
    Deserialize as _, Serialize as _, TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSize,
    VLBytes,
};

const MAX_INPUT_SIZE: usize = 1024 * 1024;
const MAX_TEST_CASES: usize = 16;
const MAX_GENERATION: u32 = 1024;

#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageProtectionTest {
    cipher_suite: u16,
    group_id: String,
    epoch: u64,
    tree_hash: String,
    confirmed_transcript_hash: String,
    signature_priv: String,
    signature_pub: String,
    encryption_secret: String,
    sender_data_secret: String,
    membership_key: String,
    proposal: String,
    proposal_pub: String,
    proposal_priv: String,
    commit: String,
    commit_pub: String,
    commit_priv: String,
    application: String,
    application_priv: String,
}

#[derive(TlsDeserialize, TlsDeserializeBytes, TlsSize)]
struct PrivateMessage {
    group_id: GroupId,
    epoch: u64,
    content_type: ContentType,
    authenticated_data: VLBytes,
    encrypted_sender_data: VLBytes,
    ciphertext: VLBytes,
}

#[derive(TlsDeserialize, TlsDeserializeBytes, TlsSize)]
struct SenderData {
    leaf_index: u32,
    generation: u32,
    reuse_guard: [u8; 4],
}

#[derive(TlsSerialize, TlsSize)]
struct SenderDataAad {
    group_id: GroupId,
    epoch: u64,
    content_type: ContentType,
}

#[derive(TlsSerialize, TlsSize)]
struct PrivateContentAad {
    group_id: GroupId,
    epoch: u64,
    content_type: ContentType,
    authenticated_data: VLBytes,
}

#[derive(TlsSerialize, TlsSize)]
struct VectorGroupContext {
    protocol_version: ProtocolVersion,
    ciphersuite: Ciphersuite,
    group_id: GroupId,
    epoch: u64,
    tree_hash: VLBytes,
    confirmed_transcript_hash: VLBytes,
    extensions: Extensions<openmls::prelude::GroupContext>,
}

#[derive(TlsSerialize, TlsSize)]
struct FramedContent {
    group_id: GroupId,
    epoch: u64,
    sender: Sender,
    authenticated_data: VLBytes,
    content_type: ContentType,
    application: VLBytes,
}

#[derive(TlsSerialize, TlsSize)]
struct SignContent {
    label: VLBytes,
    content: VLBytes,
}

fn expand(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    secret: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>, String> {
    super::kdf_expand_label(
        provider,
        ciphersuite,
        hex::encode(secret),
        label.to_string(),
        context.to_vec(),
        u16::try_from(length).map_err(|_| "derived value is too long")?,
    )
}

fn verify_application(test: &MessageProtectionTest) -> Result<(), String> {
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;
    let encoded = crate::decode(test.application_priv.clone())?;
    if encoded.len() < 5 || encoded[..4] != [0, 1, 0, 2] {
        return Err("expected MLS 1.0 private message".into());
    }
    let message = PrivateMessage::tls_deserialize_exact(&encoded[4..])
        .map_err(|e| format!("invalid private message: {e}"))?;
    let group_id = crate::decode(test.group_id.clone())?;
    if message.group_id.as_slice() != group_id || message.epoch != test.epoch {
        return Err("message group or epoch mismatch".into());
    }
    if message.content_type != ContentType::Application {
        return Err("expected application message".into());
    }

    let sample = &message.ciphertext.as_slice()[..message
        .ciphertext
        .as_slice()
        .len()
        .min(ciphersuite.hash_length())];
    let sender_data_secret = crate::decode(test.sender_data_secret.clone())?;
    let sender_data_key = expand(
        &provider,
        ciphersuite,
        &sender_data_secret,
        "key",
        sample,
        ciphersuite.aead_key_length(),
    )?;
    let sender_data_nonce = expand(
        &provider,
        ciphersuite,
        &sender_data_secret,
        "nonce",
        sample,
        ciphersuite.aead_nonce_length(),
    )?;
    let sender_data_aad = SenderDataAad {
        group_id: message.group_id.clone(),
        epoch: message.epoch,
        content_type: message.content_type,
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    let sender_data_bytes = provider
        .crypto()
        .aead_decrypt(
            ciphersuite.aead_algorithm(),
            &sender_data_key,
            message.encrypted_sender_data.as_slice(),
            &sender_data_nonce,
            &sender_data_aad,
        )
        .map_err(|_| "sender data decryption failed".to_string())?;
    let sender_data = SenderData::tls_deserialize_exact(sender_data_bytes.as_slice())
        .map_err(|e| format!("invalid sender data: {e}"))?;
    if sender_data.leaf_index != 1 || sender_data.generation > MAX_GENERATION {
        return Err("sender data exceeds the vector budget".into());
    }

    let encryption_secret = crate::decode(test.encryption_secret.clone())?;
    let leaf_secret = expand(
        &provider,
        ciphersuite,
        &encryption_secret,
        "tree",
        b"right",
        ciphersuite.hash_length(),
    )?;
    let mut ratchet = expand(
        &provider,
        ciphersuite,
        &leaf_secret,
        "application",
        b"",
        ciphersuite.hash_length(),
    )?;
    let mut key = Vec::new();
    let mut nonce = Vec::new();
    for generation in 0..=sender_data.generation {
        let context = generation.to_be_bytes();
        key = expand(
            &provider,
            ciphersuite,
            &ratchet,
            "key",
            &context,
            ciphersuite.aead_key_length(),
        )?;
        nonce = expand(
            &provider,
            ciphersuite,
            &ratchet,
            "nonce",
            &context,
            ciphersuite.aead_nonce_length(),
        )?;
        if generation < sender_data.generation {
            ratchet = expand(
                &provider,
                ciphersuite,
                &ratchet,
                "secret",
                &context,
                ciphersuite.hash_length(),
            )?;
        }
    }
    for (byte, guard) in nonce.iter_mut().zip(sender_data.reuse_guard) {
        *byte ^= guard;
    }
    let content_aad = PrivateContentAad {
        group_id: message.group_id.clone(),
        epoch: message.epoch,
        content_type: message.content_type,
        authenticated_data: message.authenticated_data.clone(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    let plaintext = provider
        .crypto()
        .aead_decrypt(
            ciphersuite.aead_algorithm(),
            &key,
            message.ciphertext.as_slice(),
            &nonce,
            &content_aad,
        )
        .map_err(|_| "application decryption failed".to_string())?;

    let mut remaining = plaintext.as_slice();
    let application = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    let signature = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    if remaining.iter().any(|byte| *byte != 0) {
        return Err("non-zero message padding".into());
    }
    if application.as_slice() != crate::decode(test.application.clone())? {
        return Err("application plaintext mismatch".into());
    }

    let context = VectorGroupContext {
        protocol_version: ProtocolVersion::Mls10,
        ciphersuite,
        group_id: message.group_id.clone(),
        epoch: message.epoch,
        tree_hash: crate::decode(test.tree_hash.clone())?.into(),
        confirmed_transcript_hash: crate::decode(test.confirmed_transcript_hash.clone())?.into(),
        extensions: Extensions::empty(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    let content = FramedContent {
        group_id: message.group_id,
        epoch: message.epoch,
        sender: Sender::Member(LeafNodeIndex::new(1)),
        authenticated_data: message.authenticated_data,
        content_type: ContentType::Application,
        application,
    };
    let mut tbs = Vec::new();
    ProtocolVersion::Mls10
        .tls_serialize(&mut tbs)
        .map_err(|e| e.to_string())?;
    WireFormat::PrivateMessage
        .tls_serialize(&mut tbs)
        .map_err(|e| e.to_string())?;
    content.tls_serialize(&mut tbs).map_err(|e| e.to_string())?;
    tbs.extend_from_slice(&context);
    let sign_content = SignContent {
        label: b"MLS 1.0 FramedContentTBS".as_slice().into(),
        content: tbs.into(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    provider
        .crypto()
        .verify_signature(
            ciphersuite.signature_algorithm(),
            &sign_content,
            &crate::decode(test.signature_pub.clone())?,
            signature.as_slice(),
        )
        .map_err(|_| "application signature verification failed".to_string())?;
    Ok(())
}

pub(crate) fn verify(input: &str) -> Result<u32, String> {
    if input.len() > MAX_INPUT_SIZE {
        return Err("message protection input exceeds its size budget".into());
    }
    let tests: Vec<MessageProtectionTest> =
        serde_json::from_str(input).map_err(|e| e.to_string())?;
    if tests.len() > MAX_TEST_CASES {
        return Err("too many message protection test cases".into());
    }
    let mut verified = 0;
    for test in tests {
        if test.cipher_suite == 1 {
            verify_application(&test)?;
            verified += 1;
        }
    }
    if verified == 0 {
        return Err("no ciphersuite 1 vectors".into());
    }
    Ok(verified)
}
