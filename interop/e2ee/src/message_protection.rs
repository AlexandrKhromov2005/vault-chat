use openmls::prelude::{
    Ciphersuite, ContentType, Extensions, GroupId, LeafNodeIndex, OpenMlsCrypto, OpenMlsProvider,
    ProposalIn, ProtocolVersion, Sender, WireFormat,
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
const PINNED_COMMIT_BODY: [u8; 6] = [0x04, 0x01, 0x00, 0x07, 0x00, 0x00];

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

/// Public (MLS plaintext) proposal message. The membership tag is mandatory
/// here because the only accepted sender is a group member.
#[derive(TlsDeserialize, TlsDeserializeBytes, TlsSize)]
struct ProposalPublicMessage {
    group_id: GroupId,
    epoch: u64,
    sender: Sender,
    authenticated_data: VLBytes,
    content_type: ContentType,
    proposal: ProposalIn,
    signature: VLBytes,
    membership_tag: VLBytes,
}

/// Exact pinned commit body from the official message-protection vector.
/// This is intentionally not a general Commit parser.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PinnedCommitBody;

impl tls_codec::Size for PinnedCommitBody {
    fn tls_serialized_len(&self) -> usize {
        PINNED_COMMIT_BODY.len()
    }
}

impl tls_codec::Deserialize for PinnedCommitBody {
    fn tls_deserialize<R: std::io::Read>(bytes: &mut R) -> Result<Self, tls_codec::Error> {
        let mut body = [0u8; 6];
        std::io::Read::read_exact(bytes, &mut body)?;
        if body != PINNED_COMMIT_BODY {
            return Err(tls_codec::Error::DecodingError(
                "unsupported commit body; only the pinned six-byte vector commit is supported"
                    .into(),
            ));
        }
        Ok(Self)
    }
}

impl tls_codec::DeserializeBytes for PinnedCommitBody {
    fn tls_deserialize_bytes(bytes: &[u8]) -> Result<(Self, &[u8]), tls_codec::Error> {
        let mut cursor = bytes;
        let value = Self::tls_deserialize(&mut cursor)?;
        Ok((value, cursor))
    }
}

impl tls_codec::Serialize for PinnedCommitBody {
    fn tls_serialize<W: std::io::Write>(&self, writer: &mut W) -> Result<usize, tls_codec::Error> {
        std::io::Write::write_all(writer, &PINNED_COMMIT_BODY)?;
        Ok(PINNED_COMMIT_BODY.len())
    }
}

/// Public (MLS plaintext) commit message. The body is limited to the pinned
/// six-byte vector commit; other commit bodies are rejected as unsupported.
#[derive(TlsDeserialize, TlsDeserializeBytes, TlsSize)]
struct CommitPublicMessage {
    group_id: GroupId,
    epoch: u64,
    sender: Sender,
    authenticated_data: VLBytes,
    content_type: ContentType,
    commit: PinnedCommitBody,
    signature: VLBytes,
    confirmation_tag: VLBytes,
    membership_tag: VLBytes,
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

/// Framed content with a generic body so the same TBS/signature flow covers
/// both application data (`VLBytes`) and proposals (`ProposalIn`).
#[derive(TlsSerialize, TlsSize)]
struct FramedContent<Body: tls_codec::Serialize + tls_codec::Size> {
    group_id: GroupId,
    epoch: u64,
    sender: Sender,
    authenticated_data: VLBytes,
    content_type: ContentType,
    body: Body,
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

/// Decrypt the sender data and the private-message content, returning the
/// plaintext. `ratchet_label` selects the application or handshake ratchet.
fn decrypt_private_content(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    test: &MessageProtectionTest,
    message: &PrivateMessage,
    ratchet_label: &str,
) -> Result<Vec<u8>, String> {
    let sample = &message.ciphertext.as_slice()[..message
        .ciphertext
        .as_slice()
        .len()
        .min(ciphersuite.hash_length())];
    let sender_data_secret = crate::decode(test.sender_data_secret.clone())?;
    let sender_data_key = expand(
        provider,
        ciphersuite,
        &sender_data_secret,
        "key",
        sample,
        ciphersuite.aead_key_length(),
    )?;
    let sender_data_nonce = expand(
        provider,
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
        provider,
        ciphersuite,
        &encryption_secret,
        "tree",
        b"right",
        ciphersuite.hash_length(),
    )?;
    let mut ratchet = expand(
        provider,
        ciphersuite,
        &leaf_secret,
        ratchet_label,
        b"",
        ciphersuite.hash_length(),
    )?;
    let mut key = Vec::new();
    let mut nonce = Vec::new();
    for generation in 0..=sender_data.generation {
        let context = generation.to_be_bytes();
        key = expand(
            provider,
            ciphersuite,
            &ratchet,
            "key",
            &context,
            ciphersuite.aead_key_length(),
        )?;
        nonce = expand(
            provider,
            ciphersuite,
            &ratchet,
            "nonce",
            &context,
            ciphersuite.aead_nonce_length(),
        )?;
        if generation < sender_data.generation {
            ratchet = expand(
                provider,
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
    provider
        .crypto()
        .aead_decrypt(
            ciphersuite.aead_algorithm(),
            &key,
            message.ciphertext.as_slice(),
            &nonce,
            &content_aad,
        )
        .map_err(|_| "private content decryption failed".to_string())
}

/// Serialize the FramedContentTBS: version || wire_format || content || context.
/// The sender is always the vector's member leaf 1, so the group context is
/// always included.
fn framed_content_tbs<Body: tls_codec::Serialize + tls_codec::Size>(
    test: &MessageProtectionTest,
    ciphersuite: Ciphersuite,
    wire_format: WireFormat,
    group_id: GroupId,
    epoch: u64,
    authenticated_data: VLBytes,
    content_type: ContentType,
    body: Body,
) -> Result<Vec<u8>, String> {
    let context = VectorGroupContext {
        protocol_version: ProtocolVersion::Mls10,
        ciphersuite,
        group_id: group_id.clone(),
        epoch,
        tree_hash: crate::decode(test.tree_hash.clone())?.into(),
        confirmed_transcript_hash: crate::decode(test.confirmed_transcript_hash.clone())?.into(),
        extensions: Extensions::empty(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    let content = FramedContent {
        group_id,
        epoch,
        sender: Sender::Member(LeafNodeIndex::new(1)),
        authenticated_data,
        content_type,
        body,
    };
    let mut tbs = Vec::new();
    ProtocolVersion::Mls10
        .tls_serialize(&mut tbs)
        .map_err(|e| e.to_string())?;
    wire_format
        .tls_serialize(&mut tbs)
        .map_err(|e| e.to_string())?;
    content.tls_serialize(&mut tbs).map_err(|e| e.to_string())?;
    tbs.extend_from_slice(&context);
    Ok(tbs)
}

/// Verify the content signature with the existing SignContent flow.
fn verify_signature(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    test: &MessageProtectionTest,
    tbs: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let sign_content = SignContent {
        label: b"MLS 1.0 FramedContentTBS".as_slice().into(),
        content: tbs.to_vec().into(),
    }
    .tls_serialize_detached()
    .map_err(|e| e.to_string())?;
    provider
        .crypto()
        .verify_signature(
            ciphersuite.signature_algorithm(),
            &sign_content,
            &crate::decode(test.signature_pub.clone())?,
            signature,
        )
        .map_err(|_| "content signature verification failed".to_string())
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

    let plaintext = decrypt_private_content(&provider, ciphersuite, test, &message, "application")?;
    let mut remaining = plaintext.as_slice();
    let application = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    let signature = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    if remaining.iter().any(|byte| *byte != 0) {
        return Err("non-zero message padding".into());
    }
    if application.as_slice() != crate::decode(test.application.clone())? {
        return Err("application plaintext mismatch".into());
    }

    let tbs = framed_content_tbs(
        test,
        ciphersuite,
        WireFormat::PrivateMessage,
        message.group_id.clone(),
        message.epoch,
        message.authenticated_data.clone(),
        ContentType::Application,
        application,
    )?;
    verify_signature(&provider, ciphersuite, test, &tbs, signature.as_slice())
}

fn verify_proposal_public(test: &MessageProtectionTest) -> Result<(), String> {
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;
    let encoded = crate::decode(test.proposal_pub.clone())?;
    if encoded.len() < 5 || encoded[..4] != [0, 1, 0, 1] {
        return Err("expected MLS 1.0 public message".into());
    }
    let message = ProposalPublicMessage::tls_deserialize_exact(&encoded[4..])
        .map_err(|e| format!("invalid public proposal message: {e}"))?;
    let group_id = crate::decode(test.group_id.clone())?;
    if message.group_id.as_slice() != group_id || message.epoch != test.epoch {
        return Err("message group or epoch mismatch".into());
    }
    if message.sender != Sender::Member(LeafNodeIndex::new(1)) {
        return Err("unexpected proposal sender".into());
    }
    if message.content_type != ContentType::Proposal {
        return Err("expected proposal message".into());
    }
    if message
        .proposal
        .tls_serialize_detached()
        .map_err(|e| e.to_string())?
        != crate::decode(test.proposal.clone())?
    {
        return Err("proposal mismatch".into());
    }

    let tbs = framed_content_tbs(
        test,
        ciphersuite,
        WireFormat::PublicMessage,
        message.group_id.clone(),
        message.epoch,
        message.authenticated_data.clone(),
        ContentType::Proposal,
        message.proposal.clone(),
    )?;
    verify_signature(
        &provider,
        ciphersuite,
        test,
        &tbs,
        message.signature.as_slice(),
    )?;

    // membership_tag = MAC(membership_key, FramedContentTBS || signature), where
    // the signature is the length-prefixed (VL) signature field.
    let mut tbm = tbs;
    tbm.extend_from_slice(
        &message
            .signature
            .tls_serialize_detached()
            .map_err(|e| e.to_string())?,
    );
    let membership_key = crate::decode(test.membership_key.clone())?;
    let tag = provider
        .crypto()
        .hmac(ciphersuite.hash_algorithm(), &membership_key, &tbm)
        .map_err(|_| "membership tag computation failed".to_string())?;
    if tag.as_slice() != message.membership_tag.as_slice() {
        return Err("membership tag mismatch".into());
    }
    Ok(())
}

fn verify_proposal_private(test: &MessageProtectionTest) -> Result<(), String> {
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;
    let encoded = crate::decode(test.proposal_priv.clone())?;
    if encoded.len() < 5 || encoded[..4] != [0, 1, 0, 2] {
        return Err("expected MLS 1.0 private message".into());
    }
    let message = PrivateMessage::tls_deserialize_exact(&encoded[4..])
        .map_err(|e| format!("invalid private message: {e}"))?;
    let group_id = crate::decode(test.group_id.clone())?;
    if message.group_id.as_slice() != group_id || message.epoch != test.epoch {
        return Err("message group or epoch mismatch".into());
    }
    if message.content_type != ContentType::Proposal {
        return Err("expected proposal message".into());
    }

    let plaintext = decrypt_private_content(&provider, ciphersuite, test, &message, "handshake")?;
    let mut remaining = plaintext.as_slice();
    let proposal = ProposalIn::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    let signature = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    if remaining.iter().any(|byte| *byte != 0) {
        return Err("non-zero message padding".into());
    }
    if proposal
        .tls_serialize_detached()
        .map_err(|e| e.to_string())?
        != crate::decode(test.proposal.clone())?
    {
        return Err("proposal plaintext mismatch".into());
    }

    let tbs = framed_content_tbs(
        test,
        ciphersuite,
        WireFormat::PrivateMessage,
        message.group_id.clone(),
        message.epoch,
        message.authenticated_data.clone(),
        ContentType::Proposal,
        proposal,
    )?;
    verify_signature(&provider, ciphersuite, test, &tbs, signature.as_slice())
}

fn verify_commit_public(test: &MessageProtectionTest) -> Result<(), String> {
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;
    let encoded = crate::decode(test.commit_pub.clone())?;
    if encoded.len() < 5 || encoded[..4] != [0, 1, 0, 1] {
        return Err("expected MLS 1.0 public message".into());
    }
    let message = CommitPublicMessage::tls_deserialize_exact(&encoded[4..])
        .map_err(|e| format!("invalid public commit message: {e}"))?;
    let group_id = crate::decode(test.group_id.clone())?;
    if message.group_id.as_slice() != group_id || message.epoch != test.epoch {
        return Err("message group or epoch mismatch".into());
    }
    if message.sender != Sender::Member(LeafNodeIndex::new(1)) {
        return Err("unexpected commit sender".into());
    }
    if message.content_type != ContentType::Commit {
        return Err("expected commit message".into());
    }
    let expected_commit = crate::decode(test.commit.clone())?;
    if expected_commit != PINNED_COMMIT_BODY {
        return Err("unsupported commit vector body".into());
    }
    if message
        .commit
        .tls_serialize_detached()
        .map_err(|e| e.to_string())?
        != expected_commit
    {
        return Err("commit mismatch".into());
    }

    let tbs = framed_content_tbs(
        test,
        ciphersuite,
        WireFormat::PublicMessage,
        message.group_id.clone(),
        message.epoch,
        message.authenticated_data.clone(),
        ContentType::Commit,
        message.commit.clone(),
    )?;
    verify_signature(
        &provider,
        ciphersuite,
        test,
        &tbs,
        message.signature.as_slice(),
    )?;

    // membership_tag = MAC(membership_key, FramedContentTBS || signature || confirmation_tag)
    let mut tbm = tbs;
    tbm.extend_from_slice(
        &message
            .signature
            .tls_serialize_detached()
            .map_err(|e| e.to_string())?,
    );
    tbm.extend_from_slice(
        &message
            .confirmation_tag
            .tls_serialize_detached()
            .map_err(|e| e.to_string())?,
    );
    let membership_key = crate::decode(test.membership_key.clone())?;
    let tag = provider
        .crypto()
        .hmac(ciphersuite.hash_algorithm(), &membership_key, &tbm)
        .map_err(|_| "membership tag computation failed".to_string())?;
    if tag.as_slice() != message.membership_tag.as_slice() {
        return Err("membership tag mismatch".into());
    }
    Ok(())
}

fn verify_commit_private(test: &MessageProtectionTest) -> Result<(), String> {
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;
    let encoded = crate::decode(test.commit_priv.clone())?;
    if encoded.len() < 5 || encoded[..4] != [0, 1, 0, 2] {
        return Err("expected MLS 1.0 private message".into());
    }
    let message = PrivateMessage::tls_deserialize_exact(&encoded[4..])
        .map_err(|e| format!("invalid private message: {e}"))?;
    let group_id = crate::decode(test.group_id.clone())?;
    if message.group_id.as_slice() != group_id || message.epoch != test.epoch {
        return Err("message group or epoch mismatch".into());
    }
    if message.content_type != ContentType::Commit {
        return Err("expected commit message".into());
    }

    let plaintext = decrypt_private_content(&provider, ciphersuite, test, &message, "handshake")?;
    let mut remaining = plaintext.as_slice();
    let commit = PinnedCommitBody::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    let signature = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    let _confirmation_tag = VLBytes::tls_deserialize(&mut remaining).map_err(|e| e.to_string())?;
    if remaining.iter().any(|byte| *byte != 0) {
        return Err("non-zero message padding".into());
    }
    let expected_commit = crate::decode(test.commit.clone())?;
    if expected_commit != PINNED_COMMIT_BODY {
        return Err("unsupported commit vector body".into());
    }
    if commit.tls_serialize_detached().map_err(|e| e.to_string())? != expected_commit {
        return Err("commit plaintext mismatch".into());
    }

    let tbs = framed_content_tbs(
        test,
        ciphersuite,
        WireFormat::PrivateMessage,
        message.group_id.clone(),
        message.epoch,
        message.authenticated_data.clone(),
        ContentType::Commit,
        commit,
    )?;
    verify_signature(&provider, ciphersuite, test, &tbs, signature.as_slice())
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
            verify_proposal_public(&test)?;
            verify_proposal_private(&test)?;
            verify_commit_public(&test)?;
            verify_commit_private(&test)?;
            verified += 1;
        }
    }
    if verified == 0 {
        return Err("no ciphersuite 1 vectors".into());
    }
    Ok(verified)
}
