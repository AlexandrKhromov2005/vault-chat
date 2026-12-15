use std::collections::BTreeMap;

use openmls::prelude::Ciphersuite;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::Deserialize;

const MAX_INPUT_SIZE: usize = 2 * 1024 * 1024;
const MAX_TEST_CASES: usize = 1024;
const MAX_LEAVES: usize = 256;
const MAX_GENERATION: u32 = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SenderData {
    sender_data_secret: String,
    ciphertext: String,
    key: String,
    nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Leaf {
    generation: u32,
    application_key: String,
    application_nonce: String,
    handshake_key: String,
    handshake_nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretTreeTestCase {
    cipher_suite: u16,
    encryption_secret: String,
    sender_data: SenderData,
    leaves: Vec<Vec<Leaf>>,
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
        u16::try_from(length).map_err(|_| "derived secret is too long")?,
    )
}

fn derive_children(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    nodes: &mut [Option<Vec<u8>>],
    index: usize,
) -> Result<(), String> {
    let level = index.trailing_ones();
    if level == 0 {
        return Ok(());
    }
    let parent = nodes
        .get(index)
        .and_then(Option::as_ref)
        .cloned()
        .ok_or("secret tree parent is unavailable")?;
    let left = index ^ (1usize << (level - 1));
    let right = index ^ (3usize << (level - 1));
    let left_secret = expand(
        provider,
        ciphersuite,
        &parent,
        "tree",
        b"left",
        ciphersuite.hash_length(),
    )?;
    let right_secret = expand(
        provider,
        ciphersuite,
        &parent,
        "tree",
        b"right",
        ciphersuite.hash_length(),
    )?;
    *nodes
        .get_mut(left)
        .ok_or("secret tree left child is out of bounds")? = Some(left_secret);
    *nodes
        .get_mut(right)
        .ok_or("secret tree right child is out of bounds")? = Some(right_secret);
    derive_children(provider, ciphersuite, nodes, left)?;
    derive_children(provider, ciphersuite, nodes, right)
}

fn verify_sender_data(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    input: &SenderData,
) -> Result<(), String> {
    let ciphertext = crate::decode(input.ciphertext.clone())?;
    let context = &ciphertext[..ciphertext.len().min(ciphersuite.hash_length())];
    let secret = crate::decode(input.sender_data_secret.clone())?;
    let key = expand(
        provider,
        ciphersuite,
        &secret,
        "key",
        context,
        ciphersuite.aead_key_length(),
    )?;
    let nonce = expand(
        provider,
        ciphersuite,
        &secret,
        "nonce",
        context,
        ciphersuite.aead_nonce_length(),
    )?;
    if key != crate::decode(input.key.clone())? {
        return Err("sender data key mismatch".into());
    }
    if nonce != crate::decode(input.nonce.clone())? {
        return Err("sender data nonce mismatch".into());
    }
    Ok(())
}

fn verify_ratchet(
    provider: &OpenMlsRustCrypto,
    ciphersuite: Ciphersuite,
    leaf_secret: &[u8],
    label: &str,
    records: &BTreeMap<u32, &Leaf>,
    key: impl Fn(&Leaf) -> &str,
    nonce: impl Fn(&Leaf) -> &str,
) -> Result<(), String> {
    let mut secret = expand(
        provider,
        ciphersuite,
        leaf_secret,
        label,
        b"",
        ciphersuite.hash_length(),
    )?;
    let maximum = records.keys().next_back().copied().unwrap_or(0);
    for generation in 0..=maximum {
        let context = generation.to_be_bytes();
        let actual_key = expand(
            provider,
            ciphersuite,
            &secret,
            "key",
            &context,
            ciphersuite.aead_key_length(),
        )?;
        let actual_nonce = expand(
            provider,
            ciphersuite,
            &secret,
            "nonce",
            &context,
            ciphersuite.aead_nonce_length(),
        )?;
        if let Some(record) = records.get(&generation) {
            if actual_key != crate::decode(key(record).to_string())? {
                return Err(format!("{label} key mismatch at generation {generation}"));
            }
            if actual_nonce != crate::decode(nonce(record).to_string())? {
                return Err(format!("{label} nonce mismatch at generation {generation}"));
            }
        }
        if generation < maximum {
            secret = expand(
                provider,
                ciphersuite,
                &secret,
                "secret",
                &context,
                ciphersuite.hash_length(),
            )?;
        }
    }
    Ok(())
}

fn verify_case(test: SecretTreeTestCase) -> Result<(), String> {
    if test.leaves.is_empty() || test.leaves.len() > MAX_LEAVES {
        return Err("invalid secret tree leaf count".into());
    }
    let provider = OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::try_from(test.cipher_suite)
        .map_err(|_| "unsupported ciphersuite".to_string())?;
    verify_sender_data(&provider, ciphersuite, &test.sender_data)?;

    let size = test.leaves.len() * 2 - 1;
    let root = (1usize << (usize::BITS - 1 - size.leading_zeros())) - 1;
    let mut nodes = vec![None; size];
    nodes[root] = Some(crate::decode(test.encryption_secret)?);
    derive_children(&provider, ciphersuite, &mut nodes, root)?;
    for (position, records) in test.leaves.iter().enumerate() {
        let mut by_generation = BTreeMap::new();
        for record in records {
            if record.generation > MAX_GENERATION {
                return Err("secret tree generation exceeds its budget".into());
            }
            if by_generation.insert(record.generation, record).is_some() {
                return Err("duplicate secret tree generation".into());
            }
        }
        let leaf = nodes[position * 2]
            .clone()
            .ok_or("secret tree leaf is unavailable")?;
        verify_ratchet(
            &provider,
            ciphersuite,
            &leaf,
            "application",
            &by_generation,
            |record| &record.application_key,
            |record| &record.application_nonce,
        )?;
        verify_ratchet(
            &provider,
            ciphersuite,
            &leaf,
            "handshake",
            &by_generation,
            |record| &record.handshake_key,
            |record| &record.handshake_nonce,
        )?;
    }
    Ok(())
}

pub(crate) fn verify(input: &str) -> Result<u32, String> {
    if input.len() > MAX_INPUT_SIZE {
        return Err("secret tree input exceeds its size budget".into());
    }
    let tests: Vec<SecretTreeTestCase> = serde_json::from_str(input).map_err(|e| e.to_string())?;
    if tests.len() > MAX_TEST_CASES {
        return Err("too many secret tree test cases".into());
    }
    let mut verified = 0;
    for test in tests {
        if test.cipher_suite == 1 {
            verify_case(test)?;
            verified += 1;
        }
    }
    if verified == 0 {
        return Err("no ciphersuite 1 vectors".into());
    }
    Ok(verified)
}
