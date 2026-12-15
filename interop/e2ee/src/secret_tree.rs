use serde::Deserialize;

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

pub(crate) fn verify(_input: &str) -> Result<u32, String> {
    Err("secret tree verification unavailable".into())
}
