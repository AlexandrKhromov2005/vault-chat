use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes128Gcm, Nonce};

const VERSION: u8 = 1;
const KEY_SIZE: usize = 16;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const HEADER_SIZE: usize = 1 + NONCE_SIZE;
const OVERHEAD: usize = HEADER_SIZE + TAG_SIZE;
const MAX_SEALED_SIZE: usize = 10 * 1024 * 1024;
const MAX_PLAINTEXT_SIZE: usize = MAX_SEALED_SIZE - OVERHEAD;
const AAD_DOMAIN: &[u8] = b"vault-chat/e2ee/attachment";

#[derive(Debug, uniffi::Error)]
pub enum AttachmentError {
    Invalid(String),
}

impl std::fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for AttachmentError {}

impl From<String> for AttachmentError {
    fn from(value: String) -> Self {
        Self::Invalid(value)
    }
}

impl From<&str> for AttachmentError {
    fn from(value: &str) -> Self {
        Self::Invalid(value.to_string())
    }
}

#[derive(Debug, uniffi::Record)]
pub struct SealedAttachment {
    pub key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

struct AttachmentIds {
    room_id: [u8; 16],
    group_id: [u8; 16],
    sender_device_id: [u8; 16],
    client_content_id: [u8; 16],
}

impl AttachmentIds {
    fn parse(
        room_id: &str,
        group_id: &str,
        sender_device_id: &str,
        client_content_id: &str,
    ) -> Result<Self, AttachmentError> {
        Ok(Self {
            room_id: parse_id(room_id, "room_id")?,
            group_id: parse_id(group_id, "group_id")?,
            sender_device_id: parse_id(sender_device_id, "sender_device_id")?,
            client_content_id: parse_id(client_content_id, "client_content_id")?,
        })
    }
}

fn parse_id(value: &str, field: &str) -> Result<[u8; 16], AttachmentError> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("invalid {field}").into());
    }
    let bytes: [u8; 16] = hex::decode(value)
        .map_err(|_| format!("invalid {field}"))?
        .try_into()
        .map_err(|_| format!("invalid {field}"))?;
    if bytes == [0; 16] {
        return Err(format!("nil {field}").into());
    }
    Ok(bytes)
}

fn build_aad(ids: &AttachmentIds, plaintext_len: usize) -> Result<Vec<u8>, AttachmentError> {
    let plaintext_len =
        u64::try_from(plaintext_len).map_err(|_| "invalid attachment plaintext size")?;
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 1 + 4 * 16 + 8);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.push(VERSION);
    aad.extend_from_slice(&ids.room_id);
    aad.extend_from_slice(&ids.group_id);
    aad.extend_from_slice(&ids.sender_device_id);
    aad.extend_from_slice(&ids.client_content_id);
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    Ok(aad)
}

fn encrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AttachmentError> {
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| "invalid attachment key")?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AttachmentError::from("attachment encryption failed"))
}

#[cfg(test)]
fn fixed_key_nonce_encrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AttachmentError> {
    encrypt(key, nonce, aad, plaintext)
}

fn seal_ciphertext(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    ids: &AttachmentIds,
    plaintext: &[u8],
) -> Result<Vec<u8>, AttachmentError> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_SIZE {
        return Err("invalid attachment plaintext size".into());
    }
    let aad = build_aad(ids, plaintext.len())?;
    let encrypted = encrypt(key, nonce, &aad, plaintext)?;
    let mut ciphertext = Vec::with_capacity(OVERHEAD + plaintext.len());
    ciphertext.push(VERSION);
    ciphertext.extend_from_slice(nonce);
    ciphertext.extend_from_slice(&encrypted);
    Ok(ciphertext)
}

pub(crate) fn seal(
    room_id: &str,
    group_id: &str,
    sender_device_id: &str,
    client_content_id: &str,
    plaintext: &[u8],
) -> Result<SealedAttachment, AttachmentError> {
    let ids = AttachmentIds::parse(room_id, group_id, sender_device_id, client_content_id)?;
    let key = Aes128Gcm::generate_key(OsRng);
    let nonce = Aes128Gcm::generate_nonce(&mut OsRng);
    let key_bytes: [u8; KEY_SIZE] = key
        .as_slice()
        .try_into()
        .map_err(|_| "invalid attachment key")?;
    let nonce_bytes: [u8; NONCE_SIZE] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| "invalid attachment nonce")?;
    let ciphertext = seal_ciphertext(&key_bytes, &nonce_bytes, &ids, plaintext)?;
    Ok(SealedAttachment {
        key: key_bytes.to_vec(),
        ciphertext,
    })
}

pub(crate) fn open(
    room_id: &str,
    group_id: &str,
    sender_device_id: &str,
    client_content_id: &str,
    key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AttachmentError> {
    let key: [u8; KEY_SIZE] = key.try_into().map_err(|_| "invalid attachment key")?;
    let ids = AttachmentIds::parse(room_id, group_id, sender_device_id, client_content_id)?;
    if ciphertext.len() < OVERHEAD || ciphertext.len() > MAX_SEALED_SIZE {
        return Err("invalid ciphertext size".into());
    }
    if ciphertext[0] != VERSION {
        return Err("unsupported attachment version".into());
    }
    let plaintext_len = ciphertext.len() - OVERHEAD;
    let nonce: [u8; NONCE_SIZE] = ciphertext[1..HEADER_SIZE]
        .try_into()
        .map_err(|_| "invalid ciphertext size")?;
    let aad = build_aad(&ids, plaintext_len)?;
    let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| "invalid attachment key")?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext[HEADER_SIZE..],
                aad: &aad,
            },
        )
        .map_err(|_| "attachment authentication failed")?;
    if plaintext.len() != plaintext_len || plaintext.is_empty() {
        return Err("invalid attachment plaintext size".into());
    }
    Ok(plaintext)
}

#[uniffi::export]
pub fn seal_attachment(
    room_id: &str,
    group_id: &str,
    sender_device_id: &str,
    client_content_id: &str,
    plaintext: Vec<u8>,
) -> Result<SealedAttachment, AttachmentError> {
    seal(
        room_id,
        group_id,
        sender_device_id,
        client_content_id,
        &plaintext,
    )
}

#[uniffi::export]
pub fn open_attachment(
    room_id: &str,
    group_id: &str,
    sender_device_id: &str,
    client_content_id: &str,
    key: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, AttachmentError> {
    open(
        room_id,
        group_id,
        sender_device_id,
        client_content_id,
        &key,
        &ciphertext,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: &str = "11111111111111111111111111111111";
    const GROUP: &str = "22222222222222222222222222222222";
    const DEVICE: &str = "33333333333333333333333333333333";
    const CONTENT: &str = "44444444444444444444444444444444";

    fn ids() -> AttachmentIds {
        AttachmentIds::parse(ROOM, GROUP, DEVICE, CONTENT).unwrap()
    }

    #[test]
    fn nist_aes_128_gcm_known_answer_vector() {
        let key: [u8; KEY_SIZE] = hex::decode("00000000000000000000000000000000")
            .unwrap()
            .try_into()
            .unwrap();
        let nonce: [u8; NONCE_SIZE] = hex::decode("000000000000000000000000")
            .unwrap()
            .try_into()
            .unwrap();
        let plaintext = hex::decode("00000000000000000000000000000000").unwrap();
        let mut expected = hex::decode("0388dace60b6a392f328c2b971b2fe78").unwrap();
        expected.extend_from_slice(&hex::decode("ab6e47d42cec13bdf53a67b21257bddf").unwrap());
        let actual = fixed_key_nonce_encrypt(&key, &nonce, &[], &plaintext).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn aad_is_canonical_and_binds_every_field() {
        let expected = [
            AAD_DOMAIN,
            &[VERSION][..],
            &[0x11; 16][..],
            &[0x22; 16][..],
            &[0x33; 16][..],
            &[0x44; 16][..],
            &5u64.to_be_bytes()[..],
        ]
        .concat();
        assert_eq!(build_aad(&ids(), 5).unwrap(), expected);

        let other_id = "55".repeat(16);
        let other = AttachmentIds::parse(ROOM, GROUP, DEVICE, &other_id).unwrap();
        assert_ne!(build_aad(&ids(), 5).unwrap(), build_aad(&other, 5).unwrap());
        assert_ne!(build_aad(&ids(), 5).unwrap(), build_aad(&ids(), 6).unwrap());
    }

    #[test]
    fn validates_ids_keys_and_ciphertext_budget() {
        for invalid in [
            "".to_string(),
            "00".repeat(16),
            "zz".repeat(16),
            "11".repeat(15),
        ] {
            assert!(seal(&invalid, GROUP, DEVICE, CONTENT, b"data").is_err());
        }
        assert!(seal(ROOM, GROUP, DEVICE, CONTENT, b"").is_err());
        assert!(
            seal(
                ROOM,
                GROUP,
                DEVICE,
                CONTENT,
                &vec![0; MAX_PLAINTEXT_SIZE + 1]
            )
            .is_err()
        );

        let key = [1; KEY_SIZE];
        let nonce = [2; NONCE_SIZE];
        let ciphertext = seal_ciphertext(&key, &nonce, &ids(), b"data").unwrap();
        assert_eq!(ciphertext.len(), b"data".len() + OVERHEAD);
        assert_eq!(ciphertext[0], VERSION);
        assert_eq!(&ciphertext[1..HEADER_SIZE], &nonce[..]);
        assert_eq!(
            open(ROOM, GROUP, DEVICE, CONTENT, &key, &ciphertext).unwrap(),
            b"data"
        );

        for length in [0, 15, 17] {
            assert!(open(ROOM, GROUP, DEVICE, CONTENT, &vec![0; length], &ciphertext).is_err());
        }
        for length in [0, 1, 28] {
            let error = open(ROOM, GROUP, DEVICE, CONTENT, &key, &vec![0; length]).unwrap_err();
            assert!(error.to_string().contains("invalid ciphertext size"));
        }
        let oversized = vec![0; MAX_SEALED_SIZE + 1];
        let error = open(ROOM, GROUP, DEVICE, CONTENT, &key, &oversized).unwrap_err();
        assert!(error.to_string().contains("invalid ciphertext size"));

        let mut tampered = ciphertext.clone();
        tampered[0] = 2;
        assert!(open(ROOM, GROUP, DEVICE, CONTENT, &key, &tampered).is_err());
    }
}
