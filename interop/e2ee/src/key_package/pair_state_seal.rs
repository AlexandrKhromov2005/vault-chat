//! Private native AES-256-GCM sealed framing for bounded pair-state records.
//!
//! This is a lower-level primitive only. The caller must derive a typed
//! canonical scope AAD and use a dedicated key; this module neither constructs
//! scope AAD nor selects keys. The outer v1 format is fixed and not
//! caller-selected: one version byte, a per-seal OS-generated 12-byte nonce, a
//! big-endian u32 exact ciphertext length, and AES-256-GCM ciphertext with its
//! 16-byte tag. Plaintext and AAD must be nonempty and bounded, with AAD at
//! most 512 bytes. Opening validates the exact ciphertext length and record cap
//! including nonce and tag before decrypting, and returns authenticated
//! plaintext in `Zeroizing<Vec<u8>>`; it performs no map decoding.
//!
//! The module exposes no public crate, FFI or WASM API, performs no file I/O
//! and is not integrated into lifecycle or product storage. It is currently
//! exercised only by stage-0 `trusted_pair` tests, so dead-code analysis is
//! allowed narrowly for this private module only.
#![allow(dead_code)]

use super::pair_state_codec::{
    MAX_SNAPSHOT_RECORD_SIZE, MAX_SNAPSHOT_TOTAL_BYTES, SNAPSHOT_HEADER_LEN, SNAPSHOT_NONCE_LEN,
    SNAPSHOT_OVERHEAD, SNAPSHOT_TAG_LEN,
};
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

const SNAPSHOT_RECORD_VERSION: u8 = 1;
pub(super) const MAX_SEALED_AAD_SIZE: usize = 512;

pub(super) fn seal(plaintext: &[u8], key: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, ()> {
    if plaintext.is_empty()
        || plaintext.len() > MAX_SNAPSHOT_TOTAL_BYTES
        || aad.is_empty()
        || aad.len() > MAX_SEALED_AAD_SIZE
    {
        return Err(());
    }
    let mut rng = OsRng;
    let mut nonce = [0u8; SNAPSHOT_NONCE_LEN];
    rng.try_fill_bytes(&mut nonce).map_err(|_| ())?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| ())?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ())?;
    if ciphertext.is_empty() {
        return Err(());
    }
    if ciphertext.len() > MAX_SNAPSHOT_TOTAL_BYTES + SNAPSHOT_TAG_LEN {
        return Err(());
    }
    let ciphertext_len = u32::try_from(ciphertext.len()).map_err(|_| ())?;
    let total_len = SNAPSHOT_HEADER_LEN
        .checked_add(ciphertext.len())
        .ok_or(())?;
    if total_len > MAX_SNAPSHOT_RECORD_SIZE {
        return Err(());
    }
    let mut record = Vec::with_capacity(total_len);
    record.push(SNAPSHOT_RECORD_VERSION);
    record.extend_from_slice(&nonce);
    record.extend_from_slice(&ciphertext_len.to_be_bytes());
    record.extend_from_slice(&ciphertext);
    if record.len() != total_len {
        return Err(());
    }
    Ok(record)
}

pub(super) fn open(
    record: &[u8],
    key: &[u8; 32],
    expected_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    if expected_aad.is_empty() || expected_aad.len() > MAX_SEALED_AAD_SIZE {
        return Err(());
    }
    if record.len() < SNAPSHOT_OVERHEAD + 1 || record.len() > MAX_SNAPSHOT_RECORD_SIZE {
        return Err(());
    }
    if record[0] != SNAPSHOT_RECORD_VERSION {
        return Err(());
    }
    let nonce = &record[1..1 + SNAPSHOT_NONCE_LEN];
    let length_start = 1 + SNAPSHOT_NONCE_LEN;
    let length_bytes: [u8; 4] = record[length_start..SNAPSHOT_HEADER_LEN]
        .try_into()
        .map_err(|_| ())?;
    let declared = u32::from_be_bytes(length_bytes) as usize;
    if declared < SNAPSHOT_TAG_LEN + 1 || declared > MAX_SNAPSHOT_TOTAL_BYTES + SNAPSHOT_TAG_LEN {
        return Err(());
    }
    let expected_len = SNAPSHOT_HEADER_LEN.checked_add(declared).ok_or(())?;
    if expected_len != record.len() {
        return Err(());
    }
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| ())?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: &record[SNAPSHOT_HEADER_LEN..],
                    aad: expected_aad,
                },
            )
            .map_err(|_| ())?,
    );
    if plaintext.is_empty() || plaintext.len() > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(());
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_enforce_aad_and_plaintext_bounds() {
        let key = Zeroizing::new([0x5au8; 32]);
        let aad = [0x11u8; MAX_SEALED_AAD_SIZE];
        assert!(seal(b"plaintext", &key, &[]).is_err());
        assert!(seal(b"plaintext", &key, &[0x11u8; MAX_SEALED_AAD_SIZE + 1]).is_err());
        assert!(seal(&[], &key, &aad).is_err());
        let record = seal(b"plaintext", &key, &aad).unwrap();
        assert_eq!(open(&record, &key, &aad).unwrap().as_slice(), b"plaintext");
        assert!(open(&record, &key, &[]).is_err());
        assert!(open(&record, &key, &[0x11u8; MAX_SEALED_AAD_SIZE + 1]).is_err());
    }

    #[test]
    fn open_rejects_unauthenticated_or_empty_records_before_release() {
        let key = Zeroizing::new([0x5au8; 32]);
        let wrong_key = Zeroizing::new([0xbbu8; 32]);
        let aad = [0x11u8; 32];
        let record = seal(b"plaintext", &key, &aad).unwrap();
        assert!(open(&record, &wrong_key, &aad).is_err());
        assert!(open(&record, &key, &[0x12u8; 32]).is_err());
        for offset in [0, 1, SNAPSHOT_HEADER_LEN, record.len() - 1] {
            let mut corrupted = record.clone();
            corrupted[offset] ^= 1;
            assert!(open(&corrupted, &key, &aad).is_err());
        }
        assert!(open(&record[..record.len() - 1], &key, &aad).is_err());
        // Even a properly authenticated tag-only record represents forbidden
        // empty plaintext. Construct it directly to exercise the open guard.
        let nonce = [0x33u8; SNAPSHOT_NONCE_LEN];
        let cipher = Aes256Gcm::new_from_slice(&key[..]).unwrap();
        let tag = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(tag.len(), SNAPSHOT_TAG_LEN);
        let mut empty = vec![SNAPSHOT_RECORD_VERSION];
        empty.extend_from_slice(&nonce);
        empty.extend_from_slice(&(tag.len() as u32).to_be_bytes());
        empty.extend_from_slice(&tag);
        assert!(open(&empty, &key, &aad).is_err());
        assert_eq!(open(&record, &key, &aad).unwrap().as_slice(), b"plaintext");
    }

    #[test]
    fn seal_and_open_enforce_exact_record_cap() {
        let key = Zeroizing::new([0x5au8; 32]);
        let aad = [0x11u8; MAX_SEALED_AAD_SIZE];
        let max_plaintext = vec![0x22u8; MAX_SNAPSHOT_TOTAL_BYTES];
        let max_record = seal(&max_plaintext, &key, &aad).unwrap();
        assert_eq!(max_record.len(), MAX_SNAPSHOT_RECORD_SIZE);
        assert_eq!(
            open(&max_record, &key, &aad).unwrap().as_slice(),
            max_plaintext.as_slice()
        );
        let oversized_plaintext = vec![0x22u8; MAX_SNAPSHOT_TOTAL_BYTES + 1];
        assert!(seal(&oversized_plaintext, &key, &aad).is_err());
    }
}
