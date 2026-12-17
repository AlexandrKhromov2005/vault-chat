//! Opaque per-instance MLS client sessions for the WASM and Kotlin bindings
//! (issue #199 interop spike). Both wrappers are thin: they decode hex inputs
//! within the `group.rs` byte budgets and delegate to the same `Participant`
//! operations. No cryptography is implemented here, no private key, provider,
//! group or MLS state is exported, and there is no global handle map: each
//! instance owns its own in-memory state. This is an in-memory spike, not
//! durable storage.
//!
//! Hex length budgets are checked before this module's own hex decoding and
//! allocation of the decoded bytes, and the WASM wrapper checks the plaintext
//! byte budget before its explicit `Uint8Array` copy. UniFFI `String`/`Vec`
//! and WASM `&str` arguments are already marshalled/allocated before these Rust
//! checks, so callers/transport must bound them before the FFI boundary. Errors
//! carry only generic static messages and never reflect input bytes or key
//! material.

use crate::group::{
    self, MAX_AAD_SIZE, MAX_CIPHERTEXT_SIZE, MAX_KEY_PACKAGE_SIZE, MAX_PLAINTEXT_SIZE,
    MAX_RATCHET_TREE_SIZE, MAX_WELCOME_SIZE, Participant,
};

#[derive(Debug, uniffi::Error)]
pub enum SessionError {
    Rejected(String),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<group::GroupError> for SessionError {
    fn from(value: group::GroupError) -> Self {
        Self::Rejected(value.to_string())
    }
}

/// Decode a non-empty hex string within a byte budget. The encoded length is
/// checked against the budget before `hex::decode` allocates the decoded
/// output; the input `&str` has already been allocated by the caller or FFI
/// marshalling.
fn decode_hex(value: &str, max_bytes: usize) -> Result<Vec<u8>, SessionError> {
    if value.is_empty() || value.len() % 2 != 0 || value.len() > max_bytes * 2 {
        return Err(SessionError::Rejected("invalid hex input size".into()));
    }
    hex::decode(value).map_err(|_| SessionError::Rejected("invalid hex input".into()))
}

/// Decode a 128-bit identifier: exactly 32 hex characters, checked before
/// decoding. Nil rejection stays with the `Participant` operations.
fn decode_id(value: &str) -> Result<[u8; 16], SessionError> {
    if value.len() != 32 {
        return Err(SessionError::Rejected(
            "identifier must contain 128 bits".into(),
        ));
    }
    let decoded =
        hex::decode(value).map_err(|_| SessionError::Rejected("invalid identifier hex".into()))?;
    let bytes: [u8; 16] = decoded
        .try_into()
        .map_err(|_| SessionError::Rejected("identifier must contain 128 bits".into()))?;
    Ok(bytes)
}

/// TLS-serialized membership objects produced by a successful Add, hex-encoded.
#[derive(uniffi::Record)]
pub struct Addition {
    pub commit: String,
    pub welcome: String,
    pub ratchet_tree: String,
}

/// Shared hex-level session core used by both platform wrappers.
pub(crate) struct Session {
    participant: Participant,
}

impl Session {
    pub(crate) fn new(device_identity_hex: &str) -> Result<Self, SessionError> {
        let identity = decode_id(device_identity_hex)?;
        Ok(Self {
            participant: Participant::new(identity)?,
        })
    }

    pub(crate) fn create_group(&mut self, group_id_hex: &str) -> Result<(), SessionError> {
        let group_id = decode_id(group_id_hex)?;
        self.participant.create_group(group_id).map_err(Into::into)
    }

    pub(crate) fn key_package(&self) -> Result<String, SessionError> {
        Ok(hex::encode(self.participant.key_package()?))
    }

    pub(crate) fn add_recipient(
        &mut self,
        key_package_hex: &str,
    ) -> Result<Addition, SessionError> {
        let key_package = decode_hex(key_package_hex, MAX_KEY_PACKAGE_SIZE)?;
        let addition = self.participant.add_recipient(&key_package)?;
        Ok(Addition {
            commit: hex::encode(addition.commit),
            welcome: hex::encode(addition.welcome),
            ratchet_tree: hex::encode(addition.ratchet_tree),
        })
    }

    pub(crate) fn join_group(
        &mut self,
        expected_group_id_hex: &str,
        welcome_hex: &str,
        ratchet_tree_hex: &str,
    ) -> Result<(), SessionError> {
        let expected_group = decode_id(expected_group_id_hex)?;
        let welcome = decode_hex(welcome_hex, MAX_WELCOME_SIZE)?;
        let ratchet_tree = decode_hex(ratchet_tree_hex, MAX_RATCHET_TREE_SIZE)?;
        self.participant
            .join_group(expected_group, &welcome, &ratchet_tree)
            .map_err(Into::into)
    }

    pub(crate) fn create_message(
        &mut self,
        aad_hex: &str,
        plaintext: &[u8],
    ) -> Result<String, SessionError> {
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(SessionError::Rejected("invalid plaintext size".into()));
        }
        let aad = decode_hex(aad_hex, MAX_AAD_SIZE)?;
        Ok(hex::encode(
            self.participant.create_message(&aad, plaintext)?,
        ))
    }

    pub(crate) fn decrypt_message(
        &mut self,
        expected_aad_hex: &str,
        ciphertext_hex: &str,
    ) -> Result<Vec<u8>, SessionError> {
        let expected_aad = decode_hex(expected_aad_hex, MAX_AAD_SIZE)?;
        let ciphertext = decode_hex(ciphertext_hex, MAX_CIPHERTEXT_SIZE)?;
        self.participant
            .decrypt_message(&expected_aad, &ciphertext)
            .map_err(Into::into)
    }
}

/// Native UniFFI object. UniFFI 0.29.5 hands out `Arc<Self>`, so mutable MLS
/// operations are serialized with a `Mutex`; a poisoned lock fails the
/// operation instead of touching possibly inconsistent state.
#[cfg(not(target_arch = "wasm32"))]
#[derive(uniffi::Object)]
pub struct MlsSession {
    inner: std::sync::Mutex<Session>,
}

#[cfg(not(target_arch = "wasm32"))]
impl MlsSession {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Session>, SessionError> {
        self.inner
            .lock()
            .map_err(|_| SessionError::Rejected("session lock poisoned".into()))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
impl MlsSession {
    #[uniffi::constructor]
    pub fn new(device_identity_hex: String) -> Result<std::sync::Arc<Self>, SessionError> {
        Ok(std::sync::Arc::new(Self {
            inner: std::sync::Mutex::new(Session::new(&device_identity_hex)?),
        }))
    }

    pub fn create_group(&self, group_id_hex: String) -> Result<(), SessionError> {
        self.lock()?.create_group(&group_id_hex)
    }

    pub fn key_package(&self) -> Result<String, SessionError> {
        self.lock()?.key_package()
    }

    pub fn add_recipient(&self, key_package_hex: String) -> Result<Addition, SessionError> {
        self.lock()?.add_recipient(&key_package_hex)
    }

    pub fn join_group(
        &self,
        expected_group_id_hex: String,
        welcome_hex: String,
        ratchet_tree_hex: String,
    ) -> Result<(), SessionError> {
        self.lock()?
            .join_group(&expected_group_id_hex, &welcome_hex, &ratchet_tree_hex)
    }

    pub fn create_message(
        &self,
        aad_hex: String,
        plaintext: Vec<u8>,
    ) -> Result<String, SessionError> {
        self.lock()?.create_message(&aad_hex, &plaintext)
    }

    pub fn decrypt_message(
        &self,
        expected_aad_hex: String,
        ciphertext_hex: String,
    ) -> Result<Vec<u8>, SessionError> {
        self.lock()?
            .decrypt_message(&expected_aad_hex, &ciphertext_hex)
    }
}

#[cfg(target_arch = "wasm32")]
fn js_error(error: SessionError) -> wasm_bindgen::JsError {
    wasm_bindgen::JsError::new(&error.to_string())
}

/// WASM session object. Each JS instance owns its own `Session`; methods take
/// `&mut self` because MLS operations advance the group/ratchet state.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct MlsSession {
    session: Session,
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl MlsSession {
    #[wasm_bindgen(constructor)]
    pub fn new(device_identity_hex: &str) -> Result<MlsSession, wasm_bindgen::JsError> {
        Ok(Self {
            session: Session::new(device_identity_hex).map_err(js_error)?,
        })
    }

    pub fn create_group(&mut self, group_id_hex: &str) -> Result<(), wasm_bindgen::JsError> {
        self.session.create_group(group_id_hex).map_err(js_error)
    }

    pub fn key_package(&mut self) -> Result<String, wasm_bindgen::JsError> {
        self.session.key_package().map_err(js_error)
    }

    pub fn add_recipient(
        &mut self,
        key_package_hex: &str,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsError> {
        let addition = self
            .session
            .add_recipient(key_package_hex)
            .map_err(js_error)?;
        let object = js_sys::Object::new();
        for (name, value) in [
            ("commit", addition.commit),
            ("welcome", addition.welcome),
            ("ratchet_tree", addition.ratchet_tree),
        ] {
            js_sys::Reflect::set(
                &object,
                &wasm_bindgen::JsValue::from_str(name),
                &wasm_bindgen::JsValue::from_str(&value),
            )
            .map_err(|_| wasm_bindgen::JsError::new("addition encoding failed"))?;
        }
        Ok(object.into())
    }

    pub fn join_group(
        &mut self,
        expected_group_id_hex: &str,
        welcome_hex: &str,
        ratchet_tree_hex: &str,
    ) -> Result<(), wasm_bindgen::JsError> {
        self.session
            .join_group(expected_group_id_hex, welcome_hex, ratchet_tree_hex)
            .map_err(js_error)
    }

    pub fn create_message(
        &mut self,
        aad_hex: &str,
        plaintext: js_sys::Uint8Array,
    ) -> Result<String, wasm_bindgen::JsError> {
        // Check the budget before copying the array into WASM memory.
        let length = plaintext.length() as usize;
        if length == 0 || length > MAX_PLAINTEXT_SIZE {
            return Err(wasm_bindgen::JsError::new("invalid plaintext size"));
        }
        self.session
            .create_message(aad_hex, &plaintext.to_vec())
            .map_err(js_error)
    }

    pub fn decrypt_message(
        &mut self,
        expected_aad_hex: &str,
        ciphertext_hex: &str,
    ) -> Result<Vec<u8>, wasm_bindgen::JsError> {
        self.session
            .decrypt_message(expected_aad_hex, ciphertext_hex)
            .map_err(js_error)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;

    // Regression for the native UniFFI object: it is handed out as
    // `Arc<MlsSession>`, so several threads may call it at once. The internal
    // Mutex must keep the MLS state consistent under concurrent use: the
    // ciphertexts stay distinct and the peer can still decrypt every one.
    //
    // Each thread collects its own records without a shared test mutex, so
    // create_message calls contend directly on the session mutex. Bob then
    // decrypts the collected messages concurrently; no cross-thread generation
    // order is assumed. No sleeps or timing assumptions.
    #[test]
    fn shared_arc_session_serializes_concurrent_operations() {
        const THREADS: usize = 4;
        const MESSAGES_PER_THREAD: usize = 8;
        let group_id = "77".repeat(16);

        let alice = MlsSession::new("11".repeat(16)).unwrap();
        alice.create_group(group_id.clone()).unwrap();
        let bob = MlsSession::new("22".repeat(16)).unwrap();
        let addition = alice.add_recipient(bob.key_package().unwrap()).unwrap();
        bob.join_group(group_id, addition.welcome, addition.ratchet_tree)
            .unwrap();

        let mut handles = Vec::new();
        for thread in 0..THREADS {
            let alice = Arc::clone(&alice);
            handles.push(std::thread::spawn(move || {
                let mut records = Vec::new();
                for index in 0..MESSAGES_PER_THREAD {
                    assert!(!alice.key_package().unwrap().is_empty());
                    assert!(!alice.key_package().unwrap().is_empty());
                    let aad = hex::encode(format!("aad-t{thread}-m{index}"));
                    let plaintext = format!("plaintext-t{thread}-m{index}").into_bytes();
                    let ciphertext = alice
                        .create_message(aad.clone(), plaintext.clone())
                        .unwrap();
                    records.push((aad, plaintext, ciphertext));
                }
                records
            }));
        }
        let mut records = Vec::new();
        for handle in handles {
            records.extend(handle.join().unwrap());
        }
        assert_eq!(records.len(), THREADS * MESSAGES_PER_THREAD);
        let distinct: HashSet<&String> = records
            .iter()
            .map(|(_, _, ciphertext)| ciphertext)
            .collect();
        assert_eq!(distinct.len(), THREADS * MESSAGES_PER_THREAD);

        // Per-thread creation order is preserved, but cross-thread generation
        // order is not assumed. MLS accepts out-of-order messages within an
        // epoch; each message is decrypted exactly once by a shared Bob.
        let records = Arc::new(records);
        let decrypt_handles: Vec<_> = (0..THREADS)
            .map(|thread| {
                let bob = Arc::clone(&bob);
                let records = Arc::clone(&records);
                std::thread::spawn(move || {
                    let mut decrypted_count = 0usize;
                    for index in (thread..records.len()).step_by(THREADS) {
                        let (aad, plaintext, ciphertext) = &records[index];
                        let decrypted = bob
                            .decrypt_message(aad.clone(), ciphertext.clone())
                            .unwrap();
                        assert_eq!(decrypted, *plaintext);
                        decrypted_count += 1;
                    }
                    decrypted_count
                })
            })
            .collect();
        let decrypted_total: usize = decrypt_handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .sum();
        assert_eq!(decrypted_total, THREADS * MESSAGES_PER_THREAD);
    }
}
