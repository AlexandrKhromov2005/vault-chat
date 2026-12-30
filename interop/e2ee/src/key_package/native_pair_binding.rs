//! Native UniFFI binding for the accepted-device `TrustedPairSession` core.
//!
//! The wrapper is deliberately thin: it only decodes and bounds the protected
//! trust states, canonical identifiers and bytes before forwarding them to the
//! native core, which owns roster, snapshot, key, AAD and replay checks. No
//! identity seed, signer callback, OpenMLS provider or private session state
//! is serialized or exported.
//!
//! This object is in-memory only. It does not make KeyPackage delivery durable
//! or replay-resistant across process restarts. The caller MUST atomically
//! consume or journal a sealed KeyPackage record before invoking
//! `join_pair_session`; no automatic replay guarantee is made across process
//! lifetimes.

use super::{
    CIPHERSUITE, ED25519_SIGNATURE_LEN, MAX_RECORD_SIZE, MAX_SIGNER_PAYLOAD_SIZE, RECORD_OVERHEAD,
    TrustedPairAddition, TrustedPairSession,
};
use crate::device_identity::{TrustAcceptor, decode_uuid};
use crate::envelope::MAX_ENVELOPE_SIZE;
use crate::group::{
    MAX_AAD_SIZE, MAX_CIPHERTEXT_SIZE, MAX_KEY_PACKAGE_SIZE, MAX_PLAINTEXT_SIZE,
    MAX_RATCHET_TREE_SIZE, MAX_WELCOME_SIZE,
};
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use std::fmt;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Generic opaque binding error. It has one fixed display message and never
/// carries or echoes input bytes, trust state, keys, signatures or payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum PairSessionError {
    Rejected,
}

impl fmt::Display for PairSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => f.write_str("trusted pair operation rejected"),
        }
    }
}

impl std::error::Error for PairSessionError {}

/// Synchronous native callback for Ed25519 signing of exact MLS signing
/// payloads built by the native pair session core.
///
/// Returning `None` refuses signing. The adapter bounds the payload before
/// invoking the callback and requires exactly 64 signature bytes; the core
/// wrapper then verifies the signature strictly against the active trusted
/// device public key. The callback is invoked only for the duration of one
/// operation and is never retained.
#[uniffi::export(callback_interface)]
pub trait PairSessionSigner: Send + Sync {
    fn sign(&self, payload: Vec<u8>) -> Option<Vec<u8>>;
}

const BOUND_ENVELOPE_SIGNER_PAYLOAD_SIZE: usize = MAX_PLAINTEXT_SIZE + 2 * 1024;

struct PairCallbackSigner<'a> {
    callback: &'a dyn PairSessionSigner,
    max_payload_size: usize,
}

impl Signer for PairCallbackSigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.len() > self.max_payload_size {
            return Err(SignerError::InvalidSignature);
        }
        let signature = self
            .callback
            .sign(payload.to_vec())
            .ok_or(SignerError::SigningError)?;
        if signature.len() != ED25519_SIGNATURE_LEN {
            return Err(SignerError::InvalidSignature);
        }
        Ok(signature)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        CIPHERSUITE.signature_algorithm()
    }
}

/// Opaque native UniFFI pair session. UniFFI hands out `Arc<Self>`, so access
/// to the inner `TrustedPairSession` uses a nonblocking `Mutex`; a busy or
/// poisoned lock fails closed. A reentrant signer cannot deadlock the session.
///
/// This handle is in-memory only and exports no provider, seed, key or group
/// serialization.
#[derive(uniffi::Object)]
pub struct PairSession {
    inner: Mutex<TrustedPairSession>,
}

/// Result of creating the native pair: the opaque owner session plus the
/// TLS-serialized membership objects for the peer.
#[derive(uniffi::Record)]
pub struct PairSessionCreateResult {
    pub session: Arc<PairSession>,
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
    pub ratchet_tree: Vec<u8>,
}

/// Uncommitted generation-1 candidate from a fresh room-bound Welcome.
/// No live session, plaintext, provider, or key crosses this boundary. The
/// caller must bind the reference to its durable consumed tombstone and
/// atomically install state plus the join-ack-pending marker. Neither a
/// returned candidate nor its persisted bytes authorizes application sends.
#[derive(uniffi::Record)]
pub struct PairJournalJoinCandidate {
    pub consumed_reference: String,
    pub epoch: u64,
    pub generation: u64,
    pub sealed: Vec<u8>,
}

/// Minimal public context of a room-bound pair session. Only canonical
/// lowercase UUID strings and the current MLS epoch are exposed; no key,
/// provider, credential, trust state or transport state crosses this record.
#[derive(uniffi::Record)]
pub struct RoomBoundContext {
    pub room_id: String,
    pub group_id: String,
    pub epoch: u64,
    pub self_device_id: String,
}

fn parse_trust(state_json: &str) -> Result<TrustAcceptor, PairSessionError> {
    TrustAcceptor::from_state_json(state_json).map_err(|_| PairSessionError::Rejected)
}

fn parse_id(input: &str) -> Result<[u8; 16], PairSessionError> {
    decode_uuid(input).map_err(|_| PairSessionError::Rejected)
}

fn parse_scope(scope: Vec<u8>) -> Result<[u8; 32], PairSessionError> {
    let scope: [u8; 32] = scope.try_into().map_err(|_| PairSessionError::Rejected)?;
    if scope == [0u8; 32] {
        return Err(PairSessionError::Rejected);
    }
    Ok(scope)
}

fn lower_hex_nibble(byte: u8) -> Result<u8, PairSessionError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(PairSessionError::Rejected),
    }
}

fn parse_reference(input: &str) -> Result<[u8; 32], PairSessionError> {
    let bytes = input.as_bytes();
    if bytes.len() != 64 {
        return Err(PairSessionError::Rejected);
    }
    let mut reference = [0u8; 32];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let high = lower_hex_nibble(pair[0])?;
        let low = lower_hex_nibble(pair[1])?;
        reference[index] = (high << 4) | low;
    }
    if reference == [0u8; 32] {
        return Err(PairSessionError::Rejected);
    }
    Ok(reference)
}

fn parse_wrapping_key(wrapping_key: Vec<u8>) -> Result<Zeroizing<[u8; 32]>, PairSessionError> {
    let wrapping_key = Zeroizing::new(wrapping_key);
    if wrapping_key.len() != 32 {
        return Err(PairSessionError::Rejected);
    }
    let mut fixed = Zeroizing::new([0u8; 32]);
    fixed.copy_from_slice(&wrapping_key);
    Ok(fixed)
}

fn check_nonempty_bounded(bytes: &[u8], max: usize) -> Result<(), PairSessionError> {
    if bytes.is_empty() || bytes.len() > max {
        return Err(PairSessionError::Rejected);
    }
    Ok(())
}

fn check_sealed_record(record: &[u8]) -> Result<(), PairSessionError> {
    if record.len() < RECORD_OVERHEAD + 1 || record.len() > MAX_RECORD_SIZE {
        return Err(PairSessionError::Rejected);
    }
    Ok(())
}

struct ParsedCreateInputs {
    self_trust: TrustAcceptor,
    peer_trust: TrustAcceptor,
    self_user_id: [u8; 16],
    self_device_id: [u8; 16],
    peer_user_id: [u8; 16],
    peer_device_id: [u8; 16],
    group_id: [u8; 16],
    room_id: Option<[u8; 16]>,
}

#[allow(clippy::too_many_arguments)]
fn parse_create_inputs(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: Option<&str>,
    peer_key_package: &[u8],
) -> Result<ParsedCreateInputs, PairSessionError> {
    let self_trust = parse_trust(self_state_json)?;
    let peer_trust = parse_trust(peer_state_json)?;
    let self_user_id = parse_id(self_user_id)?;
    let self_device_id = parse_id(self_device_id)?;
    let peer_user_id = parse_id(peer_user_id)?;
    let peer_device_id = parse_id(peer_device_id)?;
    let group_id = parse_id(group_id)?;
    let room_id = match room_id {
        Some(room_id) => Some(parse_id(room_id)?),
        None => None,
    };
    check_nonempty_bounded(peer_key_package, MAX_KEY_PACKAGE_SIZE)?;
    Ok(ParsedCreateInputs {
        self_trust,
        peer_trust,
        self_user_id,
        self_device_id,
        peer_user_id,
        peer_device_id,
        group_id,
        room_id,
    })
}

#[allow(clippy::too_many_arguments)]
fn create_pair_session_inner(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: Option<&str>,
    peer_key_package: Vec<u8>,
    signer: Box<dyn PairSessionSigner>,
) -> Result<PairSessionCreateResult, PairSessionError> {
    let parsed = parse_create_inputs(
        self_state_json,
        self_user_id,
        self_device_id,
        peer_state_json,
        peer_user_id,
        peer_device_id,
        group_id,
        room_id,
        &peer_key_package,
    )?;
    let callback_signer = PairCallbackSigner {
        callback: signer.as_ref(),
        max_payload_size: MAX_SIGNER_PAYLOAD_SIZE,
    };
    let (session, addition) = match parsed.room_id {
        Some(room_id) => TrustedPairSession::create_room_bound(
            &parsed.self_trust,
            parsed.self_user_id,
            parsed.self_device_id,
            &callback_signer,
            &parsed.peer_trust,
            parsed.peer_user_id,
            parsed.peer_device_id,
            &peer_key_package,
            parsed.group_id,
            room_id,
        ),
        None => TrustedPairSession::create(
            &parsed.self_trust,
            parsed.self_user_id,
            parsed.self_device_id,
            &callback_signer,
            &parsed.peer_trust,
            parsed.peer_user_id,
            parsed.peer_device_id,
            &peer_key_package,
            parsed.group_id,
        ),
    }
    .map_err(|_| PairSessionError::Rejected)?;
    let TrustedPairAddition {
        commit,
        welcome,
        ratchet_tree,
    } = addition;
    Ok(PairSessionCreateResult {
        session: Arc::new(PairSession {
            inner: Mutex::new(session),
        }),
        commit,
        welcome,
        ratchet_tree,
    })
}

/// Create the legacy native pair session as the owner and return its opaque
/// session handle with the peer's bounded commit, Welcome and ratchet tree.
///
/// This legacy entry point remains non-room-bound and has no fallback to room
/// binding. `self_state_json` and `peer_state_json` must be the caller's
/// protected accepted `TrustState` JSON. User, device and group identifiers
/// must be canonical lowercase non-nil UUIDs. The peer KeyPackage wire bytes
/// are bounded before the synchronous `PairSessionSigner` callback is invoked;
/// the native core performs trusted-device, credential, lifetime and roster
/// checks and verifies the callback signature against the trusted key.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn create_pair_session(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    peer_key_package: Vec<u8>,
    signer: Box<dyn PairSessionSigner>,
) -> Result<PairSessionCreateResult, PairSessionError> {
    create_pair_session_inner(
        self_state_json,
        self_user_id,
        self_device_id,
        peer_state_json,
        peer_user_id,
        peer_device_id,
        group_id,
        None,
        peer_key_package,
        signer,
    )
}

/// Create a room-bound native pair session as the owner.
///
/// `room_id` is an explicit canonical lowercase non-nil UUID, separate from
/// `group_id`; it is never derived or defaulted and a legacy fallback is never
/// attempted on failure. The peer KeyPackage must advertise the signed
/// LeafNode `0xF101` room-context capability. All trust, identity, size,
/// signer and nonblocking lock constraints of `create_pair_session` apply.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn create_room_bound_pair_session(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: &str,
    peer_key_package: Vec<u8>,
    signer: Box<dyn PairSessionSigner>,
) -> Result<PairSessionCreateResult, PairSessionError> {
    create_pair_session_inner(
        self_state_json,
        self_user_id,
        self_device_id,
        peer_state_json,
        peer_user_id,
        peer_device_id,
        group_id,
        Some(room_id),
        peer_key_package,
        signer,
    )
}

struct JoinedPair {
    session: TrustedPairSession,
    self_trust: TrustAcceptor,
    peer_trust: TrustAcceptor,
}

#[allow(clippy::too_many_arguments)]
fn join_pair_session_inner(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: Option<&str>,
    sealed_record: Vec<u8>,
    wrapping_key: Zeroizing<[u8; 32]>,
    scope: Vec<u8>,
    reference: &str,
    welcome: Vec<u8>,
    ratchet_tree: Vec<u8>,
) -> Result<JoinedPair, PairSessionError> {
    let self_trust = parse_trust(self_state_json)?;
    let peer_trust = parse_trust(peer_state_json)?;
    let self_user_id = parse_id(self_user_id)?;
    let self_device_id = parse_id(self_device_id)?;
    let peer_user_id = parse_id(peer_user_id)?;
    let peer_device_id = parse_id(peer_device_id)?;
    let group_id = parse_id(group_id)?;
    let room_id = match room_id {
        Some(room_id) => Some(parse_id(room_id)?),
        None => None,
    };
    let scope = parse_scope(scope)?;
    let reference = parse_reference(reference)?;
    check_sealed_record(&sealed_record)?;
    check_nonempty_bounded(&welcome, MAX_WELCOME_SIZE)?;
    check_nonempty_bounded(&ratchet_tree, MAX_RATCHET_TREE_SIZE)?;

    let session = match room_id {
        Some(room_id) => TrustedPairSession::join_room_bound(
            &sealed_record,
            *wrapping_key,
            scope,
            reference,
            &self_trust,
            self_user_id,
            self_device_id,
            &peer_trust,
            peer_user_id,
            peer_device_id,
            group_id,
            room_id,
            &welcome,
            &ratchet_tree,
        ),
        None => TrustedPairSession::join(
            &sealed_record,
            *wrapping_key,
            scope,
            reference,
            &self_trust,
            self_user_id,
            self_device_id,
            &peer_trust,
            peer_user_id,
            peer_device_id,
            group_id,
            &welcome,
            &ratchet_tree,
        ),
    }
    .map_err(|_| PairSessionError::Rejected)?;
    Ok(JoinedPair {
        session,
        self_trust,
        peer_trust,
    })
}

/// Restore the caller's exact sealed KeyPackage record and join the expected
/// legacy native pair group.
///
/// This legacy entry point remains non-room-bound and rejects a room-bound
/// Welcome instead of falling back or relaxing the binding. The caller's
/// protected own and peer accepted `TrustState` JSON, canonical UUIDs, 32-byte
/// nonzero scope, canonical 64-character lowercase nonzero reference, bounded
/// sealed record, bounded Welcome/ratchet tree and the caller-protected 32-byte
/// wrapping key are validated before the native core authenticates the record
/// and verifies the roster. The wrapping-key input `Vec` and its fixed-size
/// copy are zeroized immediately on drop, including every error path; neither
/// they nor any provider are exported.
///
/// The caller MUST atomically consume/journal the sealed KeyPackage record
/// before invoking this function. This binding is in-memory only and provides
/// no automatic replay guarantee across process restarts.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn join_pair_session(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    sealed_record: Vec<u8>,
    wrapping_key: Vec<u8>,
    scope: Vec<u8>,
    reference: &str,
    welcome: Vec<u8>,
    ratchet_tree: Vec<u8>,
) -> Result<Arc<PairSession>, PairSessionError> {
    join_pair_session_inner(
        self_state_json,
        self_user_id,
        self_device_id,
        peer_state_json,
        peer_user_id,
        peer_device_id,
        group_id,
        None,
        sealed_record,
        parse_wrapping_key(wrapping_key)?,
        scope,
        reference,
        welcome,
        ratchet_tree,
    )
    .map(|joined| {
        Arc::new(PairSession {
            inner: Mutex::new(joined.session),
        })
    })
}

/// Restore the caller's exact sealed KeyPackage record and join the expected
/// room-bound native pair group.
///
/// `room_id` is an explicit canonical lowercase non-nil UUID, separate from
/// `group_id`; it is never derived or defaulted and no legacy fallback is
/// attempted on failure. The sealed record, trust snapshots, canonical
/// identifiers, bounds, zeroized wrapping key and nonblocking validation match
/// `join_pair_session`, and both the local package and Welcome/ratchet state
/// must satisfy the native strict `0xF101` room-context profile.
///
/// The caller MUST atomically consume/journal the sealed KeyPackage record
/// before invoking this function. This binding is in-memory only and provides
/// no automatic replay guarantee across process restarts.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn join_room_bound_pair_session(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: &str,
    sealed_record: Vec<u8>,
    wrapping_key: Vec<u8>,
    scope: Vec<u8>,
    reference: &str,
    welcome: Vec<u8>,
    ratchet_tree: Vec<u8>,
) -> Result<Arc<PairSession>, PairSessionError> {
    join_pair_session_inner(
        self_state_json,
        self_user_id,
        self_device_id,
        peer_state_json,
        peer_user_id,
        peer_device_id,
        group_id,
        Some(room_id),
        sealed_record,
        parse_wrapping_key(wrapping_key)?,
        scope,
        reference,
        welcome,
        ratchet_tree,
    )
    .map(|joined| {
        Arc::new(PairSession {
            inner: Mutex::new(joined.session),
        })
    })
}

/// Produce a sealed initial journal candidate directly from a fresh Welcome.
///
/// This deliberately has no path from an existing `PairSession`: an arbitrary
/// live ratchet must never be converted into a new generation-1 journal. The
/// caller MUST already have irreversibly consumed the local KeyPackage under
/// its journal lock, hold the exclusive install ownership, and supply the
/// current protected trust snapshots, exact package reference, independent
/// pair-state scope and wrapping key. Distinct scopes and keys are required.
/// This function cannot verify local disk commits; storage, unique reference
/// ownership, acknowledgement, post-Welcome Update Commit and leaf lifetime
/// gating remain external and are NOT activated by this binding.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn prepare_room_bound_pair_journal_join(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: &str,
    sealed_record: Vec<u8>,
    key_package_wrapping_key: Vec<u8>,
    key_package_scope: Vec<u8>,
    reference: &str,
    welcome: Vec<u8>,
    ratchet_tree: Vec<u8>,
    pair_state_wrapping_key: Vec<u8>,
    pair_state_scope: Vec<u8>,
) -> Result<PairJournalJoinCandidate, PairSessionError> {
    // Parse both before propagating errors, so both FFI key inputs are wiped
    // even if the first input is malformed.
    let key_package_key = parse_wrapping_key(key_package_wrapping_key);
    let pair_state_key = parse_wrapping_key(pair_state_wrapping_key);
    let key_package_key = key_package_key?;
    let pair_state_key = pair_state_key?;
    let pair_state_scope = parse_scope(pair_state_scope)?;
    if *key_package_key == [0; 32]
        || *pair_state_key == [0; 32]
        || *key_package_key == *pair_state_key
        || key_package_scope.as_slice() == pair_state_scope.as_slice()
    {
        return Err(PairSessionError::Rejected);
    }
    let JoinedPair {
        session,
        self_trust,
        peer_trust,
    } = join_pair_session_inner(
        self_state_json,
        self_user_id,
        self_device_id,
        peer_state_json,
        peer_user_id,
        peer_device_id,
        group_id,
        Some(room_id),
        sealed_record,
        key_package_key,
        key_package_scope,
        reference,
        welcome,
        ratchet_tree,
    )?;
    let (epoch, sealed) = session
        .into_initial_journal_sealed(&self_trust, &peer_trust, pair_state_scope, &pair_state_key)
        .map_err(|_| PairSessionError::Rejected)?;
    Ok(PairJournalJoinCandidate {
        consumed_reference: reference.to_owned(),
        epoch,
        generation: 1,
        sealed,
    })
}

/// Authenticate the exact sealed generation-1 receiver record under current
/// protected trust and the claim-derived storage scope. Returns only the
/// deterministic lowercase ACK identity; no session, key, plaintext, signer
/// or ratchet operation is exposed. The caller must already verify the exact
/// committed device claim and pair row under ownership. This is not a server
/// receipt, does not restore a data-plane handle, and cannot activate sends.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn authenticate_room_bound_pair_journal_join(
    self_state_json: &str,
    self_user_id: &str,
    self_device_id: &str,
    peer_state_json: &str,
    peer_user_id: &str,
    peer_device_id: &str,
    group_id: &str,
    room_id: &str,
    sealed_record: Vec<u8>,
    pair_state_wrapping_key: Vec<u8>,
    pair_state_scope: Vec<u8>,
    epoch: u64,
) -> Result<String, PairSessionError> {
    let key = parse_wrapping_key(pair_state_wrapping_key)?;
    let scope = parse_scope(pair_state_scope)?;
    let self_trust = parse_trust(self_state_json)?;
    let peer_trust = parse_trust(peer_state_json)?;
    let ack = TrustedPairSession::authenticate_initial_journal_sealed(
        &sealed_record,
        &key,
        scope,
        &self_trust,
        parse_id(self_user_id)?,
        parse_id(self_device_id)?,
        &peer_trust,
        parse_id(peer_user_id)?,
        parse_id(peer_device_id)?,
        parse_id(room_id)?,
        parse_id(group_id)?,
        epoch,
    )
    .map_err(|_| PairSessionError::Rejected)?;
    Ok(hex::encode(ack))
}

#[uniffi::export]
impl PairSession {
    /// Create one bounded application message after checking the caller's
    /// current protected own and peer accepted trust snapshots and invoking
    /// the synchronous external signer for this send only.
    ///
    /// The callback is not stored; the native core verifies its exact 64-byte
    /// Ed25519 signature against the trusted device key and returns only the
    /// public TLS ciphertext bytes.
    pub fn send(
        &self,
        self_state_json: &str,
        peer_state_json: &str,
        aad: Vec<u8>,
        plaintext: Vec<u8>,
        signer: Box<dyn PairSessionSigner>,
    ) -> Result<Vec<u8>, PairSessionError> {
        check_nonempty_bounded(&aad, MAX_AAD_SIZE)?;
        check_nonempty_bounded(&plaintext, MAX_PLAINTEXT_SIZE)?;
        let self_trust = parse_trust(self_state_json)?;
        let peer_trust = parse_trust(peer_state_json)?;
        let callback_signer = PairCallbackSigner {
            callback: signer.as_ref(),
            max_payload_size: MAX_SIGNER_PAYLOAD_SIZE,
        };
        let mut session = self
            .inner
            .try_lock()
            .map_err(|_| PairSessionError::Rejected)?;
        session
            .create_message(&self_trust, &peer_trust, &callback_signer, &aad, &plaintext)
            .map_err(|_| PairSessionError::Rejected)
    }

    /// Create one bounded canonical version-1 text envelope on a room-bound
    /// session by forwarding unchanged to the native
    /// `TrustedPairSession::create_message_envelope` core.
    ///
    /// `client_message_id` must be a canonical lowercase non-nil UUID string;
    /// legacy sessions reject without fallback. The native core composes the
    /// canonical AAD and MLS message without any FFI AAD/MLS implementation and
    /// verifies the callback's exact 64-byte signature strictly. Only this
    /// room-bound envelope path uses the 18 KiB signer payload cap for MLS
    /// framing and AAD overhead; pairing and raw sends stay at 16 KiB. UniFFI
    /// marshals the `Vec<u8>` arguments across the boundary before these
    /// checks, so transport callers must enforce the plaintext and envelope
    /// bounds before invoking this method. Errors are generic and never echo
    /// input bytes, trust state, keys or signatures.
    pub fn send_envelope(
        &self,
        self_state_json: &str,
        peer_state_json: &str,
        client_message_id: &str,
        plaintext: Vec<u8>,
        signer: Box<dyn PairSessionSigner>,
    ) -> Result<Vec<u8>, PairSessionError> {
        check_nonempty_bounded(&plaintext, MAX_PLAINTEXT_SIZE)?;
        let client_message_id = parse_id(client_message_id)?;
        let self_trust = parse_trust(self_state_json)?;
        let peer_trust = parse_trust(peer_state_json)?;
        let callback_signer = PairCallbackSigner {
            callback: signer.as_ref(),
            max_payload_size: BOUND_ENVELOPE_SIGNER_PAYLOAD_SIZE,
        };
        let mut session = self
            .inner
            .try_lock()
            .map_err(|_| PairSessionError::Rejected)?;
        session
            .create_message_envelope(
                &self_trust,
                &peer_trust,
                &callback_signer,
                client_message_id,
                &plaintext,
            )
            .map_err(|_| PairSessionError::Rejected)
    }

    /// Decrypt one bounded application message only after checking the
    /// caller's current protected own and peer accepted trust snapshots,
    /// expected AAD, authenticated peer member and expected peer credential.
    ///
    /// Returns only authenticated plaintext bytes; errors are generic and
    /// never echo AAD, ciphertext or trust input.
    pub fn decrypt(
        &self,
        self_state_json: &str,
        peer_state_json: &str,
        expected_aad: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, PairSessionError> {
        check_nonempty_bounded(&expected_aad, MAX_AAD_SIZE)?;
        check_nonempty_bounded(&ciphertext, MAX_CIPHERTEXT_SIZE)?;
        let self_trust = parse_trust(self_state_json)?;
        let peer_trust = parse_trust(peer_state_json)?;
        let mut session = self
            .inner
            .try_lock()
            .map_err(|_| PairSessionError::Rejected)?;
        session
            .decrypt_message(&self_trust, &peer_trust, &expected_aad, &ciphertext)
            .map_err(|_| PairSessionError::Rejected)
    }

    /// Decrypt one bounded canonical version-1 text envelope on a room-bound
    /// session by forwarding unchanged to the native
    /// `TrustedPairSession::decrypt_message_envelope` core.
    ///
    /// `expected_client_message_id` must be a canonical lowercase non-nil UUID
    /// string. Length bounds, UUID, trust snapshots and the nonblocking session
    /// lock are checked before the native core validates the fixed-`u32`
    /// envelope, canonical AAD metadata, expected client ID, peer sender, room,
    /// group, epoch, content type, authenticated MLS state and replay. Legacy
    /// sessions reject without fallback. UniFFI marshals the `Vec<u8>`
    /// arguments across the boundary before these checks, so transport callers
    /// must enforce the envelope bound before invoking this method. Errors are
    /// generic and never echo AAD, ciphertext, trust input or plaintext.
    pub fn decrypt_envelope(
        &self,
        self_state_json: &str,
        peer_state_json: &str,
        expected_client_message_id: &str,
        envelope: Vec<u8>,
    ) -> Result<Vec<u8>, PairSessionError> {
        check_nonempty_bounded(&envelope, MAX_ENVELOPE_SIZE)?;
        let expected_client_message_id = parse_id(expected_client_message_id)?;
        let self_trust = parse_trust(self_state_json)?;
        let peer_trust = parse_trust(peer_state_json)?;
        let mut session = self
            .inner
            .try_lock()
            .map_err(|_| PairSessionError::Rejected)?;
        session
            .decrypt_message_envelope(
                &self_trust,
                &peer_trust,
                expected_client_message_id,
                &envelope,
            )
            .map_err(|_| PairSessionError::Rejected)
    }

    /// Return the minimal public context of a room-bound pair session:
    /// canonical lowercase room/group/self-device UUID strings and the current
    /// MLS epoch.
    ///
    /// The current protected self and peer accepted `TrustState` JSON must
    /// match the session's stored snapshots and still validate the bound room,
    /// roster, keys and peer index via the native core. Legacy non-room-bound
    /// sessions and invalid/current mismatch trust are rejected without
    /// fallback. No secret, provider, key, credential or transport state is
    /// returned.
    pub fn room_bound_context(
        &self,
        self_state_json: &str,
        peer_state_json: &str,
    ) -> Result<RoomBoundContext, PairSessionError> {
        let self_trust = parse_trust(self_state_json)?;
        let peer_trust = parse_trust(peer_state_json)?;
        let session = self
            .inner
            .try_lock()
            .map_err(|_| PairSessionError::Rejected)?;
        let (room_id, group_id, epoch, self_device_id) = session
            .bound_context(&self_trust, &peer_trust)
            .map_err(|_| PairSessionError::Rejected)?;
        Ok(RoomBoundContext {
            room_id: Uuid::from_bytes(room_id).to_string(),
            group_id: Uuid::from_bytes(group_id).to_string(),
            epoch,
            self_device_id: Uuid::from_bytes(self_device_id).to_string(),
        })
    }
}
