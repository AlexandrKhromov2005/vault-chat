use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, GroupId, KeyPackage, KeyPackageIn, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolMessage, ProtocolVersion,
    RatchetTreeIn, SenderRatchetConfiguration, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
// OpenMLS 0.9.2 counts the newest consumed generation slot against the
// configured tolerance, so 257 permits 256 actual out-of-order messages.
const SENDER_RATCHET_OUT_OF_ORDER_TOLERANCE: u32 = 257;
const SENDER_RATCHET_MAX_FORWARD_DISTANCE: u32 = 1024;
const MAX_PAST_EPOCHS: usize = 5;
pub(crate) const MAX_PLAINTEXT_SIZE: usize = 16 * 1024;
pub(crate) const MAX_AAD_SIZE: usize = 1024;
pub(crate) const MAX_KEY_PACKAGE_SIZE: usize = 16 * 1024;
pub(crate) const MAX_WELCOME_SIZE: usize = 64 * 1024;
pub(crate) const MAX_RATCHET_TREE_SIZE: usize = 128 * 1024;
pub(crate) const MAX_CIPHERTEXT_SIZE: usize = 64 * 1024;

fn sender_ratchet_configuration() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(
        SENDER_RATCHET_OUT_OF_ORDER_TOLERANCE,
        SENDER_RATCHET_MAX_FORWARD_DISTANCE,
    )
}

#[derive(Debug, PartialEq)]
pub(crate) enum GroupError {
    InvalidInput(&'static str),
    InvalidState(&'static str),
    Rejected(&'static str),
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidInput(message) | Self::InvalidState(message) | Self::Rejected(message) => {
                message
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for GroupError {}

pub(crate) struct Addition {
    pub(crate) commit: Vec<u8>,
    pub(crate) welcome: Vec<u8>,
    pub(crate) ratchet_tree: Vec<u8>,
}

pub(crate) struct Participant {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl Participant {
    pub(crate) fn new(identity: [u8; 16]) -> Result<Self, GroupError> {
        if identity == [0; 16] {
            return Err(GroupError::InvalidInput("nil device identity"));
        }
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
            .map_err(|_| GroupError::Rejected("signature key generation failed"))?;
        signer
            .store(provider.storage())
            .map_err(|_| GroupError::Rejected("signature key storage failed"))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
            group: None,
        })
    }

    pub(crate) fn create_group(&mut self, group_id: [u8; 16]) -> Result<(), GroupError> {
        if group_id == [0; 16] {
            return Err(GroupError::InvalidInput("nil group identity"));
        }
        if self.group.is_some() {
            return Err(GroupError::InvalidState("group already initialized"));
        }
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &MlsGroupCreateConfig::builder()
                .sender_ratchet_configuration(sender_ratchet_configuration())
                .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(MAX_PAST_EPOCHS)
                .build(),
            GroupId::from_slice(&group_id),
            self.credential.clone(),
        )
        .map_err(|_| GroupError::Rejected("group creation failed"))?;
        self.group = Some(group);
        Ok(())
    }

    pub(crate) fn key_package(&self) -> Result<Vec<u8>, GroupError> {
        KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(|_| GroupError::Rejected("key package generation failed"))?
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| GroupError::Rejected("key package encoding failed"))
    }

    pub(crate) fn add_recipient(&mut self, key_package: &[u8]) -> Result<Addition, GroupError> {
        if key_package.is_empty() || key_package.len() > MAX_KEY_PACKAGE_SIZE {
            return Err(GroupError::InvalidInput("invalid key package size"));
        }
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .map_err(|_| GroupError::InvalidInput("invalid key package"))?;
        let key_package = key_package
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| GroupError::InvalidInput("invalid key package"))?;
        let group = self
            .group
            .as_mut()
            .ok_or(GroupError::InvalidState("group not initialized"))?;
        if group.members().count() >= 2 {
            return Err(GroupError::InvalidState(
                "pair group already has two members",
            ));
        }
        let (commit, welcome, _) = group
            .add_members(&self.provider, &self.signer, &[key_package])
            .map_err(|_| GroupError::Rejected("recipient addition failed"))?;
        let addition = Addition {
            commit: commit
                .tls_serialize_detached()
                .map_err(|_| GroupError::Rejected("commit encoding failed"))?,
            welcome: welcome
                .tls_serialize_detached()
                .map_err(|_| GroupError::Rejected("welcome encoding failed"))?,
            ratchet_tree: Vec::new(),
        };
        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| GroupError::Rejected("recipient commit failed"))?;
        Ok(Addition {
            ratchet_tree: group
                .export_ratchet_tree()
                .tls_serialize_detached()
                .map_err(|_| GroupError::Rejected("ratchet tree encoding failed"))?,
            ..addition
        })
    }

    pub(crate) fn join_group(
        &mut self,
        expected_group: [u8; 16],
        welcome: &[u8],
        ratchet_tree: &[u8],
    ) -> Result<(), GroupError> {
        if self.group.is_some() {
            return Err(GroupError::InvalidState("group already initialized"));
        }
        if welcome.is_empty() || welcome.len() > MAX_WELCOME_SIZE {
            return Err(GroupError::InvalidInput("invalid welcome size"));
        }
        if ratchet_tree.is_empty() || ratchet_tree.len() > MAX_RATCHET_TREE_SIZE {
            return Err(GroupError::InvalidInput("invalid ratchet tree size"));
        }
        let message = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|_| GroupError::InvalidInput("invalid welcome"))?;
        let welcome = match message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err(GroupError::InvalidInput("expected welcome")),
        };
        let ratchet_tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree)
            .map_err(|_| GroupError::InvalidInput("invalid ratchet tree"))?;
        let staged = StagedWelcome::new_from_welcome(
            &self.provider,
            &MlsGroupJoinConfig::builder()
                .sender_ratchet_configuration(sender_ratchet_configuration())
                .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .max_past_epochs(MAX_PAST_EPOCHS)
                .build(),
            welcome,
            Some(ratchet_tree),
        )
        .map_err(|_| GroupError::Rejected("welcome rejected"))?;
        if staged.group_context().group_id().as_slice() != expected_group {
            return Err(GroupError::Rejected("unexpected group identity"));
        }
        let group = staged
            .into_group(&self.provider)
            .map_err(|_| GroupError::Rejected("group join failed"))?;
        self.group = Some(group);
        Ok(())
    }

    pub(crate) fn create_message(
        &mut self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GroupError> {
        if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(GroupError::InvalidInput("invalid plaintext size"));
        }
        if aad.is_empty() || aad.len() > MAX_AAD_SIZE {
            return Err(GroupError::InvalidInput("invalid aad size"));
        }
        let group = self
            .group
            .as_mut()
            .ok_or(GroupError::InvalidState("group not initialized"))?;
        group.set_aad(aad.to_vec());
        group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|_| GroupError::Rejected("message encryption failed"))?
            .tls_serialize_detached()
            .map_err(|_| GroupError::Rejected("message encoding failed"))
    }

    pub(crate) fn decrypt_message(
        &mut self,
        expected_aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, GroupError> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_SIZE {
            return Err(GroupError::InvalidInput("invalid ciphertext size"));
        }
        let message = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .map_err(|_| GroupError::InvalidInput("invalid ciphertext"))?;
        let private_message = match message.extract() {
            MlsMessageBodyIn::PrivateMessage(message) => message,
            _ => return Err(GroupError::InvalidInput("expected private message")),
        };
        let group = self
            .group
            .as_mut()
            .ok_or(GroupError::InvalidState("group not initialized"))?;
        if private_message.aad() != expected_aad {
            return Err(GroupError::Rejected("unexpected message aad"));
        }
        let protocol_message = ProtocolMessage::from(private_message);
        let processed = group
            .process_message(&self.provider, protocol_message)
            .map_err(|_| GroupError::Rejected("message rejected"))?;
        if processed.aad() != expected_aad {
            return Err(GroupError::Rejected("unexpected message aad"));
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                let bytes = message.into_bytes();
                if bytes.is_empty() || bytes.len() > MAX_PLAINTEXT_SIZE {
                    return Err(GroupError::InvalidInput("invalid plaintext size"));
                }
                Ok(bytes)
            }
            _ => Err(GroupError::Rejected("expected application message")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected() -> (Participant, Participant) {
        let group_id = [7; 16];
        let mut alice = Participant::new([1; 16]).unwrap();
        let mut bob = Participant::new([2; 16]).unwrap();
        alice.create_group(group_id).unwrap();
        let addition = alice.add_recipient(&bob.key_package().unwrap()).unwrap();
        assert!(!addition.commit.is_empty());
        bob.join_group(group_id, &addition.welcome, &addition.ratchet_tree)
            .unwrap();
        (alice, bob)
    }

    fn raw_application_message(
        participant: &mut Participant,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let group = participant.group.as_mut().unwrap();
        group.set_aad(aad.to_vec());
        group
            .create_message(&participant.provider, &participant.signer, plaintext)
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    }

    #[test]
    fn real_mls_messages_work_in_both_directions() {
        let (mut alice, mut bob) = connected();
        let first = alice.create_message(b"first-aad", b"hello bob").unwrap();
        let second = alice.create_message(b"second-aad", b"hello bob").unwrap();
        assert_ne!(first, second);
        assert!(
            !first
                .windows(b"hello bob".len())
                .any(|window| window == b"hello bob")
        );
        assert_eq!(
            bob.decrypt_message(b"first-aad", &first).unwrap(),
            b"hello bob"
        );
        assert_eq!(
            bob.decrypt_message(b"second-aad", &second).unwrap(),
            b"hello bob"
        );
        let reply = bob.create_message(b"reply-aad", b"hello alice").unwrap();
        assert_eq!(
            alice.decrypt_message(b"reply-aad", &reply).unwrap(),
            b"hello alice"
        );
    }

    #[test]
    fn decrypt_rejects_out_of_budget_plaintext_messages() {
        for plaintext in [Vec::new(), vec![0x61; MAX_PLAINTEXT_SIZE + 1]] {
            let (mut alice, mut bob) = connected();
            let aad = b"budget-aad";
            let message = raw_application_message(&mut alice, aad, &plaintext);
            assert!(message.len() <= MAX_CIPHERTEXT_SIZE);
            assert_eq!(
                bob.decrypt_message(aad, &message),
                Err(GroupError::InvalidInput("invalid plaintext size"))
            );
        }
    }

    #[test]
    fn wrong_aad_is_rejected_without_consuming_the_message() {
        let (mut alice, mut bob) = connected();
        let message = alice.create_message(b"actual-aad", b"content").unwrap();
        assert_eq!(
            bob.decrypt_message(b"wrong-aad", &message),
            Err(GroupError::Rejected("unexpected message aad"))
        );
        // Wrong AAD must be rejected before MLS processing consumes the
        // ciphertext, so the same authentic message decrypts with the
        // corrected AAD and the session keeps working.
        assert_eq!(
            bob.decrypt_message(b"actual-aad", &message).unwrap(),
            b"content"
        );
        let next = alice
            .create_message(b"next-aad", b"after wrong aad")
            .unwrap();
        assert_eq!(
            bob.decrypt_message(b"next-aad", &next).unwrap(),
            b"after wrong aad"
        );
    }

    fn delayed_message_after_later_messages(later_messages: u32) -> Result<Vec<u8>, GroupError> {
        let (mut alice, mut bob) = connected();
        let mut messages = Vec::new();
        for index in 0..=later_messages {
            let aad = format!("aad-{index}").into_bytes();
            messages.push((aad.clone(), alice.create_message(&aad, b"x").unwrap()));
        }
        for (aad, ciphertext) in &messages[1..] {
            assert_eq!(bob.decrypt_message(aad, ciphertext).unwrap(), b"x");
        }
        let (aad, ciphertext) = &messages[0];
        bob.decrypt_message(aad, ciphertext)
    }

    #[test]
    fn message_overtaken_by_255_later_messages_is_accepted() {
        let result = delayed_message_after_later_messages(255);
        assert!(
            result.is_ok(),
            "message overtaken by 255 later messages must decrypt: {result:?}"
        );
    }

    #[test]
    fn message_overtaken_by_256_later_messages_is_accepted() {
        let result = delayed_message_after_later_messages(256);
        assert!(
            result.is_ok(),
            "message overtaken by 256 later messages must decrypt: {result:?}"
        );
    }

    #[test]
    fn wrong_expected_group_is_rejected_without_storing_group_state() {
        let group_id = [7; 16];
        let mut alice = Participant::new([1; 16]).unwrap();
        let mut bob = Participant::new([2; 16]).unwrap();
        alice.create_group(group_id).unwrap();
        let addition = alice.add_recipient(&bob.key_package().unwrap()).unwrap();
        assert!(
            bob.join_group([9; 16], &addition.welcome, &addition.ratchet_tree)
                .is_err()
        );
        let stored =
            MlsGroup::load(bob.provider.storage(), &GroupId::from_slice(&group_id)).unwrap();
        assert!(
            stored.is_none(),
            "rejected join must not persist group state"
        );
    }

    #[test]
    fn tampered_welcome_consumes_key_package_and_blocks_authentic_retry() {
        let group_id = [7; 16];
        let mut alice = Participant::new([1; 16]).unwrap();
        let mut bob = Participant::new([2; 16]).unwrap();
        alice.create_group(group_id).unwrap();
        let addition = alice.add_recipient(&bob.key_package().unwrap()).unwrap();
        let mut tampered = addition.welcome.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            bob.join_group(group_id, &tampered, &addition.ratchet_tree)
                .is_err()
        );
        // Documented current behavior: the tampered Welcome consumed Bob's
        // KeyPackage before rejection, so the authentic retry fails. Recovery
        // is a fresh session/group, not a same-Welcome retry.
        assert!(
            bob.join_group(group_id, &addition.welcome, &addition.ratchet_tree)
                .is_err(),
            "authentic retry with the consumed KeyPackage must fail"
        );
    }

    #[test]
    fn substituted_foreign_tree_consumes_key_package_and_blocks_authentic_retry() {
        let group_id = [7; 16];
        let mut alice = Participant::new([1; 16]).unwrap();
        let mut bob = Participant::new([2; 16]).unwrap();
        alice.create_group(group_id).unwrap();
        let addition = alice.add_recipient(&bob.key_package().unwrap()).unwrap();
        let mut other = Participant::new([5; 16]).unwrap();
        other.create_group([8; 16]).unwrap();
        let foreign_tree = other
            .group
            .as_ref()
            .unwrap()
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        assert!(
            bob.join_group(group_id, &addition.welcome, &foreign_tree)
                .is_err()
        );
        // Documented current behavior: a well-formed tree from another group
        // is rejected after consuming the KeyPackage, so the authentic retry
        // fails. Recovery is a fresh session/group, not a same-Welcome retry.
        assert!(
            bob.join_group(group_id, &addition.welcome, &addition.ratchet_tree)
                .is_err(),
            "authentic retry with the consumed KeyPackage must fail"
        );
    }

    #[test]
    fn second_add_is_rejected_and_pair_remains_in_sync() {
        let (mut alice, mut bob) = connected();
        let carol = Participant::new([3; 16]).unwrap();
        let second = alice.add_recipient(&carol.key_package().unwrap());
        assert!(
            second.is_err(),
            "a second add_recipient must be rejected by the pair API"
        );
        let from_alice = alice
            .create_message(b"alice-aad", b"after rejected add")
            .unwrap();
        assert_eq!(
            bob.decrypt_message(b"alice-aad", &from_alice).unwrap(),
            b"after rejected add"
        );
        let from_bob = bob
            .create_message(b"bob-aad", b"reply after rejected add")
            .unwrap();
        assert_eq!(
            alice.decrypt_message(b"bob-aad", &from_bob).unwrap(),
            b"reply after rejected add"
        );
    }

    #[test]
    fn add_recipient_commit_uses_public_message_wire_format() {
        let mut alice = Participant::new([1; 16]).unwrap();
        let bob = Participant::new([2; 16]).unwrap();
        alice.create_group([7; 16]).unwrap();
        let addition = alice.add_recipient(&bob.key_package().unwrap()).unwrap();
        let message = MlsMessageIn::tls_deserialize_exact(&addition.commit).unwrap();
        assert!(
            matches!(message.extract(), MlsMessageBodyIn::PublicMessage(_)),
            "Add commit must use PublicMessage wire format"
        );
    }

    #[test]
    fn tampered_ciphertext_is_rejected_without_consuming_valid_message() {
        let (mut alice, mut bob) = connected();
        let message = alice.create_message(b"aad", b"authentic").unwrap();
        let mut tampered = message.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(bob.decrypt_message(b"aad", &tampered).is_err());
        assert_eq!(bob.decrypt_message(b"aad", &message).unwrap(), b"authentic");
    }

    #[test]
    fn replay_is_rejected_without_blocking_subsequent_messages() {
        let (mut alice, mut bob) = connected();
        let message = alice.create_message(b"aad", b"once").unwrap();
        assert_eq!(bob.decrypt_message(b"aad", &message).unwrap(), b"once");
        assert!(bob.decrypt_message(b"aad", &message).is_err());
        let next = alice
            .create_message(b"after-replay-aad", b"after replay")
            .unwrap();
        assert_eq!(
            bob.decrypt_message(b"after-replay-aad", &next).unwrap(),
            b"after replay"
        );
    }

    #[test]
    fn invalid_inputs_do_not_initialize_or_panic() {
        assert!(Participant::new([0; 16]).is_err());
        let mut participant = Participant::new([3; 16]).unwrap();
        assert!(participant.create_group([0; 16]).is_err());
        assert!(participant.create_message(b"aad", b"no group").is_err());
        assert!(participant.decrypt_message(b"aad", b"not MLS").is_err());
        assert!(participant.add_recipient(b"not a key package").is_err());
        assert!(
            participant
                .add_recipient(&vec![0; MAX_KEY_PACKAGE_SIZE + 1])
                .is_err()
        );
        assert!(
            participant
                .join_group([4; 16], &vec![0; MAX_WELCOME_SIZE + 1], &[1])
                .is_err()
        );
        assert_eq!(
            participant.join_group([4; 16], &[1], &vec![0; 128 * 1024 + 1]),
            Err(GroupError::InvalidInput("invalid ratchet tree size"))
        );
        assert!(
            participant
                .decrypt_message(b"aad", &vec![0; MAX_CIPHERTEXT_SIZE + 1])
                .is_err()
        );
    }
}
