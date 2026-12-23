//! Narrow native MLS GroupContext room binding for `vault_chat_room_v1`.
//!
//! Extension type `0xF101` is allocated from the IANA "MLS Extension Types"
//! registry Private Use range `0xF000`-`0xFFFF` (RFC 9420). The canonical
//! fixed-length extension payload for a direct E2EE room is:
//!
//! `b"vault_chat_room_v1" || version(1) || mode(1 = E2EE) || kind(1 = direct) || room_id[16]`
//!
//! The room UUID must be nonzero and direct rooms have no owner field. The
//! decoder rejects any truncation, trailing bytes, unsupported version/mode/
//! kind, or zero room UUID. The extension set also carries the standard
//! `RequiredCapabilities` GroupContext extension with a strict exact profile:
//! it requires only the private-room extension, with no proposal or credential
//! requirements. This is an in-memory native primitive only; it does not
//! activate E2EE, alter legacy pair/KeyPackage issuance, or provide persistent
//! state, delivery, or fallback behavior.

use openmls::prelude::{
    Capabilities, Ciphersuite, CredentialType, Extension, ExtensionType, Extensions, GroupContext,
    ProtocolVersion, RequiredCapabilitiesExtension, UnknownExtension,
};

/// Private-use IANA MLS Extension Type for `vault_chat_room_v1`.
pub const ROOM_CONTEXT_EXTENSION_ID: u16 = 0xF101;
const ROOM_CONTEXT_DOMAIN: &[u8] = b"vault_chat_room_v1";
const ROOM_CONTEXT_VERSION: u8 = 1;
const ROOM_CONTEXT_MODE_E2EE: u8 = 1;
const ROOM_CONTEXT_KIND_DIRECT: u8 = 1;
const ROOM_ID_LEN: usize = 16;
const ROOM_ID_OFFSET: usize = ROOM_CONTEXT_DOMAIN.len() + 3;
const ROOM_CONTEXT_LEN: usize = ROOM_ID_OFFSET + ROOM_ID_LEN;
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomContextError {
    ZeroRoomId,
    Truncated,
    TrailingBytes,
    WrongDomain,
    UnsupportedVersion,
    UnsupportedMode,
    UnsupportedKind,
    Missing,
    Duplicate,
    WrongRoom,
    MissingRequiredCapabilities,
    DuplicateRequiredCapabilities,
    InvalidRequiredCapabilities,
}

impl std::fmt::Display for RoomContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ZeroRoomId => "zero room identifier",
            Self::Truncated => "truncated room context",
            Self::TrailingBytes => "trailing room context bytes",
            Self::WrongDomain => "invalid room context domain",
            Self::UnsupportedVersion => "unsupported room context version",
            Self::UnsupportedMode => "unsupported room context mode",
            Self::UnsupportedKind => "unsupported room context kind",
            Self::Missing => "missing room context extension",
            Self::Duplicate => "duplicate room context extension",
            Self::WrongRoom => "unexpected room identifier",
            Self::MissingRequiredCapabilities => "missing required capabilities extension",
            Self::DuplicateRequiredCapabilities => "duplicate required capabilities requirement",
            Self::InvalidRequiredCapabilities => "invalid required capabilities requirement",
        })
    }
}

impl std::error::Error for RoomContextError {}

/// Encode the canonical direct E2EE room-context extension payload.
pub fn encode_room_context(room_id: [u8; ROOM_ID_LEN]) -> Result<Vec<u8>, RoomContextError> {
    if room_id == [0u8; ROOM_ID_LEN] {
        return Err(RoomContextError::ZeroRoomId);
    }
    let mut bytes = Vec::with_capacity(ROOM_CONTEXT_LEN);
    bytes.extend_from_slice(ROOM_CONTEXT_DOMAIN);
    bytes.push(ROOM_CONTEXT_VERSION);
    bytes.push(ROOM_CONTEXT_MODE_E2EE);
    bytes.push(ROOM_CONTEXT_KIND_DIRECT);
    bytes.extend_from_slice(&room_id);
    debug_assert_eq!(bytes.len(), ROOM_CONTEXT_LEN);
    Ok(bytes)
}

/// Decode and fully validate a canonical direct E2EE room-context payload.
pub fn decode_room_context(bytes: &[u8]) -> Result<[u8; ROOM_ID_LEN], RoomContextError> {
    if bytes.len() < ROOM_CONTEXT_LEN {
        return Err(RoomContextError::Truncated);
    }
    if bytes.len() > ROOM_CONTEXT_LEN {
        return Err(RoomContextError::TrailingBytes);
    }
    if &bytes[..ROOM_CONTEXT_DOMAIN.len()] != ROOM_CONTEXT_DOMAIN {
        return Err(RoomContextError::WrongDomain);
    }
    if bytes[ROOM_CONTEXT_DOMAIN.len()] != ROOM_CONTEXT_VERSION {
        return Err(RoomContextError::UnsupportedVersion);
    }
    if bytes[ROOM_CONTEXT_DOMAIN.len() + 1] != ROOM_CONTEXT_MODE_E2EE {
        return Err(RoomContextError::UnsupportedMode);
    }
    if bytes[ROOM_CONTEXT_DOMAIN.len() + 2] != ROOM_CONTEXT_KIND_DIRECT {
        return Err(RoomContextError::UnsupportedKind);
    }
    let mut room_id = [0u8; ROOM_ID_LEN];
    room_id.copy_from_slice(&bytes[ROOM_ID_OFFSET..ROOM_CONTEXT_LEN]);
    if room_id == [0u8; ROOM_ID_LEN] {
        return Err(RoomContextError::ZeroRoomId);
    }
    Ok(room_id)
}

/// Construct the canonical `vault_chat_room_v1` extension set for a direct
/// room together with the strict `RequiredCapabilities` extension requiring
/// `0xF101`.
pub fn construct_room_context_extensions(
    room_id: [u8; ROOM_ID_LEN],
) -> Result<Extensions<GroupContext>, RoomContextError> {
    let payload = encode_room_context(room_id)?;
    let required_capabilities = RequiredCapabilitiesExtension::new(
        &[ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID)],
        &[],
        &[],
    );
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(required_capabilities),
        Extension::Unknown(ROOM_CONTEXT_EXTENSION_ID, UnknownExtension(payload)),
    ])
    .map_err(|_| RoomContextError::Duplicate)
}

/// Require exactly one valid `vault_chat_room_v1` extension matching the
/// expected nonzero room identifier, followed by exactly one
/// `RequiredCapabilities` extension. The required-capabilities profile is
/// strict: it must list only `0xF101` and require no proposals or credentials.
pub fn verify_room_context_extensions(
    extensions: &Extensions<GroupContext>,
    expected_room_id: [u8; ROOM_ID_LEN],
) -> Result<(), RoomContextError> {
    if expected_room_id == [0u8; ROOM_ID_LEN] {
        return Err(RoomContextError::ZeroRoomId);
    }
    let mut matched_payload = None;
    for extension in extensions.iter() {
        if let Extension::Unknown(extension_type, UnknownExtension(payload)) = extension {
            if *extension_type == ROOM_CONTEXT_EXTENSION_ID {
                if matched_payload.is_some() {
                    return Err(RoomContextError::Duplicate);
                }
                matched_payload = Some(payload.as_slice());
            }
        }
    }
    let payload = matched_payload.ok_or(RoomContextError::Missing)?;
    let room_id = decode_room_context(payload)?;
    if room_id != expected_room_id {
        return Err(RoomContextError::WrongRoom);
    }

    // Extension list ordering is not part of the room-binding profile.
    let mut matched_required = None;
    for extension in extensions.iter() {
        if let Extension::RequiredCapabilities(required) = extension {
            if matched_required.is_some() {
                return Err(RoomContextError::DuplicateRequiredCapabilities);
            }
            matched_required = Some(required);
        }
    }
    let required_capabilities =
        matched_required.ok_or(RoomContextError::MissingRequiredCapabilities)?;
    let required_extensions = required_capabilities.extension_types();
    let room_requirement = ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID);
    if required_extensions.is_empty() {
        return Err(RoomContextError::MissingRequiredCapabilities);
    }
    if required_extensions
        .iter()
        .filter(|extension| **extension == room_requirement)
        .count()
        > 1
    {
        return Err(RoomContextError::DuplicateRequiredCapabilities);
    }
    if required_extensions.len() != 1
        || required_extensions.first() != Some(&room_requirement)
        || !required_capabilities.proposal_types().is_empty()
        || !required_capabilities.credential_types().is_empty()
    {
        return Err(RoomContextError::InvalidRequiredCapabilities);
    }
    Ok(())
}

/// Capabilities advertising support for the private-use `vault_chat_room_v1`
/// extension alongside the project's supported MLS profile: version 1.0, the
/// `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` ciphersuite, and basic
/// credentials.
///
/// These are leaf/KeyPackage capabilities, not a group requirement. Native
/// KeyPackage issuance advertises them, while the actual GroupContext
/// requirement is supplied separately by `construct_room_context_extensions`.
/// Legacy non-room-bound group and pair code is intentionally not wired to this
/// helper yet.
pub fn room_context_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID)]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, GroupId, KeyPackage, KeyPackageIn, MlsGroup,
        MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProtocolVersion, RatchetTreeIn, StagedWelcome,
        VerifiableCiphersuite,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use tls_codec::{Deserialize as _, Serialize as _};

    const GROUP_ID: [u8; 16] = [0x44; 16];
    const ROOM_A: [u8; 16] = [0x11; 16];
    const ROOM_B: [u8; 16] = [0x22; 16];

    fn room_a_bytes() -> Vec<u8> {
        encode_room_context(ROOM_A).unwrap()
    }

    fn extension_with_payload(payload: Vec<u8>) -> Extensions<GroupContext> {
        Extensions::single(Extension::Unknown(
            ROOM_CONTEXT_EXTENSION_ID,
            UnknownExtension(payload),
        ))
        .unwrap()
    }

    fn room_extensions_with_required(
        room_id: [u8; 16],
        required: RequiredCapabilitiesExtension,
    ) -> Extensions<GroupContext> {
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(required),
            Extension::Unknown(
                ROOM_CONTEXT_EXTENSION_ID,
                UnknownExtension(encode_room_context(room_id).unwrap()),
            ),
        ])
        .unwrap()
    }

    #[test]
    fn canonical_encoding_is_fixed_and_round_trips() {
        let encoded = room_a_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"vault_chat_room_v1");
        expected.push(1);
        expected.push(1);
        expected.push(1);
        expected.extend_from_slice(&ROOM_A);
        assert_eq!(encoded.len(), 37);
        assert_eq!(encoded, expected);
        assert_eq!(decode_room_context(&encoded).unwrap(), ROOM_A);

        let extensions = construct_room_context_extensions(ROOM_A).unwrap();
        assert_eq!(verify_room_context_extensions(&extensions, ROOM_A), Ok(()));
        assert_eq!(
            verify_room_context_extensions(&extensions, ROOM_B),
            Err(RoomContextError::WrongRoom)
        );
        let room_only = extension_with_payload(room_a_bytes());
        assert_eq!(
            verify_room_context_extensions(&room_only, ROOM_A),
            Err(RoomContextError::MissingRequiredCapabilities)
        );
        let empty: Extensions<GroupContext> = Extensions::empty();
        assert_eq!(
            verify_room_context_extensions(&empty, ROOM_A),
            Err(RoomContextError::Missing)
        );
    }

    #[test]
    fn required_capabilities_must_exactly_require_the_private_room_extension() {
        let room_requirement = ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID);
        let wrong_requirement = ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID + 1);

        let missing_requirement = room_extensions_with_required(
            ROOM_A,
            RequiredCapabilitiesExtension::new(&[], &[], &[]),
        );
        assert_eq!(
            verify_room_context_extensions(&missing_requirement, ROOM_A),
            Err(RoomContextError::MissingRequiredCapabilities)
        );

        let duplicate_requirement = room_extensions_with_required(
            ROOM_A,
            RequiredCapabilitiesExtension::new(
                &[
                    ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID),
                    ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID),
                ],
                &[],
                &[],
            ),
        );
        assert_eq!(
            verify_room_context_extensions(&duplicate_requirement, ROOM_A),
            Err(RoomContextError::DuplicateRequiredCapabilities)
        );

        let wrong = room_extensions_with_required(
            ROOM_A,
            RequiredCapabilitiesExtension::new(&[wrong_requirement], &[], &[]),
        );
        assert_eq!(
            verify_room_context_extensions(&wrong, ROOM_A),
            Err(RoomContextError::InvalidRequiredCapabilities)
        );

        let extra_requirement = room_extensions_with_required(
            ROOM_A,
            RequiredCapabilitiesExtension::new(
                &[
                    ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID),
                    ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID + 1),
                ],
                &[],
                &[],
            ),
        );
        assert_eq!(
            verify_room_context_extensions(&extra_requirement, ROOM_A),
            Err(RoomContextError::InvalidRequiredCapabilities)
        );

        let proposal_requirement = room_extensions_with_required(
            ROOM_A,
            RequiredCapabilitiesExtension::new(
                &[room_requirement],
                &[openmls::prelude::ProposalType::GroupContextExtensions],
                &[],
            ),
        );
        assert_eq!(
            verify_room_context_extensions(&proposal_requirement, ROOM_A),
            Err(RoomContextError::InvalidRequiredCapabilities)
        );

        let credential_requirement = room_extensions_with_required(
            ROOM_A,
            RequiredCapabilitiesExtension::new(&[room_requirement], &[], &[CredentialType::Basic]),
        );
        assert_eq!(
            verify_room_context_extensions(&credential_requirement, ROOM_A),
            Err(RoomContextError::InvalidRequiredCapabilities)
        );
    }

    #[test]
    fn encode_and_decode_reject_zero_malformed_versions_modes_kinds_and_trailing() {
        assert_eq!(
            encode_room_context([0u8; 16]),
            Err(RoomContextError::ZeroRoomId)
        );
        assert_eq!(
            construct_room_context_extensions([0u8; 16]).err(),
            Some(RoomContextError::ZeroRoomId)
        );
        assert_eq!(decode_room_context(&[]), Err(RoomContextError::Truncated));
        let mut truncated = room_a_bytes();
        truncated.pop();
        assert_eq!(
            decode_room_context(&truncated),
            Err(RoomContextError::Truncated)
        );

        let mut trailing = room_a_bytes();
        trailing.push(0);
        assert_eq!(
            decode_room_context(&trailing),
            Err(RoomContextError::TrailingBytes)
        );
        assert_eq!(
            verify_room_context_extensions(&extension_with_payload(trailing), ROOM_A),
            Err(RoomContextError::TrailingBytes)
        );

        let mut wrong_domain = room_a_bytes();
        wrong_domain[0] ^= 1;
        assert_eq!(
            decode_room_context(&wrong_domain),
            Err(RoomContextError::WrongDomain)
        );

        let mut wrong_version = room_a_bytes();
        wrong_version[18] = 2;
        assert_eq!(
            decode_room_context(&wrong_version),
            Err(RoomContextError::UnsupportedVersion)
        );

        for mode in [0u8, 2] {
            let mut wrong_mode = room_a_bytes();
            wrong_mode[19] = mode;
            assert_eq!(
                decode_room_context(&wrong_mode),
                Err(RoomContextError::UnsupportedMode)
            );
        }

        for kind in [0u8, 2] {
            let mut wrong_kind = room_a_bytes();
            wrong_kind[20] = kind;
            assert_eq!(
                decode_room_context(&wrong_kind),
                Err(RoomContextError::UnsupportedKind)
            );
        }

        let mut zero_room = room_a_bytes();
        zero_room[ROOM_ID_OFFSET..ROOM_CONTEXT_LEN].fill(0);
        assert_eq!(
            decode_room_context(&zero_room),
            Err(RoomContextError::ZeroRoomId)
        );
        assert_eq!(
            verify_room_context_extensions(&extension_with_payload(zero_room), ROOM_A),
            Err(RoomContextError::ZeroRoomId)
        );

        let mut wrong_id = room_a_bytes();
        wrong_id[ROOM_ID_OFFSET] ^= 1;
        assert_eq!(
            verify_room_context_extensions(&extension_with_payload(wrong_id), ROOM_A),
            Err(RoomContextError::WrongRoom)
        );

        let other_extension = Extensions::single(Extension::Unknown(
            ROOM_CONTEXT_EXTENSION_ID + 1,
            UnknownExtension(room_a_bytes()),
        ))
        .unwrap();
        assert_eq!(
            verify_room_context_extensions(&other_extension, ROOM_A),
            Err(RoomContextError::Missing)
        );
        assert_eq!(
            verify_room_context_extensions(&extension_with_payload(room_a_bytes()), [0u8; 16]),
            Err(RoomContextError::ZeroRoomId)
        );
    }

    #[test]
    fn duplicate_room_extensions_fail_construction_and_wire_decoding() {
        let room_a =
            Extension::Unknown(ROOM_CONTEXT_EXTENSION_ID, UnknownExtension(room_a_bytes()));
        let room_b = Extension::Unknown(
            ROOM_CONTEXT_EXTENSION_ID,
            UnknownExtension(encode_room_context(ROOM_B).unwrap()),
        );
        assert!(
            Extensions::<GroupContext>::from_vec(vec![room_a.clone(), room_b.clone()]).is_err()
        );
        // Serialize the deliberately invalid vector directly: the safe Extensions
        // constructor will not allow us to build a duplicate-containing list.
        let wire = vec![room_a, room_b].tls_serialize_detached().unwrap();
        assert!(Extensions::<GroupContext>::tls_deserialize_exact(&wire).is_err());
        assert_eq!(
            verify_room_context_extensions(&extension_with_payload(vec![]), ROOM_A),
            Err(RoomContextError::Truncated)
        );
    }

    #[test]
    fn duplicate_required_capabilities_fail_wire_decoding() {
        let room = Extension::Unknown(ROOM_CONTEXT_EXTENSION_ID, UnknownExtension(room_a_bytes()));
        let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID)],
            &[],
            &[],
        ));
        let duplicate = vec![room, required.clone(), required];
        assert!(Extensions::<GroupContext>::from_vec(duplicate.clone()).is_err());
        let wire = duplicate.tls_serialize_detached().unwrap();
        assert!(Extensions::<GroupContext>::tls_deserialize_exact(&wire).is_err());
    }

    #[test]
    fn capabilities_advertise_room_context_with_supported_profile() {
        let capabilities = room_context_capabilities();
        assert!(
            capabilities
                .extensions()
                .contains(&ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID))
        );
        assert_eq!(
            capabilities
                .extensions()
                .iter()
                .filter(|extension| {
                    **extension == ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID)
                })
                .count(),
            1
        );
        assert!(capabilities.versions().contains(&ProtocolVersion::Mls10));
        assert!(
            capabilities
                .ciphersuites()
                .contains(&VerifiableCiphersuite::from(CIPHERSUITE))
        );
    }

    struct Member {
        provider: OpenMlsRustCrypto,
        signer: SignatureKeyPair,
        credential: CredentialWithKey,
    }

    impl Member {
        fn new(identity: [u8; 16]) -> Self {
            let provider = OpenMlsRustCrypto::default();
            let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
            signer.store(provider.storage()).unwrap();
            let credential = CredentialWithKey {
                credential: BasicCredential::new(identity.to_vec()).into(),
                signature_key: signer.public().into(),
            };
            Self {
                provider,
                signer,
                credential,
            }
        }

        fn key_package_with_room_context(&self, room_context: bool) -> KeyPackage {
            let bundle = if room_context {
                KeyPackage::builder()
                    .leaf_node_capabilities(room_context_capabilities())
                    .build(
                        CIPHERSUITE,
                        &self.provider,
                        &self.signer,
                        self.credential.clone(),
                    )
                    .unwrap()
            } else {
                KeyPackage::builder()
                    .build(
                        CIPHERSUITE,
                        &self.provider,
                        &self.signer,
                        self.credential.clone(),
                    )
                    .unwrap()
            };
            let wire = bundle.key_package().tls_serialize_detached().unwrap();
            let provider = OpenMlsRustCrypto::default();
            KeyPackageIn::tls_deserialize_exact(&wire)
                .unwrap()
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap()
        }

        fn key_package(&self) -> KeyPackage {
            self.key_package_with_room_context(true)
        }

        fn legacy_key_package(&self) -> KeyPackage {
            self.key_package_with_room_context(false)
        }
    }

    fn create_group(member: &Member, group_id: [u8; 16], room_id: Option<[u8; 16]>) -> MlsGroup {
        let mut builder = MlsGroupCreateConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .ciphersuite(CIPHERSUITE)
            .capabilities(room_context_capabilities());
        if let Some(room_id) = room_id {
            builder = builder
                .with_group_context_extensions(construct_room_context_extensions(room_id).unwrap());
        }
        MlsGroup::new_with_group_id(
            &member.provider,
            &member.signer,
            &builder.build(),
            GroupId::from_slice(&group_id),
            member.credential.clone(),
        )
        .unwrap()
    }

    fn add_member(group: &mut MlsGroup, owner: &Member, joiner: &Member) -> (Vec<u8>, Vec<u8>) {
        let (_commit, welcome, _group_info) = group
            .add_members(&owner.provider, &owner.signer, &[joiner.key_package()])
            .unwrap();
        group.merge_pending_commit(&owner.provider).unwrap();
        let welcome = welcome.tls_serialize_detached().unwrap();
        let ratchet_tree = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        (welcome, ratchet_tree)
    }

    fn staged_welcome(
        joiner: &Member,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> StagedWelcome {
        let message = MlsMessageIn::tls_deserialize_exact(welcome_bytes).unwrap();
        let welcome = match message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => panic!("expected Welcome"),
        };
        let ratchet_tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree_bytes).unwrap();
        let join_config = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        StagedWelcome::new_from_welcome(&joiner.provider, &join_config, welcome, Some(ratchet_tree))
            .unwrap()
    }

    #[test]
    fn real_openmls_group_welcome_and_context_bind_the_expected_room() {
        let alice = Member::new([0x01; 16]);
        let bob = Member::new([0x02; 16]);
        let mut alice_group = create_group(&alice, GROUP_ID, Some(ROOM_A));
        assert_eq!(
            verify_room_context_extensions(alice_group.extensions(), ROOM_A),
            Ok(())
        );
        assert_eq!(
            verify_room_context_extensions(alice_group.extensions(), ROOM_B),
            Err(RoomContextError::WrongRoom)
        );

        let (welcome, ratchet_tree) = add_member(&mut alice_group, &alice, &bob);
        let staged = staged_welcome(&bob, &welcome, &ratchet_tree);
        assert_eq!(
            staged.group_context().group_id().as_slice(),
            GROUP_ID.as_slice()
        );
        assert_eq!(
            verify_room_context_extensions(staged.group_context().extensions(), ROOM_A,),
            Ok(())
        );
        assert_eq!(
            verify_room_context_extensions(staged.group_context().extensions(), ROOM_B,),
            Err(RoomContextError::WrongRoom)
        );
        let bob_group = staged.into_group(&bob.provider).unwrap();
        assert_eq!(
            verify_room_context_extensions(bob_group.extensions(), ROOM_A),
            Ok(())
        );

        let legacy_member = Member::new([0x03; 16]);
        let legacy_group = create_group(&legacy_member, GROUP_ID, None);
        assert_eq!(
            verify_room_context_extensions(legacy_group.extensions(), ROOM_A),
            Err(RoomContextError::Missing)
        );

        let other_alice = Member::new([0x04; 16]);
        let other_bob = Member::new([0x05; 16]);
        let mut other_room_group = create_group(&other_alice, GROUP_ID, Some(ROOM_B));
        assert_eq!(other_room_group.group_id().as_slice(), GROUP_ID.as_slice());
        assert_eq!(
            verify_room_context_extensions(other_room_group.extensions(), ROOM_A),
            Err(RoomContextError::WrongRoom)
        );
        let (other_welcome, other_ratchet_tree) =
            add_member(&mut other_room_group, &other_alice, &other_bob);
        let other_staged = staged_welcome(&other_bob, &other_welcome, &other_ratchet_tree);
        assert_eq!(
            other_staged.group_context().group_id().as_slice(),
            GROUP_ID.as_slice()
        );
        assert_eq!(
            verify_room_context_extensions(other_staged.group_context().extensions(), ROOM_A,),
            Err(RoomContextError::WrongRoom)
        );
        assert_eq!(
            verify_room_context_extensions(other_staged.group_context().extensions(), ROOM_B,),
            Ok(())
        );
    }

    #[test]
    fn real_openmls_add_and_welcome_enforce_required_room_capabilities() {
        let alice = Member::new([0x06; 16]);
        let bob = Member::new([0x07; 16]);
        let mut alice_group = create_group(&alice, GROUP_ID, Some(ROOM_A));

        let legacy = bob.legacy_key_package();
        assert!(
            !legacy
                .leaf_node()
                .capabilities()
                .extensions()
                .contains(&ExtensionType::Unknown(ROOM_CONTEXT_EXTENSION_ID))
        );
        assert!(
            alice_group
                .add_members(&alice.provider, &alice.signer, &[legacy])
                .is_err()
        );
        assert_eq!(alice_group.members().count(), 1);

        let (welcome, ratchet_tree) = add_member(&mut alice_group, &alice, &bob);
        let staged = staged_welcome(&bob, &welcome, &ratchet_tree);
        assert_eq!(
            staged.group_context().group_id().as_slice(),
            GROUP_ID.as_slice()
        );
        assert_eq!(
            verify_room_context_extensions(staged.group_context().extensions(), ROOM_A),
            Ok(())
        );
        assert_eq!(
            verify_room_context_extensions(staged.group_context().extensions(), ROOM_B),
            Err(RoomContextError::WrongRoom)
        );
        let bob_group = staged.into_group(&bob.provider).unwrap();
        assert_eq!(
            verify_room_context_extensions(bob_group.extensions(), ROOM_A),
            Ok(())
        );
    }

    #[test]
    fn real_openmls_group_with_room_payload_without_required_capabilities_is_rejected() {
        let alice = Member::new([0x08; 16]);
        let room_only = extension_with_payload(room_a_bytes());
        let config = MlsGroupCreateConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .ciphersuite(CIPHERSUITE)
            .capabilities(room_context_capabilities())
            .with_group_context_extensions(room_only)
            .build();
        let group = MlsGroup::new_with_group_id(
            &alice.provider,
            &alice.signer,
            &config,
            GroupId::from_slice(&GROUP_ID),
            alice.credential.clone(),
        )
        .unwrap();
        assert_eq!(
            verify_room_context_extensions(group.extensions(), ROOM_A),
            Err(RoomContextError::MissingRequiredCapabilities)
        );
    }
}
