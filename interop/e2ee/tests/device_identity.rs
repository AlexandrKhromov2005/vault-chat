use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use vault_e2ee::{
    ChallengeTombstone, DeviceEntry, DeviceLink, DeviceList, DeviceSignature,
    MAX_CHALLENGE_TOMBSTONES, MAX_LINK_TTL_SECONDS, MAX_TOTAL_DEVICES, MAX_TRUSTED_DEVICES,
    MAX_WIRE_BYTES, TrustAcceptor, TrustState, decode_device_link, decode_device_list,
    device_link_assemble, device_link_sign, device_link_signing_payload, device_list_assemble,
    device_list_sign, device_list_signing_payload, encode_device_link, encode_device_list,
    trust_accept_add, trust_accept_revoke_or_update, trust_accept_update, trust_bootstrap,
};

fn vector() -> Value {
    serde_json::from_str(include_str!("../test-vectors/device-identity.json")).unwrap()
}

fn array_from_hex<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn array_from_uuid(value: &str) -> [u8; 16] {
    array_from_hex(&value.replace('-', ""))
}

fn key_from_hex(value: &str) -> SigningKey {
    SigningKey::from_bytes(&array_from_hex::<32>(value))
}

fn test_key(index: u8) -> SigningKey {
    let mut seed = [0x5au8; 32];
    seed[0] = index;
    seed[1] = 0x44;
    SigningKey::from_bytes(&seed)
}

fn user_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    id[6] = 0x40;
    id[8] = 0x80;
    id[15] = 1;
    id
}

fn device_id(last: u8) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[6] = 0x40;
    id[8] = 0x80;
    id[15] = last;
    id
}

fn indexed_device_id(index: u16) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[6] = 0x40;
    id[8] = 0x80;
    id[14] = (index >> 8) as u8;
    id[15] = index as u8;
    id
}

fn challenge(index: u8) -> [u8; 32] {
    let mut value = [0u8; 32];
    value[0] = index;
    value[31] = index.wrapping_mul(3).wrapping_add(1);
    value
}

fn entry(id: [u8; 16], key: &SigningKey, revoked: bool) -> DeviceEntry {
    DeviceEntry {
        device_id: id,
        public_key: key.verifying_key().to_bytes(),
        revoked,
    }
}

fn without_wire_hex(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("wire_hex");
    value
}

#[test]
fn deterministic_vector_exact_wire_and_roundtrip() {
    let v = vector();
    let user = array_from_uuid(v["user_id"].as_str().unwrap());
    let old_id = array_from_uuid(v["old_device_id"].as_str().unwrap());
    let new_id = array_from_uuid(v["new_device_id"].as_str().unwrap());
    let old_key = key_from_hex(v["old_signing_key"].as_str().unwrap());
    let new_key = key_from_hex(v["new_signing_key"].as_str().unwrap());
    let issued_at = v["issued_at"].as_u64().unwrap();
    let expires_at = v["expires_at"].as_u64().unwrap();
    let now = v["now"].as_u64().unwrap();
    let challenge_bytes = array_from_hex::<32>(v["challenge"].as_str().unwrap());

    assert_eq!(
        hex::encode(old_key.verifying_key().to_bytes()),
        v["old_public_key"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(new_key.verifying_key().to_bytes()),
        v["new_public_key"].as_str().unwrap()
    );

    let sign_input = json!({
        "user_id": v["user_id"].as_str().unwrap(),
        "old_device_id": v["old_device_id"].as_str().unwrap(),
        "new_device_id": v["new_device_id"].as_str().unwrap(),
        "old_signing_key": v["old_signing_key"].as_str().unwrap(),
        "new_signing_key": v["new_signing_key"].as_str().unwrap(),
        "list_version": 2u64,
        "challenge": v["challenge"].as_str().unwrap(),
        "issued_at": issued_at,
        "expires_at": expires_at,
    });
    let signed_json = device_link_sign(&sign_input.to_string()).unwrap();
    let signed: Value = serde_json::from_str(&signed_json).unwrap();
    let expected_link = without_wire_hex(v["link"].clone());
    assert_eq!(signed, expected_link);

    let link = DeviceLink::sign(
        user,
        old_id,
        &old_key,
        new_id,
        &new_key,
        2,
        challenge_bytes,
        issued_at,
        expires_at,
    )
    .unwrap();
    assert_eq!(link.old_public_key, old_key.verifying_key().to_bytes());
    assert_eq!(link.new_public_key, new_key.verifying_key().to_bytes());
    assert_eq!(
        link.to_hex().unwrap(),
        v["link"]["wire_hex"].as_str().unwrap()
    );
    assert_eq!(
        link.to_wire().unwrap(),
        hex::decode(v["link"]["wire_hex"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        DeviceLink::from_hex(v["link"]["wire_hex"].as_str().unwrap()).unwrap(),
        link
    );
    link.verify_at(now).unwrap();

    assert_eq!(
        encode_device_link(&expected_link.to_string()).unwrap(),
        v["link"]["wire_hex"].as_str().unwrap()
    );
    let decoded_link: Value =
        serde_json::from_str(&decode_device_link(v["link"]["wire_hex"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(decoded_link, expected_link);

    let old_entry = entry(old_id, &old_key, false);
    let new_entry = entry(new_id, &new_key, false);
    let add_list = DeviceList::sign(
        user,
        2,
        vec![old_entry.clone(), new_entry.clone()],
        &[(old_id, &old_key), (new_id, &new_key)],
    )
    .unwrap();
    assert_eq!(
        add_list.to_hex().unwrap(),
        v["add_list"]["wire_hex"].as_str().unwrap()
    );
    let add_input = without_wire_hex(v["add_list"].clone());
    assert_eq!(
        encode_device_list(&add_input.to_string()).unwrap(),
        v["add_list"]["wire_hex"].as_str().unwrap()
    );
    let decoded_add: Value = serde_json::from_str(
        &decode_device_list(v["add_list"]["wire_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(decoded_add, add_input);
    assert_eq!(
        DeviceList::from_wire(&hex::decode(v["add_list"]["wire_hex"].as_str().unwrap()).unwrap())
            .unwrap(),
        add_list
    );

    let list_sign_input = json!({
        "user_id": v["user_id"].as_str().unwrap(),
        "version": 2u64,
        "entries": add_input["entries"],
        "signers": [
            {
                "device_id": v["old_device_id"].as_str().unwrap(),
                "signing_key": v["old_signing_key"].as_str().unwrap(),
            },
            {
                "device_id": v["new_device_id"].as_str().unwrap(),
                "signing_key": v["new_signing_key"].as_str().unwrap(),
            }
        ],
    });
    let signed_list_json = device_list_sign(&list_sign_input.to_string()).unwrap();
    let signed_list: Value = serde_json::from_str(&signed_list_json).unwrap();
    assert_eq!(signed_list, add_input);

    let revoke_list = DeviceList::sign(
        user,
        3,
        vec![entry(old_id, &old_key, true), new_entry],
        &[(new_id, &new_key)],
    )
    .unwrap();
    assert_eq!(
        revoke_list.to_hex().unwrap(),
        v["revoke_list"]["wire_hex"].as_str().unwrap()
    );
    let revoke_input = without_wire_hex(v["revoke_list"].clone());
    assert_eq!(
        encode_device_list(&revoke_input.to_string()).unwrap(),
        v["revoke_list"]["wire_hex"].as_str().unwrap()
    );
    assert_eq!(
        DeviceList::from_hex(v["revoke_list"]["wire_hex"].as_str().unwrap()).unwrap(),
        revoke_list
    );
}

#[test]
fn external_signature_payloads_and_assembly_match_the_shared_vectors() {
    let v = vector();
    let old_key = key_from_hex(v["old_signing_key"].as_str().unwrap());
    let new_key = key_from_hex(v["new_signing_key"].as_str().unwrap());
    let expected_link = without_wire_hex(v["link"].clone());
    let mut unsigned_link = expected_link.clone();
    unsigned_link
        .as_object_mut()
        .unwrap()
        .remove("old_signature");
    unsigned_link
        .as_object_mut()
        .unwrap()
        .remove("new_signature");

    let payload = device_link_signing_payload(&unsigned_link.to_string()).unwrap();
    assert_eq!(payload, &v["link"]["wire_hex"].as_str().unwrap()[..188 * 2]);
    let payload = hex::decode(payload).unwrap();
    let mut assembled = unsigned_link.clone();
    assembled["old_signature"] = Value::String(hex::encode(old_key.sign(&payload).to_bytes()));
    assembled["new_signature"] = Value::String(hex::encode(new_key.sign(&payload).to_bytes()));
    assert_eq!(assembled, expected_link);
    assert_eq!(
        serde_json::from_str::<Value>(&device_link_assemble(&assembled.to_string()).unwrap())
            .unwrap(),
        expected_link
    );

    let mut bad_signature = assembled.clone();
    bad_signature["old_signature"] = Value::String("00".repeat(64));
    assert!(device_link_assemble(&bad_signature.to_string()).is_err());
    let mut changed_after_signing = assembled;
    changed_after_signing["list_version"] = Value::from(3u64);
    assert!(device_link_assemble(&changed_after_signing.to_string()).is_err());
    let mut unknown = unsigned_link;
    unknown["unexpected"] = Value::Null;
    assert!(device_link_signing_payload(&unknown.to_string()).is_err());

    let expected_list = without_wire_hex(v["add_list"].clone());
    let unsigned_list = json!({
        "user_id": expected_list["user_id"],
        "version": expected_list["version"],
        "entries": expected_list["entries"],
    });
    let payload = device_list_signing_payload(&unsigned_list.to_string()).unwrap();
    assert_eq!(
        payload,
        &v["add_list"]["wire_hex"].as_str().unwrap()[..144 * 2]
    );
    let payload = hex::decode(payload).unwrap();
    let mut assembled = unsigned_list.clone();
    assembled["signatures"] = json!([
        {
            "device_id": v["old_device_id"],
            "signature": hex::encode(old_key.sign(&payload).to_bytes()),
        },
        {
            "device_id": v["new_device_id"],
            "signature": hex::encode(new_key.sign(&payload).to_bytes()),
        },
    ]);
    assert_eq!(assembled, expected_list);
    assert_eq!(
        serde_json::from_str::<Value>(&device_list_assemble(&assembled.to_string()).unwrap())
            .unwrap(),
        expected_list
    );

    let mut bad_signature = assembled.clone();
    bad_signature["signatures"][1]["signature"] = Value::String("00".repeat(64));
    assert!(device_list_assemble(&bad_signature.to_string()).is_err());
    let mut unsorted = unsigned_list;
    unsorted["entries"].as_array_mut().unwrap().reverse();
    assert!(device_list_signing_payload(&unsorted.to_string()).is_err());
    assert!(device_link_signing_payload(&" ".repeat(MAX_WIRE_BYTES * 4 + 1)).is_err());
}

#[test]
fn link_rejects_malformed_truncated_trailing_oversize_and_weak_inputs() {
    let v = vector();
    let wire_hex = v["link"]["wire_hex"].as_str().unwrap();
    let wire = hex::decode(wire_hex).unwrap();
    let link = DeviceLink::from_hex(wire_hex).unwrap();

    assert!(DeviceLink::from_hex(&wire_hex.to_uppercase()).is_err());
    assert!(DeviceLink::from_hex(&format!("{wire_hex} ")).is_err());
    assert!(DeviceLink::from_hex(&wire_hex[..wire_hex.len() - 1]).is_err());
    assert!(DeviceLink::from_hex("zz").is_err());
    assert!(DeviceLink::from_wire(&[]).is_err());
    for length in 0..wire.len() {
        assert!(DeviceLink::from_wire(&wire[..length]).is_err());
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(DeviceLink::from_wire(&trailing).is_err());
    let oversize = "00".repeat(MAX_WIRE_BYTES + 1);
    assert!(DeviceLink::from_hex(&oversize).is_err());

    let mut swapped = wire.clone();
    swapped[..20].copy_from_slice(b"vault-device-list-v1");
    assert!(DeviceLink::from_wire(&swapped).is_err());

    for offset in [188usize, 200, 251, 252, 270, wire.len() - 1] {
        let mut tampered = wire.clone();
        tampered[offset] ^= 1;
        assert!(DeviceLink::from_wire(&tampered).is_err());
    }

    assert_eq!(MAX_LINK_TTL_SECONDS, 600);
    let mut bad = link.clone();
    bad.challenge = [0; 32];
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.expires_at = bad.issued_at + MAX_LINK_TTL_SECONDS + 1;
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.expires_at = bad.issued_at;
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.new_device_id = bad.old_device_id;
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.user_id = [0; 16];
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.old_public_key = [0; 32];
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.old_public_key = [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    assert!(bad.to_wire().is_err());

    let mut bad = link.clone();
    bad.new_public_key = bad.old_public_key;
    assert!(bad.to_wire().is_err());

    link.verify_at(link.issued_at).unwrap();
    link.verify_at(link.expires_at - 1).unwrap();
    assert!(link.verify_at(link.issued_at - 1).is_err());
    assert!(link.verify_at(link.expires_at).is_err());
}

#[test]
fn list_rejects_malformed_budgets_domain_swap_and_bad_signatures() {
    let v = vector();
    let user = array_from_uuid(v["user_id"].as_str().unwrap());
    let old_id = array_from_uuid(v["old_device_id"].as_str().unwrap());
    let new_id = array_from_uuid(v["new_device_id"].as_str().unwrap());
    let old_key = key_from_hex(v["old_signing_key"].as_str().unwrap());
    let new_key = key_from_hex(v["new_signing_key"].as_str().unwrap());
    let wire_hex = v["add_list"]["wire_hex"].as_str().unwrap();
    let wire = hex::decode(wire_hex).unwrap();
    let list = DeviceList::from_hex(wire_hex).unwrap();

    assert!(DeviceList::from_hex(&wire_hex.to_uppercase()).is_err());
    assert!(DeviceList::from_hex(&wire_hex[..wire_hex.len() - 1]).is_err());
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(DeviceList::from_wire(&trailing).is_err());
    for length in 0..wire.len() {
        assert!(DeviceList::from_wire(&wire[..length]).is_err());
    }
    let oversize = "00".repeat(MAX_WIRE_BYTES + 1);
    assert!(DeviceList::from_hex(&oversize).is_err());

    let mut swapped = wire.clone();
    swapped[..20].copy_from_slice(b"vault-device-link-v1");
    assert!(DeviceList::from_wire(&swapped).is_err());

    let mut bad_revoked_flag = wire.clone();
    bad_revoked_flag[94] = 2;
    assert!(DeviceList::from_wire(&bad_revoked_flag).is_err());

    let mut bad_signature = wire.clone();
    let last = bad_signature.len() - 1;
    bad_signature[last] ^= 1;
    assert!(DeviceList::from_wire(&bad_signature).is_err());

    let mut unsorted = list.clone();
    unsorted.entries.reverse();
    assert!(unsorted.to_wire().is_err());

    let mut duplicate_entry = list.clone();
    duplicate_entry.entries[1].device_id = duplicate_entry.entries[0].device_id;
    assert!(duplicate_entry.to_wire().is_err());

    let mut duplicate_key = list.clone();
    duplicate_key.entries[1].public_key = duplicate_key.entries[0].public_key;
    assert!(duplicate_key.to_wire().is_err());

    let mut unsorted_signatures = list.clone();
    unsorted_signatures.signatures.reverse();
    assert!(unsorted_signatures.to_wire().is_err());

    let mut duplicate_signature = list.clone();
    duplicate_signature.signatures[1].device_id = duplicate_signature.signatures[0].device_id;
    assert!(duplicate_signature.to_wire().is_err());

    let mut unknown_signer = list.clone();
    unknown_signer.signatures[1].device_id = device_id(9);
    assert!(unknown_signer.to_wire().is_err());

    let mut revoked_signer = list.clone();
    revoked_signer.entries[1].revoked = true;
    assert!(revoked_signer.to_wire().is_err());

    let mut nil_user = list.clone();
    nil_user.user_id = [0; 16];
    assert!(nil_user.to_wire().is_err());

    let mut weak_key = list.clone();
    weak_key.entries[0].public_key = [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    assert!(weak_key.to_wire().is_err());

    let link = DeviceLink::from_hex(v["link"]["wire_hex"].as_str().unwrap()).unwrap();
    let domain_swapped = DeviceList {
        user_id: user,
        version: 2,
        entries: vec![
            entry(old_id, &old_key, false),
            entry(new_id, &new_key, false),
        ],
        signatures: vec![DeviceSignature {
            device_id: old_id,
            signature: link.old_signature,
        }],
    };
    assert!(domain_swapped.to_wire().is_err());

    let mut too_many_trusted_entries = Vec::new();
    for index in 1..=(MAX_TRUSTED_DEVICES as u16 + 1) {
        too_many_trusted_entries.push(entry(
            indexed_device_id(index),
            &test_key(index as u8),
            false,
        ));
    }
    assert!(
        DeviceList::sign(
            user,
            1,
            too_many_trusted_entries,
            &[(indexed_device_id(1), &test_key(1))],
        )
        .is_err()
    );

    let mut too_many_total = Vec::new();
    let shared_key = test_key(50).verifying_key().to_bytes();
    for index in 1..=(MAX_TOTAL_DEVICES as u16 + 1) {
        too_many_total.push(DeviceEntry {
            device_id: indexed_device_id(index),
            public_key: shared_key,
            revoked: index > MAX_TRUSTED_DEVICES as u16,
        });
    }
    let too_many = DeviceList {
        user_id: user,
        version: 1,
        entries: too_many_total,
        signatures: Vec::new(),
    };
    assert!(too_many.to_wire().is_err());

    assert_eq!(
        MAX_TOTAL_DEVICES, 256,
        "device list total budget is part of the contract"
    );
}

#[test]
fn json_wrappers_are_strict_and_do_not_leak_secret_inputs() {
    let v = vector();
    let link_input = without_wire_hex(v["link"].clone());

    let mut unknown = link_input.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), Value::Bool(true));
    assert!(encode_device_link(&unknown.to_string()).is_err());

    let mut uppercase_hex = link_input.clone();
    uppercase_hex["old_public_key"] = Value::String(
        uppercase_hex["old_public_key"]
            .as_str()
            .unwrap()
            .to_uppercase(),
    );
    assert!(encode_device_link(&uppercase_hex.to_string()).is_err());

    let mut uppercase_uuid = link_input.clone();
    uppercase_uuid["user_id"] = Value::String("ABCDEF00-0000-4000-8000-000000000001".into());
    assert!(encode_device_link(&uppercase_uuid.to_string()).is_err());

    let mut noncanonical_uuid = link_input.clone();
    noncanonical_uuid["user_id"] = Value::String("00000000000040008000000000000001".into());
    assert!(encode_device_link(&noncanonical_uuid.to_string()).is_err());

    let mut nil_uuid = link_input.clone();
    nil_uuid["user_id"] = Value::String("00000000-0000-0000-0000-000000000000".into());
    assert!(encode_device_link(&nil_uuid.to_string()).is_err());

    let trailing = format!("{} {{}}", link_input);
    assert!(encode_device_link(&trailing).is_err());

    let oversized = " ".repeat(MAX_WIRE_BYTES * 4 + 1);
    assert!(encode_device_link(&oversized).is_err());

    let add_input = without_wire_hex(v["add_list"].clone());
    let mut unknown_list = add_input.clone();
    unknown_list
        .as_object_mut()
        .unwrap()
        .insert("unexpected".into(), Value::Null);
    assert!(encode_device_list(&unknown_list.to_string()).is_err());

    let mut uppercase_list_hex = add_input.clone();
    uppercase_list_hex["entries"][0]["public_key"] = Value::String(
        uppercase_list_hex["entries"][0]["public_key"]
            .as_str()
            .unwrap()
            .to_uppercase(),
    );
    assert!(encode_device_list(&uppercase_list_hex.to_string()).is_err());

    let secret = "deadbeefnot-a-valid-secret";
    let bad_sign = json!({
        "user_id": v["user_id"].as_str().unwrap(),
        "version": 2u64,
        "entries": add_input["entries"],
        "signers": [{
            "device_id": v["old_device_id"].as_str().unwrap(),
            "signing_key": secret,
        }],
    });
    let error = device_list_sign(&bad_sign.to_string()).unwrap_err();
    assert!(!error.to_string().contains(secret));
}

#[test]
fn trust_add_and_revoke_transition_acceptance() {
    let user = user_id();
    let a = test_key(1);
    let b = test_key(2);
    let id_a = device_id(2);
    let id_b = device_id(3);
    let now = 1_800_000_100u64;

    let link = DeviceLink::sign(
        user,
        id_a,
        &a,
        id_b,
        &b,
        2,
        challenge(1),
        now,
        now + MAX_LINK_TTL_SECONDS,
    )
    .unwrap();
    let list2 = DeviceList::sign(
        user,
        2,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();

    let mut empty = TrustAcceptor::empty();
    assert!(empty.accept_add(&link, &list2, now).is_err());
    assert!(empty.accept_revoke_or_update(&list2, now).is_err());
    assert!(empty.state().is_none());

    let mut acceptor =
        TrustAcceptor::from_explicit_trust(user, 1, vec![entry(id_a, &a, false)]).unwrap();
    assert_eq!(acceptor.state().unwrap().version, 1);

    acceptor.accept_add(&link, &list2, now).unwrap();
    let state = acceptor.state().unwrap();
    assert_eq!(state.version, 2);
    assert_eq!(state.user_id, user);
    assert_eq!(state.entries.len(), 2);
    assert!(state.entries.iter().all(|entry| !entry.revoked));
    assert_eq!(state.challenge_tombstones.len(), 1);
    assert_eq!(state.challenge_tombstones[0].challenge, challenge(1));

    let list3 = DeviceList::sign(
        user,
        3,
        vec![entry(id_a, &a, true), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    acceptor.accept_revoke_or_update(&list3, now).unwrap();
    let state = acceptor.state().unwrap();
    assert_eq!(state.version, 3);
    let old = state
        .entries
        .iter()
        .find(|entry| entry.device_id == id_a)
        .unwrap();
    let new = state
        .entries
        .iter()
        .find(|entry| entry.device_id == id_b)
        .unwrap();
    assert!(old.revoked);
    assert_eq!(old.public_key, a.verifying_key().to_bytes());
    assert!(!new.revoked);
    assert_eq!(new.public_key, b.verifying_key().to_bytes());
}

#[test]
fn trust_rejects_rollback_replay_removed_signer_mismatch_and_domain_swap() {
    let user = user_id();
    let a = test_key(1);
    let b = test_key(2);
    let c = test_key(3);
    let d = test_key(4);
    let id_a = device_id(2);
    let id_b = device_id(3);
    let id_c = device_id(4);
    let id_d = device_id(5);
    let now = 1_800_000_100u64;

    let link_ab =
        DeviceLink::sign(user, id_a, &a, id_b, &b, 2, challenge(1), now, now + 600).unwrap();
    let list2 = DeviceList::sign(
        user,
        2,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();

    let mut acceptor =
        TrustAcceptor::from_explicit_trust(user, 1, vec![entry(id_a, &a, false)]).unwrap();
    acceptor.accept_add(&link_ab, &list2, now).unwrap();
    let accepted = acceptor.state().unwrap().clone();

    // Duplicate version and rollback/skip.
    assert!(acceptor.accept_revoke_or_update(&list2, now).is_err());
    let list1 = DeviceList::sign(user, 1, vec![entry(id_a, &a, false)], &[(id_a, &a)]).unwrap();
    assert!(acceptor.accept_revoke_or_update(&list1, now).is_err());
    let list4 = DeviceList::sign(
        user,
        4,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();
    assert!(acceptor.accept_revoke_or_update(&list4, now).is_err());
    assert_eq!(acceptor.state().unwrap(), &accepted);

    // Challenge replay with a different device and a fresh list version.
    let link_ac_replay =
        DeviceLink::sign(user, id_a, &a, id_c, &c, 3, challenge(1), now, now + 600).unwrap();
    let list3_ac = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[(id_a, &a), (id_c, &c)],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_add(&link_ac_replay, &list3_ac, now)
            .is_err()
    );
    assert_eq!(acceptor.state().unwrap(), &accepted);

    // Durable JSON state round-trip keeps replay protection explicit.
    let state_json = acceptor.to_state_json().unwrap();
    let mut restored = TrustAcceptor::from_state_json(&state_json).unwrap();
    assert_eq!(restored.state().unwrap(), &accepted);
    assert!(
        restored
            .accept_add(&link_ac_replay, &list3_ac, now)
            .is_err()
    );
    let fresh = TrustAcceptor::from_explicit_trust(user, 1, vec![entry(id_a, &a, false)]).unwrap();
    assert_eq!(
        fresh.to_state_json().unwrap(),
        trust_bootstrap(
            &json!({
                "user_id": vector()["user_id"],
                "version": 1u64,
                "entries": [{
                    "device_id": vector()["old_device_id"],
                    "public_key": array_to_uuid_hex(&a),
                    "revoked": false,
                }],
                "challenge_tombstones": [],
            })
            .to_string()
        )
        .unwrap()
    );

    // Wrong user on the list.
    let other_user = device_id(99);
    let list3_other_user = DeviceList::sign(
        other_user,
        3,
        vec![entry(id_a, &a, true), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_revoke_or_update(&list3_other_user, now)
            .is_err()
    );

    // Existing device key change.
    let list3_changed_key = DeviceList::sign(
        user,
        3,
        vec![entry(id_a, &c, false), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_revoke_or_update(&list3_changed_key, now)
            .is_err()
    );

    // Extra and missing signatures.
    let list3_missing_new = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[(id_a, &a)],
    )
    .unwrap();
    let link_ac =
        DeviceLink::sign(user, id_a, &a, id_c, &c, 3, challenge(2), now, now + 600).unwrap();
    assert!(
        acceptor
            .accept_add(&link_ac, &list3_missing_new, now)
            .is_err()
    );
    let list3_missing_old = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[(id_c, &c)],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_add(&link_ac, &list3_missing_old, now)
            .is_err()
    );
    let list3_no_signatures = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_add(&link_ac, &list3_no_signatures, now)
            .is_err()
    );

    let mut acceptor_ad = TrustAcceptor::from_explicit_trust(
        user,
        1,
        vec![entry(id_a, &a, false), entry(id_d, &d, false)],
    )
    .unwrap();
    let link_ab2 =
        DeviceLink::sign(user, id_a, &a, id_b, &b, 2, challenge(3), now, now + 600).unwrap();
    let list2_extra = DeviceList::sign(
        user,
        2,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_d, &d, false),
        ],
        &[(id_a, &a), (id_b, &b), (id_d, &d)],
    )
    .unwrap();
    assert!(
        acceptor_ad
            .accept_add(&link_ab2, &list2_extra, now)
            .is_err()
    );

    // Removed/revoked signer cannot authorize a list.
    let mut revoked_signer = DeviceList::sign(
        user,
        3,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    revoked_signer.entries[1].revoked = true;
    assert!(
        acceptor
            .accept_revoke_or_update(&revoked_signer, now)
            .is_err()
    );
    let mut removed_signer = DeviceList::sign(
        user,
        3,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    removed_signer
        .entries
        .retain(|entry| entry.device_id != id_b);
    assert!(
        acceptor
            .accept_revoke_or_update(&removed_signer, now)
            .is_err()
    );
    let list3_signer_changed = {
        let mut list = DeviceList::sign(
            user,
            3,
            vec![entry(id_a, &a, false), entry(id_b, &b, false)],
            &[(id_b, &b)],
        )
        .unwrap();
        list.entries[1].public_key = c.verifying_key().to_bytes();
        list
    };
    assert!(
        acceptor
            .accept_revoke_or_update(&list3_signer_changed, now)
            .is_err()
    );

    // Link/list binding mismatches.
    let link_wrong_version =
        DeviceLink::sign(user, id_a, &a, id_c, &c, 4, challenge(4), now, now + 600).unwrap();
    let list3_fresh = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[(id_a, &a), (id_c, &c)],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_add(&link_wrong_version, &list3_fresh, now)
            .is_err()
    );
    let link_wrong_user = DeviceLink::sign(
        other_user,
        id_a,
        &a,
        id_c,
        &c,
        3,
        challenge(5),
        now,
        now + 600,
    )
    .unwrap();
    assert!(
        acceptor
            .accept_add(&link_wrong_user, &list3_fresh, now)
            .is_err()
    );
    let link_wrong_new_key =
        DeviceLink::sign(user, id_a, &a, id_c, &d, 3, challenge(6), now, now + 600).unwrap();
    assert!(
        acceptor
            .accept_add(&link_wrong_new_key, &list3_fresh, now)
            .is_err()
    );
    let link_old_not_trusted = DeviceLink::sign(
        user,
        id_c,
        &c,
        device_id(10),
        &d,
        3,
        challenge(7),
        now,
        now + 600,
    )
    .unwrap();
    assert!(
        acceptor
            .accept_add(&link_old_not_trusted, &list3_fresh, now)
            .is_err()
    );

    // A list signed with a domain-separated DeviceLink signature must fail.
    let swapped_signature = DeviceList {
        user_id: user,
        version: 3,
        entries: vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        signatures: vec![DeviceSignature {
            device_id: id_a,
            signature: link_ab.old_signature,
        }],
    };
    assert!(
        acceptor
            .accept_revoke_or_update(&swapped_signature, now)
            .is_err()
    );
}

fn array_to_uuid_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

#[test]
fn trust_retains_explicitly_listed_linked_devices_after_author_revoke() {
    let user = user_id();
    let a = test_key(1);
    let b = test_key(2);
    let c = test_key(3);
    let id_a = device_id(2);
    let id_b = device_id(3);
    let id_c = device_id(4);
    let now = 1_800_000_100u64;

    let mut acceptor =
        TrustAcceptor::from_explicit_trust(user, 1, vec![entry(id_a, &a, false)]).unwrap();
    let link_ab =
        DeviceLink::sign(user, id_a, &a, id_b, &b, 2, challenge(11), now, now + 600).unwrap();
    let list2 = DeviceList::sign(
        user,
        2,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();
    acceptor.accept_add(&link_ab, &list2, now).unwrap();

    // B, itself linked by A, links C.
    let link_bc =
        DeviceLink::sign(user, id_b, &b, id_c, &c, 3, challenge(12), now, now + 600).unwrap();
    let list3 = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[(id_b, &b), (id_c, &c)],
    )
    .unwrap();
    acceptor.accept_add(&link_bc, &list3, now).unwrap();

    // Revoke B (C's link author); C is explicitly retained and signs the list.
    let list4 = DeviceList::sign(
        user,
        4,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, true),
            entry(id_c, &c, false),
        ],
        &[(id_c, &c)],
    )
    .unwrap();
    acceptor.accept_revoke_or_update(&list4, now).unwrap();
    let state = acceptor.state().unwrap();
    assert_eq!(state.version, 4);
    assert!(
        state
            .entries
            .iter()
            .find(|entry| entry.device_id == id_c)
            .is_some_and(|entry| !entry.revoked)
    );
    assert!(
        state
            .entries
            .iter()
            .find(|entry| entry.device_id == id_b)
            .is_some_and(|entry| entry.revoked)
    );

    // If C is not explicitly retained by the next list, it becomes revoked.
    let list5 = DeviceList::sign(user, 5, vec![entry(id_a, &a, false)], &[(id_a, &a)]).unwrap();
    acceptor.accept_revoke_or_update(&list5, now).unwrap();
    let state = acceptor.state().unwrap();
    assert_eq!(state.entries.len(), 3);
    assert!(
        state
            .entries
            .iter()
            .find(|entry| entry.device_id == id_c)
            .is_some_and(|entry| entry.revoked)
    );
    assert_eq!(
        state
            .entries
            .iter()
            .find(|entry| entry.device_id == id_c)
            .unwrap()
            .public_key,
        c.verifying_key().to_bytes()
    );

    // Revoked C cannot re-enter even with a new link and a valid old signer.
    let link_ac_again =
        DeviceLink::sign(user, id_a, &a, id_c, &c, 6, challenge(13), now, now + 600).unwrap();
    let list6 = DeviceList::sign(
        user,
        6,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, true),
            entry(id_c, &c, false),
        ],
        &[(id_a, &a), (id_c, &c)],
    )
    .unwrap();
    assert!(acceptor.accept_add(&link_ac_again, &list6, now).is_err());
}

#[test]
fn trust_omitted_entries_become_revoked_with_previous_keys_and_reject_reentry() {
    let user = user_id();
    let a = test_key(1);
    let b = test_key(2);
    let id_a = device_id(2);
    let id_b = device_id(3);
    let now = 1_800_000_100u64;

    let mut acceptor =
        TrustAcceptor::from_explicit_trust(user, 1, vec![entry(id_a, &a, false)]).unwrap();
    let link =
        DeviceLink::sign(user, id_a, &a, id_b, &b, 2, challenge(21), now, now + 600).unwrap();
    let list2 = DeviceList::sign(
        user,
        2,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();
    acceptor.accept_add(&link, &list2, now).unwrap();

    // Omit A entirely; only B is listed and signs.
    let list3 = DeviceList::sign(user, 3, vec![entry(id_b, &b, false)], &[(id_b, &b)]).unwrap();
    acceptor.accept_revoke_or_update(&list3, now).unwrap();
    let state = acceptor.state().unwrap();
    let retained_a = state
        .entries
        .iter()
        .find(|entry| entry.device_id == id_a)
        .unwrap();
    assert!(retained_a.revoked);
    assert_eq!(retained_a.public_key, a.verifying_key().to_bytes());

    // Revoked re-entry with the same key.
    let list4 = DeviceList::sign(
        user,
        4,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    assert!(acceptor.accept_revoke_or_update(&list4, now).is_err());
    let list4_new_key = DeviceList::sign(
        user,
        4,
        vec![entry(id_a, &test_key(9), false), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    assert!(
        acceptor
            .accept_revoke_or_update(&list4_new_key, now)
            .is_err()
    );
}

#[test]
fn trust_budgets_and_tombstone_pruning() {
    let user = user_id();
    let a = test_key(1);
    let b = test_key(2);
    let c = test_key(3);
    let id_a = device_id(2);
    let id_b = device_id(3);
    let id_c = device_id(4);
    let now = 1_800_000_100u64;

    // Trusted-device budget is enforced when signing/encoding/accepting.
    let mut sixteen = Vec::new();
    for index in 1..=(MAX_TRUSTED_DEVICES as u16) {
        sixteen.push(entry(
            indexed_device_id(index),
            &test_key(index as u8),
            false,
        ));
    }
    let mut acceptor16 = TrustAcceptor::from_explicit_trust(user, 1, sixteen.clone()).unwrap();
    let extra = test_key(30);
    let link17 = DeviceLink::sign(
        user,
        indexed_device_id(1),
        &test_key(1),
        indexed_device_id(17),
        &extra,
        2,
        challenge(31),
        now,
        now + 600,
    )
    .unwrap();
    let mut seventeen_entries = sixteen;
    seventeen_entries.push(entry(indexed_device_id(17), &extra, false));
    let list17 = DeviceList {
        user_id: user,
        version: 2,
        entries: seventeen_entries,
        signatures: Vec::new(),
    };
    assert!(list17.to_wire().is_err());
    assert!(acceptor16.accept_add(&link17, &list17, now).is_err());
    assert_eq!(acceptor16.state().unwrap().version, 1);

    // Total-device budget (trusted + revoked) is enforced.
    let mut too_many_entries = Vec::new();
    for index in 1..=(MAX_TOTAL_DEVICES as u16 + 1) {
        too_many_entries.push(DeviceEntry {
            device_id: indexed_device_id(index),
            public_key: test_key(50).verifying_key().to_bytes(),
            revoked: true,
        });
    }
    assert!(TrustAcceptor::from_explicit_trust(user, 1, too_many_entries).is_err());

    // 31 active tombstones fit; the 32nd add exhausts the budget for the next add.
    let mut tombstones = Vec::new();
    for index in 1..=(MAX_CHALLENGE_TOMBSTONES as u8 - 1) {
        tombstones.push(ChallengeTombstone {
            challenge: challenge(index + 100),
            expires_at: now + 600,
        });
    }
    tombstones.sort_by_key(|tombstone| tombstone.challenge);
    let mut acceptor = TrustAcceptor::from_explicit_state(TrustState {
        user_id: user,
        version: 1,
        entries: vec![entry(id_a, &a, false)],
        challenge_tombstones: tombstones,
    })
    .unwrap();
    let link_b =
        DeviceLink::sign(user, id_a, &a, id_b, &b, 2, challenge(32), now, now + 600).unwrap();
    let list2 = DeviceList::sign(
        user,
        2,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();
    acceptor.accept_add(&link_b, &list2, now).unwrap();
    assert_eq!(
        acceptor.state().unwrap().challenge_tombstones.len(),
        MAX_CHALLENGE_TOMBSTONES
    );
    let link_c =
        DeviceLink::sign(user, id_a, &a, id_c, &c, 3, challenge(33), now, now + 600).unwrap();
    let list3 = DeviceList::sign(
        user,
        3,
        vec![
            entry(id_a, &a, false),
            entry(id_b, &b, false),
            entry(id_c, &c, false),
        ],
        &[(id_a, &a), (id_c, &c)],
    )
    .unwrap();
    assert!(acceptor.accept_add(&link_c, &list3, now).is_err());
    assert_eq!(acceptor.state().unwrap().version, 2);

    // Expired tombstones are pruned and do not consume the budget.
    let expired: Vec<ChallengeTombstone> = (0..MAX_CHALLENGE_TOMBSTONES as u8)
        .map(|index| ChallengeTombstone {
            challenge: challenge(index + 150),
            expires_at: now,
        })
        .collect();
    let mut expired_sorted = expired;
    expired_sorted.sort_by_key(|tombstone| tombstone.challenge);
    let mut acceptor = TrustAcceptor::from_explicit_state(TrustState {
        user_id: user,
        version: 1,
        entries: vec![entry(id_a, &a, false)],
        challenge_tombstones: expired_sorted,
    })
    .unwrap();
    acceptor.accept_add(&link_b, &list2, now).unwrap();
    let state = acceptor.state().unwrap();
    assert_eq!(state.challenge_tombstones.len(), 1);
    assert_eq!(state.challenge_tombstones[0].challenge, challenge(32));
}

#[test]
fn trust_json_wrappers_keep_state_explicit_and_support_update_dispatch() {
    let user = user_id();
    let a = test_key(1);
    let b = test_key(2);
    let id_a = device_id(2);
    let id_b = device_id(3);
    let now = 1_800_000_100u64;

    let initial = json!({
        "user_id": "00000000-0000-4000-8000-000000000001",
        "version": 1u64,
        "entries": [{
            "device_id": "00000000-0000-4000-8000-000000000002",
            "public_key": hex::encode(a.verifying_key().to_bytes()),
            "revoked": false,
        }],
        "challenge_tombstones": [],
    });
    let state_json = trust_bootstrap(&initial.to_string()).unwrap();
    let state: Value = serde_json::from_str(&state_json).unwrap();
    assert_eq!(state, initial);

    let link =
        DeviceLink::sign(user, id_a, &a, id_b, &b, 2, challenge(41), now, now + 600).unwrap();
    let list2 = DeviceList::sign(
        user,
        2,
        vec![entry(id_a, &a, false), entry(id_b, &b, false)],
        &[(id_a, &a), (id_b, &b)],
    )
    .unwrap();
    let next_json = trust_accept_add(
        &state_json,
        &link.to_hex().unwrap(),
        &list2.to_hex().unwrap(),
        now,
    )
    .unwrap();
    let next: Value = serde_json::from_str(&next_json).unwrap();
    assert_eq!(next["version"].as_u64(), Some(2));
    assert_eq!(next["challenge_tombstones"].as_array().unwrap().len(), 1);

    // Generic dispatch rejects an unused link and accepts a revoke without one.
    assert!(
        trust_accept_update(
            &next_json,
            &list2.to_hex().unwrap(),
            Some(link.to_hex().unwrap()),
            now
        )
        .is_err()
    );
    let list3 = DeviceList::sign(
        user,
        3,
        vec![entry(id_a, &a, true), entry(id_b, &b, false)],
        &[(id_b, &b)],
    )
    .unwrap();
    let revoked_json =
        trust_accept_revoke_or_update(&next_json, &list3.to_hex().unwrap(), now).unwrap();
    let revoked: Value = serde_json::from_str(&revoked_json).unwrap();
    assert_eq!(revoked["version"].as_u64(), Some(3));
    let entries = revoked["entries"].as_array().unwrap();
    assert_eq!(entries[0]["revoked"], Value::Bool(true));
    assert_eq!(entries[1]["revoked"], Value::Bool(false));

    assert!(trust_accept_update(&state_json, &list2.to_hex().unwrap(), None, now).is_err());
    assert!(trust_bootstrap(&without_wire_hex(initial.clone()).to_string()).is_ok());
    let mut invalid_bootstrap = initial.clone();
    invalid_bootstrap["unexpected"] = Value::Bool(true);
    assert!(trust_bootstrap(&invalid_bootstrap.to_string()).is_err());
}
