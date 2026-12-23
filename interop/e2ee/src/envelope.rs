use serde::{Deserialize as JsonDeserialize, Serialize as JsonSerialize};
use tls_codec::{Deserialize as _, Serialize as _, TlsByteVecU32, TlsSerialize, TlsSize};
use uuid::Uuid;

const VERSION: u8 = 1;
const CONTENT_TEXT: u8 = 1;
const MAX_ENVELOPE_SIZE: usize = 64 * 1024;
const AAD_WIRE_SIZE: usize = 1 + 16 + 16 + 8 + 16 + 16 + 1;
const ENVELOPE_LENGTH_OFFSET: usize = AAD_WIRE_SIZE;
const ENVELOPE_LENGTH_SIZE: usize = 4;
const ENVELOPE_HEADER_SIZE: usize = AAD_WIRE_SIZE + ENVELOPE_LENGTH_SIZE;
const MAX_PAYLOAD_SIZE: usize = MAX_ENVELOPE_SIZE - ENVELOPE_HEADER_SIZE;

#[derive(Debug, uniffi::Error)]
pub enum EnvelopeError {
    Invalid(String),
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

impl From<String> for EnvelopeError {
    fn from(value: String) -> Self {
        Self::Invalid(value)
    }
}

impl From<&str> for EnvelopeError {
    fn from(value: &str) -> Self {
        Self::Invalid(value.to_string())
    }
}

#[derive(Debug, JsonDeserialize, JsonSerialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct EnvelopeJson {
    version: u8,
    room_id: String,
    group_id: String,
    epoch: u64,
    sender_device_id: String,
    client_message_id: String,
    content_type: u8,
    private_message: String,
}

#[derive(TlsSerialize, TlsSize, tls_codec::TlsDeserialize)]
pub(crate) struct AadWire {
    pub(crate) version: u8,
    pub(crate) room_id: [u8; 16],
    pub(crate) group_id: [u8; 16],
    pub(crate) epoch: u64,
    pub(crate) sender_device_id: [u8; 16],
    pub(crate) client_message_id: [u8; 16],
    pub(crate) content_type: u8,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn decode_strict_aad(input: &[u8]) -> Result<AadWire, EnvelopeError> {
    if input.len() != AAD_WIRE_SIZE {
        return Err("invalid AAD length".into());
    }
    let mut reader = input;
    let wire = AadWire::tls_deserialize(&mut reader).map_err(|_| "invalid AAD encoding")?;
    if !reader.is_empty() {
        return Err("trailing bytes after AAD".into());
    }
    if wire.version != VERSION {
        return Err("unsupported AAD version".into());
    }
    if wire.content_type != CONTENT_TEXT {
        return Err("unsupported AAD content type".into());
    }
    if wire.room_id == [0; 16] {
        return Err("nil room_id in AAD".into());
    }
    if wire.group_id == [0; 16] {
        return Err("nil group_id in AAD".into());
    }
    if wire.sender_device_id == [0; 16] {
        return Err("nil sender_device_id in AAD".into());
    }
    if wire.client_message_id == [0; 16] {
        return Err("nil client_message_id in AAD".into());
    }
    Ok(wire)
}

/// Canonical version-1 wire envelope accepted by the server:
/// 74-byte AAD header, fixed big-endian `u32` payload length, and the exact
/// nonempty payload. The previous QUIC variable-length `VLBytes` encoding is
/// intentionally not accepted and there is no fallback decoder.
#[derive(TlsSerialize, TlsSize, tls_codec::TlsDeserialize)]
struct EnvelopeWire {
    version: u8,
    room_id: [u8; 16],
    group_id: [u8; 16],
    epoch: u64,
    sender_device_id: [u8; 16],
    client_message_id: [u8; 16],
    content_type: u8,
    private_message: TlsByteVecU32,
}

impl EnvelopeWire {
    fn aad(&self) -> AadWire {
        AadWire {
            version: self.version,
            room_id: self.room_id,
            group_id: self.group_id,
            epoch: self.epoch,
            sender_device_id: self.sender_device_id,
            client_message_id: self.client_message_id,
            content_type: self.content_type,
        }
    }
}

fn uuid_bytes(value: &str, field: &str) -> Result<[u8; 16], EnvelopeError> {
    let id = Uuid::parse_str(value).map_err(|_| format!("invalid {field}"))?;
    if id.is_nil() {
        return Err(format!("nil {field}").into());
    }
    Ok(*id.as_bytes())
}

fn group_bytes(value: &str) -> Result<[u8; 16], EnvelopeError> {
    if value.len() != 32 {
        return Err("group_id must contain 128 bits".into());
    }
    let decoded = hex::decode(value).map_err(|_| "invalid group_id")?;
    let bytes: [u8; 16] = decoded
        .try_into()
        .map_err(|_| "group_id must contain 128 bits")?;
    if bytes == [0; 16] {
        return Err("nil group_id".into());
    }
    Ok(bytes)
}

fn validate(wire: &EnvelopeWire) -> Result<(), EnvelopeError> {
    if wire.room_id == [0; 16] {
        return Err("nil room_id".into());
    }
    if wire.group_id == [0; 16] {
        return Err("nil group_id".into());
    }
    if wire.sender_device_id == [0; 16] {
        return Err("nil sender_device_id".into());
    }
    if wire.client_message_id == [0; 16] {
        return Err("nil client_message_id".into());
    }
    if wire.version != VERSION {
        return Err("unsupported envelope version".into());
    }
    if wire.content_type != CONTENT_TEXT {
        return Err("unsupported content type".into());
    }
    if wire.private_message.as_slice().is_empty() {
        return Err("empty MLS private message".into());
    }
    if wire.private_message.as_slice().len() > MAX_PAYLOAD_SIZE {
        return Err("envelope exceeds 64 KiB".into());
    }
    Ok(())
}

fn to_wire(value: &EnvelopeJson) -> Result<EnvelopeWire, EnvelopeError> {
    if value.private_message.len() > MAX_PAYLOAD_SIZE * 2 {
        return Err("envelope exceeds 64 KiB".into());
    }
    let private_message =
        hex::decode(&value.private_message).map_err(|_| "invalid MLS private message")?;
    if private_message.len() > MAX_PAYLOAD_SIZE {
        return Err("envelope exceeds 64 KiB".into());
    }
    let wire = EnvelopeWire {
        version: value.version,
        room_id: uuid_bytes(&value.room_id, "room_id")?,
        group_id: group_bytes(&value.group_id)?,
        epoch: value.epoch,
        sender_device_id: uuid_bytes(&value.sender_device_id, "sender_device_id")?,
        client_message_id: uuid_bytes(&value.client_message_id, "client_message_id")?,
        content_type: value.content_type,
        private_message: private_message.into(),
    };
    validate(&wire)?;
    Ok(wire)
}

fn from_wire(wire: EnvelopeWire) -> Result<EnvelopeJson, EnvelopeError> {
    validate(&wire)?;
    Ok(EnvelopeJson {
        version: wire.version,
        room_id: Uuid::from_bytes(wire.room_id).to_string(),
        group_id: hex::encode(wire.group_id),
        epoch: wire.epoch,
        sender_device_id: Uuid::from_bytes(wire.sender_device_id).to_string(),
        client_message_id: Uuid::from_bytes(wire.client_message_id).to_string(),
        content_type: wire.content_type,
        private_message: hex::encode(wire.private_message.as_slice()),
    })
}

fn validate_encoded_length(encoded: &[u8]) -> Result<(), EnvelopeError> {
    if encoded.len() > MAX_ENVELOPE_SIZE {
        return Err("envelope exceeds 64 KiB".into());
    }
    if encoded.len() < ENVELOPE_HEADER_SIZE + 1 {
        return Err("truncated envelope".into());
    }
    let declared = u32::from_be_bytes(
        encoded[ENVELOPE_LENGTH_OFFSET..ENVELOPE_HEADER_SIZE]
            .try_into()
            .map_err(|_| "invalid envelope length")?,
    ) as usize;
    if declared == 0 {
        return Err("empty MLS private message".into());
    }
    if declared > MAX_PAYLOAD_SIZE {
        return Err("envelope exceeds 64 KiB".into());
    }
    if declared != encoded.len() - ENVELOPE_HEADER_SIZE {
        return Err("envelope length mismatch".into());
    }
    Ok(())
}

fn decode_wire(input: &str) -> Result<EnvelopeWire, EnvelopeError> {
    if input.len() > MAX_ENVELOPE_SIZE * 2 {
        return Err("envelope exceeds 64 KiB".into());
    }
    let encoded = hex::decode(input).map_err(|_| "invalid envelope encoding")?;
    validate_encoded_length(&encoded)?;
    let mut reader = encoded.as_slice();
    let wire =
        EnvelopeWire::tls_deserialize(&mut reader).map_err(|_| "invalid envelope encoding")?;
    if !reader.is_empty() {
        return Err("trailing bytes after envelope".into());
    }
    validate(&wire)?;
    Ok(wire)
}

#[uniffi::export]
pub fn encode_envelope(input: &str) -> Result<String, EnvelopeError> {
    if input.len() > MAX_ENVELOPE_SIZE * 2 + 4096 {
        return Err("envelope metadata exceeds its size budget".into());
    }
    let value: EnvelopeJson =
        serde_json::from_str(input).map_err(|_| "invalid envelope metadata")?;
    let wire = to_wire(&value)?;
    let encoded = wire
        .tls_serialize_detached()
        .map_err(|_| "cannot serialize envelope")?;
    if encoded.len() > MAX_ENVELOPE_SIZE {
        return Err("envelope exceeds 64 KiB".into());
    }
    Ok(hex::encode(encoded))
}

#[uniffi::export]
pub fn decode_envelope(
    input: &str,
    expected_room_id: Option<String>,
) -> Result<String, EnvelopeError> {
    let wire = decode_wire(input)?;
    if let Some(expected) = expected_room_id {
        if wire.room_id != uuid_bytes(&expected, "expected_room_id")? {
            return Err("envelope belongs to another room".into());
        }
    }
    serde_json::to_string(&from_wire(wire)?)
        .map_err(|_| "cannot serialize envelope metadata".into())
}

#[uniffi::export]
pub fn envelope_aad(input: &str) -> Result<String, EnvelopeError> {
    let wire = decode_wire(input)?;
    let aad = wire
        .aad()
        .tls_serialize_detached()
        .map_err(|_| "cannot serialize envelope AAD")?;
    Ok(hex::encode(aad))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> EnvelopeJson {
        EnvelopeJson {
            version: 1,
            room_id: "00000000-0000-4000-8000-000000000001".into(),
            group_id: "00000000000000000000000000000001".into(),
            epoch: 7,
            sender_device_id: "00000000-0000-4000-8000-000000000002".into(),
            client_message_id: "00000000-0000-4000-8000-000000000003".into(),
            content_type: 1,
            private_message: "01020304".into(),
        }
    }

    #[derive(serde::Deserialize)]
    struct EnvelopeVector {
        metadata: EnvelopeJson,
        envelope_hex: String,
        aad_hex: String,
    }

    fn fixture() -> EnvelopeVector {
        serde_json::from_str(include_str!("../test-vectors/envelope-v1.json")).unwrap()
    }

    #[test]
    fn shared_fixture_encode_decode_and_aad_are_exact() {
        let vector = fixture();
        let metadata_json = serde_json::to_string(&vector.metadata).unwrap();
        assert_eq!(
            vector.envelope_hex,
            encode_envelope(&metadata_json).unwrap()
        );
        assert_eq!(
            metadata_json,
            decode_envelope(&vector.envelope_hex, Some(vector.metadata.room_id.clone())).unwrap()
        );
        assert_eq!(vector.aad_hex, envelope_aad(&vector.envelope_hex).unwrap());
    }

    #[test]
    fn rejects_previous_variable_length_wire_format_without_fallback() {
        let vector = fixture();
        let payload = &vector.metadata.private_message;
        let previous_variable_length = format!("{}04{payload}", vector.aad_hex);
        assert_ne!(vector.envelope_hex, previous_variable_length);
        assert!(decode_envelope(&previous_variable_length, None).is_err());
        assert!(envelope_aad(&previous_variable_length).is_err());
    }

    #[test]
    fn rejects_every_proper_prefix_of_shared_fixture() {
        let vector = fixture();
        let bytes = hex::decode(&vector.envelope_hex).unwrap();
        for length in 0..bytes.len() {
            let prefix = hex::encode(&bytes[..length]);
            assert!(
                decode_envelope(&prefix, None).is_err(),
                "accepted proper prefix of {length} bytes"
            );
            assert!(
                envelope_aad(&prefix).is_err(),
                "accepted AAD prefix of {length} bytes"
            );
        }
    }

    #[test]
    fn rejects_malformed_and_oversized_lengths_without_huge_allocation() {
        let vector = fixture();
        let bytes = hex::decode(&vector.envelope_hex).unwrap();

        assert!(decode_envelope(&format!("{}00", vector.envelope_hex), None).is_err());

        for declared in [0u32, 3, 5, MAX_PAYLOAD_SIZE as u32 + 1, u32::MAX] {
            let mut malformed = bytes.clone();
            malformed[ENVELOPE_LENGTH_OFFSET..ENVELOPE_HEADER_SIZE]
                .copy_from_slice(&declared.to_be_bytes());
            assert!(
                decode_envelope(&hex::encode(&malformed), None).is_err(),
                "accepted declared length {declared}"
            );
        }

        let mut huge = bytes[..ENVELOPE_HEADER_SIZE].to_vec();
        huge[ENVELOPE_LENGTH_OFFSET..ENVELOPE_HEADER_SIZE].copy_from_slice(&u32::MAX.to_be_bytes());
        huge.push(0x01);
        assert_eq!(huge.len(), ENVELOPE_HEADER_SIZE + 1);
        assert!(decode_envelope(&hex::encode(&huge), None).is_err());

        assert!(decode_envelope(&hex::encode(&bytes[..ENVELOPE_HEADER_SIZE]), None).is_err());
        assert!(decode_envelope(&hex::encode(&bytes[..ENVELOPE_LENGTH_OFFSET]), None).is_err());
    }

    #[test]
    fn accepts_payload_boundaries_and_rejects_over_max() {
        for length in [1, 63, 64, 16383, 16384, MAX_PAYLOAD_SIZE] {
            let payload: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            let mut value = metadata();
            value.private_message = hex::encode(&payload);
            let metadata_json = serde_json::to_string(&value).unwrap();
            let encoded = encode_envelope(&metadata_json).unwrap();
            let bytes = hex::decode(&encoded).unwrap();
            assert_eq!(bytes.len(), ENVELOPE_HEADER_SIZE + length);
            assert_eq!(
                &bytes[ENVELOPE_LENGTH_OFFSET..ENVELOPE_HEADER_SIZE],
                &(length as u32).to_be_bytes()
            );
            assert_eq!(&bytes[ENVELOPE_HEADER_SIZE..], payload.as_slice());
            assert_eq!(
                metadata_json,
                decode_envelope(&encoded, Some(value.room_id.clone())).unwrap()
            );
            assert_eq!(
                hex::encode(&bytes[..AAD_WIRE_SIZE]),
                envelope_aad(&encoded).unwrap()
            );
        }

        let mut oversized = metadata();
        oversized.private_message = hex::encode(vec![0u8; MAX_PAYLOAD_SIZE + 1]);
        assert!(encode_envelope(&serde_json::to_string(&oversized).unwrap()).is_err());

        let mut max_value = metadata();
        max_value.private_message = hex::encode(vec![0u8; MAX_PAYLOAD_SIZE]);
        let max_encoded = encode_envelope(&serde_json::to_string(&max_value).unwrap()).unwrap();
        assert_eq!(hex::decode(&max_encoded).unwrap().len(), MAX_ENVELOPE_SIZE);
        assert!(decode_envelope(&format!("{max_encoded}00"), None).is_err());
    }

    #[test]
    fn canonical_round_trip_and_aad() {
        let encoded = encode_envelope(&serde_json::to_string(&metadata()).unwrap()).unwrap();
        let decoded = decode_envelope(&encoded, Some(metadata().room_id)).unwrap();
        assert_eq!(metadata(), serde_json::from_str(&decoded).unwrap());
        let expected = concat!(
            "01",
            "00000000000040008000000000000001",
            "00000000000000000000000000000001",
            "0000000000000007",
            "00000000000040008000000000000002",
            "00000000000040008000000000000003",
            "01"
        );
        assert_eq!(expected, envelope_aad(&encoded).unwrap());
    }

    #[test]
    fn rejects_nil_identifiers_when_decoding_wire() {
        for invalid in [
            EnvelopeWire {
                room_id: [0; 16],
                ..to_wire(&metadata()).unwrap()
            },
            EnvelopeWire {
                group_id: [0; 16],
                ..to_wire(&metadata()).unwrap()
            },
            EnvelopeWire {
                sender_device_id: [0; 16],
                ..to_wire(&metadata()).unwrap()
            },
            EnvelopeWire {
                client_message_id: [0; 16],
                ..to_wire(&metadata()).unwrap()
            },
        ] {
            let encoded = hex::encode(invalid.tls_serialize_detached().unwrap());
            assert!(decode_envelope(&encoded, None).is_err());
        }
    }

    #[test]
    fn rejects_oversized_metadata_before_json_decoding() {
        let metadata = serde_json::to_string(&metadata()).unwrap();
        let oversized = format!("{}{}", " ".repeat(MAX_ENVELOPE_SIZE * 2 + 4096), metadata);
        assert!(encode_envelope(&oversized).is_err());
    }

    #[test]
    fn rejects_invalid_and_mixed_envelopes() {
        let encoded = encode_envelope(&serde_json::to_string(&metadata()).unwrap()).unwrap();
        assert!(decode_envelope(&format!("{encoded}00"), None).is_err());
        assert!(decode_envelope(&format!("02{}", &encoded[2..]), None).is_err());
        assert!(
            decode_envelope(
                &encoded,
                Some("00000000-0000-4000-8000-000000000004".into())
            )
            .is_err()
        );
        for invalid in [
            EnvelopeJson {
                version: 2,
                ..metadata()
            },
            EnvelopeJson {
                content_type: 2,
                ..metadata()
            },
            EnvelopeJson {
                room_id: Uuid::nil().to_string(),
                ..metadata()
            },
            EnvelopeJson {
                group_id: "00".repeat(16),
                ..metadata()
            },
            EnvelopeJson {
                private_message: String::new(),
                ..metadata()
            },
        ] {
            assert!(encode_envelope(&serde_json::to_string(&invalid).unwrap()).is_err());
        }
        let oversized = EnvelopeJson {
            private_message: "00".repeat(MAX_ENVELOPE_SIZE),
            ..metadata()
        };
        assert!(encode_envelope(&serde_json::to_string(&oversized).unwrap()).is_err());
    }

    #[test]
    fn rejects_empty_and_non_hex_decode_input() {
        assert!(decode_envelope("", None).is_err());
        assert!(decode_envelope("invalid-hex", None).is_err());
        assert!(decode_envelope("0123456789abcdefg", None).is_err());
    }

    #[test]
    fn rejects_proper_prefixes_of_valid_envelope() {
        let encoded = encode_envelope(&serde_json::to_string(&metadata()).unwrap()).unwrap();
        for length in 0..encoded.len() {
            assert!(decode_envelope(&encoded[..length], None).is_err());
        }
    }

    #[test]
    fn rejects_unknown_json_field() {
        let mut value = serde_json::to_value(metadata()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".into(), "some_value".into());
        assert!(encode_envelope(&value.to_string()).is_err());
    }

    #[test]
    fn rejects_invalid_and_nil_expected_room_id() {
        let encoded = encode_envelope(&serde_json::to_string(&metadata()).unwrap()).unwrap();
        assert!(decode_envelope(&encoded, Some(Uuid::nil().to_string())).is_err());
        assert!(decode_envelope(&encoded, Some("not-a-uuid".into())).is_err());
    }
}
