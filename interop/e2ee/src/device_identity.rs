use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fmt;

const DOMAIN: &[u8] = b"vault-device-link-v1";
const WIRE_LEN: usize = 316;
const SIGNED_LEN: usize = 188;

pub const MAX_WIRE_BYTES: usize = 65536;
pub const MAX_LINK_TTL_SECONDS: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum DeviceIdentityError {
    InvalidLength,
    InvalidHex,
    InvalidDomain,
    InvalidField,
    InvalidKey,
    InvalidTime,
    InvalidSignature,
}

impl fmt::Display for DeviceIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "invalid wire length",
            Self::InvalidHex => "invalid hex encoding",
            Self::InvalidDomain => "invalid wire domain",
            Self::InvalidField => "invalid device link field",
            Self::InvalidKey => "invalid public key",
            Self::InvalidTime => "invalid device link time window",
            Self::InvalidSignature => "invalid device link signature",
        };
        f.write_str(message)
    }
}

impl std::error::Error for DeviceIdentityError {}

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceLink {
    pub user_id: [u8; 16],
    pub old_device_id: [u8; 16],
    pub new_device_id: [u8; 16],
    pub old_public_key: [u8; 32],
    pub new_public_key: [u8; 32],
    pub list_version: u64,
    pub challenge: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub old_signature: [u8; 64],
    pub new_signature: [u8; 64],
}

impl DeviceLink {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        user_id: [u8; 16],
        old_device_id: [u8; 16],
        old_signing_key: &SigningKey,
        new_device_id: [u8; 16],
        new_signing_key: &SigningKey,
        list_version: u64,
        challenge: [u8; 32],
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, DeviceIdentityError> {
        let mut link = Self {
            user_id,
            old_device_id,
            new_device_id,
            old_public_key: old_signing_key.verifying_key().to_bytes(),
            new_public_key: new_signing_key.verifying_key().to_bytes(),
            list_version,
            challenge,
            issued_at,
            expires_at,
            old_signature: [0u8; 64],
            new_signature: [0u8; 64],
        };
        link.validate_fields()?;

        let payload = link.signing_payload();
        link.old_signature = Signer::sign(old_signing_key, &payload).to_bytes();
        link.new_signature = Signer::sign(new_signing_key, &payload).to_bytes();
        Ok(link)
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        self.verify_strict()?;

        let mut out = Vec::with_capacity(WIRE_LEN);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.user_id);
        out.extend_from_slice(&self.old_device_id);
        out.extend_from_slice(&self.new_device_id);
        out.extend_from_slice(&self.old_public_key);
        out.extend_from_slice(&self.new_public_key);
        out.extend_from_slice(&self.list_version.to_be_bytes());
        out.extend_from_slice(&self.challenge);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.old_signature);
        out.extend_from_slice(&self.new_signature);
        debug_assert_eq!(out.len(), WIRE_LEN);
        Ok(out)
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, DeviceIdentityError> {
        if bytes.len() > MAX_WIRE_BYTES || bytes.len() != WIRE_LEN {
            return Err(DeviceIdentityError::InvalidLength);
        }
        if bytes.get(..DOMAIN.len()) != Some(DOMAIN) {
            return Err(DeviceIdentityError::InvalidDomain);
        }

        let mut offset = DOMAIN.len();
        let user_id = take_array::<16>(bytes, &mut offset)?;
        let old_device_id = take_array::<16>(bytes, &mut offset)?;
        let new_device_id = take_array::<16>(bytes, &mut offset)?;
        let old_public_key = take_array::<32>(bytes, &mut offset)?;
        let new_public_key = take_array::<32>(bytes, &mut offset)?;
        let list_version = u64::from_be_bytes(take_array::<8>(bytes, &mut offset)?);
        let challenge = take_array::<32>(bytes, &mut offset)?;
        let issued_at = u64::from_be_bytes(take_array::<8>(bytes, &mut offset)?);
        let expires_at = u64::from_be_bytes(take_array::<8>(bytes, &mut offset)?);
        let old_signature = take_array::<64>(bytes, &mut offset)?;
        let new_signature = take_array::<64>(bytes, &mut offset)?;
        if offset != bytes.len() {
            return Err(DeviceIdentityError::InvalidLength);
        }

        let link = Self {
            user_id,
            old_device_id,
            new_device_id,
            old_public_key,
            new_public_key,
            list_version,
            challenge,
            issued_at,
            expires_at,
            old_signature,
            new_signature,
        };
        link.verify_strict()?;
        Ok(link)
    }

    pub fn to_hex(&self) -> Result<String, DeviceIdentityError> {
        let wire = self.to_wire()?;
        Ok(encode_lower_hex(&wire))
    }

    pub fn from_hex(hex: &str) -> Result<Self, DeviceIdentityError> {
        let bytes = decode_lower_hex(hex)?;
        Self::from_wire(&bytes)
    }

    pub fn verify_at(&self, now: u64) -> Result<(), DeviceIdentityError> {
        self.verify_strict()?;
        if now < self.issued_at || now >= self.expires_at {
            return Err(DeviceIdentityError::InvalidTime);
        }
        Ok(())
    }

    pub fn verify_strict(&self) -> Result<(), DeviceIdentityError> {
        self.validate_fields()?;

        let payload = self.signing_payload();
        let old_key = VerifyingKey::from_bytes(&self.old_public_key)
            .map_err(|_| DeviceIdentityError::InvalidKey)?;
        let new_key = VerifyingKey::from_bytes(&self.new_public_key)
            .map_err(|_| DeviceIdentityError::InvalidKey)?;
        let old_signature = Signature::from_slice(&self.old_signature)
            .map_err(|_| DeviceIdentityError::InvalidSignature)?;
        let new_signature = Signature::from_slice(&self.new_signature)
            .map_err(|_| DeviceIdentityError::InvalidSignature)?;

        old_key
            .verify_strict(&payload, &old_signature)
            .map_err(|_| DeviceIdentityError::InvalidSignature)?;
        new_key
            .verify_strict(&payload, &new_signature)
            .map_err(|_| DeviceIdentityError::InvalidSignature)?;
        Ok(())
    }

    fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNED_LEN);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.user_id);
        out.extend_from_slice(&self.old_device_id);
        out.extend_from_slice(&self.new_device_id);
        out.extend_from_slice(&self.old_public_key);
        out.extend_from_slice(&self.new_public_key);
        out.extend_from_slice(&self.list_version.to_be_bytes());
        out.extend_from_slice(&self.challenge);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        debug_assert_eq!(out.len(), SIGNED_LEN);
        out
    }

    fn validate_fields(&self) -> Result<(), DeviceIdentityError> {
        if self.user_id == [0u8; 16]
            || self.old_device_id == [0u8; 16]
            || self.new_device_id == [0u8; 16]
            || self.list_version == 0
            || self.challenge == [0u8; 32]
        {
            return Err(DeviceIdentityError::InvalidField);
        }
        if self.old_device_id == self.new_device_id {
            return Err(DeviceIdentityError::InvalidField);
        }

        validate_public_key(&self.old_public_key)?;
        validate_public_key(&self.new_public_key)?;
        if self.old_public_key == self.new_public_key {
            return Err(DeviceIdentityError::InvalidKey);
        }

        let ttl = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(DeviceIdentityError::InvalidTime)?;
        if ttl == 0 || ttl > MAX_LINK_TTL_SECONDS {
            return Err(DeviceIdentityError::InvalidTime);
        }
        Ok(())
    }
}

fn validate_public_key(bytes: &[u8; 32]) -> Result<(), DeviceIdentityError> {
    if *bytes == [0u8; 32] {
        return Err(DeviceIdentityError::InvalidKey);
    }
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| DeviceIdentityError::InvalidKey)?;
    if key.is_weak() || key.to_bytes() != *bytes {
        return Err(DeviceIdentityError::InvalidKey);
    }
    Ok(())
}

fn take_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], DeviceIdentityError> {
    let end = offset
        .checked_add(N)
        .ok_or(DeviceIdentityError::InvalidLength)?;
    let slice = input
        .get(*offset..end)
        .ok_or(DeviceIdentityError::InvalidLength)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    *offset = end;
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex(hex: &str) -> Result<Vec<u8>, DeviceIdentityError> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(DeviceIdentityError::InvalidHex);
    }
    let byte_len = bytes.len() / 2;
    if byte_len > MAX_WIRE_BYTES {
        return Err(DeviceIdentityError::InvalidLength);
    }

    let mut out = Vec::with_capacity(byte_len);
    for pair in bytes.chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or(DeviceIdentityError::InvalidHex)?;
        let low = hex_nibble(pair[1]).ok_or(DeviceIdentityError::InvalidHex)?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

const LIST_DOMAIN: &[u8] = b"vault-device-list-v1";
const ENTRY_LEN: usize = 49;
const SIGNATURE_ENTRY_LEN: usize = 80;

pub const MAX_TOTAL_DEVICES: usize = 256;
pub const MAX_TRUSTED_DEVICES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub device_id: [u8; 16],
    pub public_key: [u8; 32],
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSignature {
    pub device_id: [u8; 16],
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceList {
    pub user_id: [u8; 16],
    pub version: u64,
    pub entries: Vec<DeviceEntry>,
    pub signatures: Vec<DeviceSignature>,
}

impl DeviceList {
    pub fn sign(
        user_id: [u8; 16],
        version: u64,
        entries: Vec<DeviceEntry>,
        signers: &[([u8; 16], &SigningKey)],
    ) -> Result<Self, DeviceIdentityError> {
        let mut list = Self {
            user_id,
            version,
            entries,
            signatures: Vec::new(),
        };
        list.validate_fields()?;

        let payload = list.signing_payload()?;
        let mut signatures = Vec::with_capacity(signers.len());
        for (device_id, signing_key) in signers {
            let index = list
                .entries
                .binary_search_by_key(device_id, |entry| entry.device_id)
                .map_err(|_| DeviceIdentityError::InvalidField)?;
            let entry = &list.entries[index];
            if entry.revoked {
                return Err(DeviceIdentityError::InvalidField);
            }
            let key_bytes = signing_key.verifying_key().to_bytes();
            validate_public_key(&key_bytes)?;
            if key_bytes != entry.public_key {
                return Err(DeviceIdentityError::InvalidKey);
            }
            let signature = Signer::sign(*signing_key, &payload).to_bytes();
            signatures.push(DeviceSignature {
                device_id: *device_id,
                signature,
            });
        }
        list.signatures = signatures;
        list.verify_strict()?;
        Ok(list)
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        self.verify_strict()?;

        let entries = self.encoded_entries()?;
        let signatures = self.encoded_signatures()?;
        let mut out = Vec::with_capacity(
            LIST_DOMAIN.len() + 16 + 8 + 5 + entries.len() + 5 + signatures.len(),
        );
        out.extend_from_slice(LIST_DOMAIN);
        out.extend_from_slice(&self.user_id);
        out.extend_from_slice(&self.version.to_be_bytes());
        push_vl_bytes(&mut out, &entries)?;
        push_vl_bytes(&mut out, &signatures)?;
        if out.len() > MAX_WIRE_BYTES {
            return Err(DeviceIdentityError::InvalidLength);
        }
        Ok(out)
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, DeviceIdentityError> {
        if bytes.len() > MAX_WIRE_BYTES || bytes.len() < LIST_DOMAIN.len() {
            return Err(DeviceIdentityError::InvalidLength);
        }
        if bytes.get(..LIST_DOMAIN.len()) != Some(LIST_DOMAIN) {
            return Err(DeviceIdentityError::InvalidDomain);
        }

        let mut offset = LIST_DOMAIN.len();
        let user_id = take_array::<16>(bytes, &mut offset)?;
        let version = u64::from_be_bytes(take_array::<8>(bytes, &mut offset)?);

        let entries_bytes = take_vl_bytes(bytes, &mut offset)?;
        if entries_bytes.len() % ENTRY_LEN != 0 {
            return Err(DeviceIdentityError::InvalidLength);
        }
        let entry_count = entries_bytes.len() / ENTRY_LEN;
        if entry_count > MAX_TOTAL_DEVICES {
            return Err(DeviceIdentityError::InvalidField);
        }
        let mut entries = Vec::with_capacity(entry_count);
        let mut entry_offset = 0usize;
        for _ in 0..entry_count {
            let device_id = take_array::<16>(entries_bytes, &mut entry_offset)?;
            let public_key = take_array::<32>(entries_bytes, &mut entry_offset)?;
            let flag = take_array::<1>(entries_bytes, &mut entry_offset)?[0];
            let revoked = match flag {
                0 => false,
                1 => true,
                _ => return Err(DeviceIdentityError::InvalidField),
            };
            entries.push(DeviceEntry {
                device_id,
                public_key,
                revoked,
            });
        }
        if entry_offset != entries_bytes.len() {
            return Err(DeviceIdentityError::InvalidLength);
        }

        let signatures_bytes = take_vl_bytes(bytes, &mut offset)?;
        if signatures_bytes.len() % SIGNATURE_ENTRY_LEN != 0 {
            return Err(DeviceIdentityError::InvalidLength);
        }
        let signature_count = signatures_bytes.len() / SIGNATURE_ENTRY_LEN;
        if signature_count > MAX_TOTAL_DEVICES {
            return Err(DeviceIdentityError::InvalidField);
        }
        let mut signatures = Vec::with_capacity(signature_count);
        let mut signature_offset = 0usize;
        for _ in 0..signature_count {
            let device_id = take_array::<16>(signatures_bytes, &mut signature_offset)?;
            let signature = take_array::<64>(signatures_bytes, &mut signature_offset)?;
            signatures.push(DeviceSignature {
                device_id,
                signature,
            });
        }
        if signature_offset != signatures_bytes.len() || offset != bytes.len() {
            return Err(DeviceIdentityError::InvalidLength);
        }

        let list = Self {
            user_id,
            version,
            entries,
            signatures,
        };
        list.verify_strict()?;
        Ok(list)
    }

    pub fn to_hex(&self) -> Result<String, DeviceIdentityError> {
        let wire = self.to_wire()?;
        Ok(encode_lower_hex(&wire))
    }

    pub fn from_hex(hex: &str) -> Result<Self, DeviceIdentityError> {
        let bytes = decode_lower_hex(hex)?;
        Self::from_wire(&bytes)
    }

    pub fn verify_strict(&self) -> Result<(), DeviceIdentityError> {
        self.validate_fields()?;

        let payload = self.signing_payload()?;
        for device_signature in &self.signatures {
            let index = self
                .entries
                .binary_search_by_key(&device_signature.device_id, |entry| entry.device_id)
                .map_err(|_| DeviceIdentityError::InvalidField)?;
            let entry = &self.entries[index];
            let key = VerifyingKey::from_bytes(&entry.public_key)
                .map_err(|_| DeviceIdentityError::InvalidKey)?;
            let signature = Signature::from_slice(&device_signature.signature)
                .map_err(|_| DeviceIdentityError::InvalidSignature)?;
            key.verify_strict(&payload, &signature)
                .map_err(|_| DeviceIdentityError::InvalidSignature)?;
        }
        Ok(())
    }

    fn signing_payload(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        let entries = self.encoded_entries()?;
        let mut out = Vec::with_capacity(LIST_DOMAIN.len() + 16 + 8 + 5 + entries.len());
        out.extend_from_slice(LIST_DOMAIN);
        out.extend_from_slice(&self.user_id);
        out.extend_from_slice(&self.version.to_be_bytes());
        push_vl_bytes(&mut out, &entries)?;
        Ok(out)
    }

    fn encoded_entries(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        let len = self
            .entries
            .len()
            .checked_mul(ENTRY_LEN)
            .ok_or(DeviceIdentityError::InvalidLength)?;
        let mut out = Vec::with_capacity(len);
        for entry in &self.entries {
            out.extend_from_slice(&entry.device_id);
            out.extend_from_slice(&entry.public_key);
            out.push(if entry.revoked { 1 } else { 0 });
        }
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    fn encoded_signatures(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        let len = self
            .signatures
            .len()
            .checked_mul(SIGNATURE_ENTRY_LEN)
            .ok_or(DeviceIdentityError::InvalidLength)?;
        let mut out = Vec::with_capacity(len);
        for device_signature in &self.signatures {
            out.extend_from_slice(&device_signature.device_id);
            out.extend_from_slice(&device_signature.signature);
        }
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    fn validate_fields(&self) -> Result<(), DeviceIdentityError> {
        if self.user_id == [0u8; 16] || self.version == 0 || self.entries.is_empty() {
            return Err(DeviceIdentityError::InvalidField);
        }
        if self.entries.len() > MAX_TOTAL_DEVICES {
            return Err(DeviceIdentityError::InvalidField);
        }

        let mut previous_device_id: Option<[u8; 16]> = None;
        let mut trusted_count = 0usize;
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.device_id == [0u8; 16] {
                return Err(DeviceIdentityError::InvalidField);
            }
            if let Some(previous) = previous_device_id {
                if entry.device_id <= previous {
                    return Err(DeviceIdentityError::InvalidField);
                }
            }
            previous_device_id = Some(entry.device_id);

            validate_public_key(&entry.public_key)?;
            if self.entries[..index]
                .iter()
                .any(|seen| seen.public_key == entry.public_key)
            {
                return Err(DeviceIdentityError::InvalidKey);
            }
            if !entry.revoked {
                trusted_count += 1;
                if trusted_count > MAX_TRUSTED_DEVICES {
                    return Err(DeviceIdentityError::InvalidField);
                }
            }
        }

        let mut previous_signer: Option<[u8; 16]> = None;
        for device_signature in &self.signatures {
            if let Some(previous) = previous_signer {
                if device_signature.device_id <= previous {
                    return Err(DeviceIdentityError::InvalidField);
                }
            }
            previous_signer = Some(device_signature.device_id);

            let index = self
                .entries
                .binary_search_by_key(&device_signature.device_id, |entry| entry.device_id)
                .map_err(|_| DeviceIdentityError::InvalidField)?;
            if self.entries[index].revoked {
                return Err(DeviceIdentityError::InvalidField);
            }
        }
        Ok(())
    }
}

fn take_quic_varint(input: &[u8], offset: &mut usize) -> Result<u64, DeviceIdentityError> {
    let start = *offset;
    let first = *input.get(start).ok_or(DeviceIdentityError::InvalidLength)?;
    let width = 1usize << (first >> 6);
    let end = start
        .checked_add(width)
        .ok_or(DeviceIdentityError::InvalidLength)?;
    let bytes = input
        .get(start..end)
        .ok_or(DeviceIdentityError::InvalidLength)?;
    let mut value = u64::from(first & 0x3f);
    for &byte in &bytes[1..] {
        value = (value << 8) | u64::from(byte);
    }
    let canonical_width = if value < (1u64 << 6) {
        1
    } else if value < (1u64 << 14) {
        2
    } else if value < (1u64 << 30) {
        4
    } else {
        8
    };
    if width != canonical_width {
        return Err(DeviceIdentityError::InvalidLength);
    }
    *offset = end;
    Ok(value)
}

fn take_vl_bytes<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a [u8], DeviceIdentityError> {
    let len = take_quic_varint(input, offset)?;
    let len = usize::try_from(len).map_err(|_| DeviceIdentityError::InvalidLength)?;
    let end = offset
        .checked_add(len)
        .ok_or(DeviceIdentityError::InvalidLength)?;
    let bytes = input
        .get(*offset..end)
        .ok_or(DeviceIdentityError::InvalidLength)?;
    *offset = end;
    Ok(bytes)
}

fn push_quic_varint(out: &mut Vec<u8>, value: usize) -> Result<(), DeviceIdentityError> {
    let value = value as u64;
    if value < (1u64 << 6) {
        out.push(value as u8);
    } else if value < (1u64 << 14) {
        out.push(0x40 | ((value >> 8) as u8));
        out.push(value as u8);
    } else if value < (1u64 << 30) {
        out.push(0x80 | ((value >> 24) as u8));
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else if value < (1u64 << 62) {
        out.push(0xc0 | ((value >> 56) as u8));
        out.push((value >> 48) as u8);
        out.push((value >> 40) as u8);
        out.push((value >> 32) as u8);
        out.push((value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else {
        return Err(DeviceIdentityError::InvalidLength);
    }
    Ok(())
}

fn push_vl_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), DeviceIdentityError> {
    push_quic_varint(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceLinkJson {
    user_id: String,
    old_device_id: String,
    new_device_id: String,
    old_public_key: String,
    new_public_key: String,
    list_version: u64,
    challenge: String,
    issued_at: u64,
    expires_at: u64,
    old_signature: String,
    new_signature: String,
}

impl DeviceLinkJson {
    fn from_link(link: &DeviceLink) -> Self {
        Self {
            user_id: encode_uuid(&link.user_id),
            old_device_id: encode_uuid(&link.old_device_id),
            new_device_id: encode_uuid(&link.new_device_id),
            old_public_key: encode_lower_hex(&link.old_public_key),
            new_public_key: encode_lower_hex(&link.new_public_key),
            list_version: link.list_version,
            challenge: encode_lower_hex(&link.challenge),
            issued_at: link.issued_at,
            expires_at: link.expires_at,
            old_signature: encode_lower_hex(&link.old_signature),
            new_signature: encode_lower_hex(&link.new_signature),
        }
    }

    fn into_link(self) -> Result<DeviceLink, DeviceIdentityError> {
        Ok(DeviceLink {
            user_id: decode_uuid(&self.user_id)?,
            old_device_id: decode_uuid(&self.old_device_id)?,
            new_device_id: decode_uuid(&self.new_device_id)?,
            old_public_key: decode_fixed_lower_hex::<32>(&self.old_public_key)?,
            new_public_key: decode_fixed_lower_hex::<32>(&self.new_public_key)?,
            list_version: self.list_version,
            challenge: decode_fixed_lower_hex::<32>(&self.challenge)?,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            old_signature: decode_fixed_lower_hex::<64>(&self.old_signature)?,
            new_signature: decode_fixed_lower_hex::<64>(&self.new_signature)?,
        })
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceLinkPayloadJson {
    user_id: String,
    old_device_id: String,
    new_device_id: String,
    old_public_key: String,
    new_public_key: String,
    list_version: u64,
    challenge: String,
    issued_at: u64,
    expires_at: u64,
}

impl DeviceLinkPayloadJson {
    fn into_link(self) -> Result<DeviceLink, DeviceIdentityError> {
        Ok(DeviceLink {
            user_id: decode_uuid(&self.user_id)?,
            old_device_id: decode_uuid(&self.old_device_id)?,
            new_device_id: decode_uuid(&self.new_device_id)?,
            old_public_key: decode_fixed_lower_hex::<32>(&self.old_public_key)?,
            new_public_key: decode_fixed_lower_hex::<32>(&self.new_public_key)?,
            list_version: self.list_version,
            challenge: decode_fixed_lower_hex::<32>(&self.challenge)?,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            old_signature: [0u8; 64],
            new_signature: [0u8; 64],
        })
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceLinkSignJson {
    user_id: String,
    old_device_id: String,
    new_device_id: String,
    old_signing_key: String,
    new_signing_key: String,
    list_version: u64,
    challenge: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceEntryJson {
    device_id: String,
    public_key: String,
    revoked: bool,
}

impl DeviceEntryJson {
    fn from_entry(entry: &DeviceEntry) -> Self {
        Self {
            device_id: encode_uuid(&entry.device_id),
            public_key: encode_lower_hex(&entry.public_key),
            revoked: entry.revoked,
        }
    }

    fn into_entry(self) -> Result<DeviceEntry, DeviceIdentityError> {
        Ok(DeviceEntry {
            device_id: decode_uuid(&self.device_id)?,
            public_key: decode_fixed_lower_hex::<32>(&self.public_key)?,
            revoked: self.revoked,
        })
    }
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceSignatureJson {
    device_id: String,
    signature: String,
}

impl DeviceSignatureJson {
    fn from_signature(signature: &DeviceSignature) -> Self {
        Self {
            device_id: encode_uuid(&signature.device_id),
            signature: encode_lower_hex(&signature.signature),
        }
    }

    fn into_signature(self) -> Result<DeviceSignature, DeviceIdentityError> {
        Ok(DeviceSignature {
            device_id: decode_uuid(&self.device_id)?,
            signature: decode_fixed_lower_hex::<64>(&self.signature)?,
        })
    }
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceListJson {
    user_id: String,
    version: u64,
    entries: Vec<DeviceEntryJson>,
    signatures: Vec<DeviceSignatureJson>,
}

impl DeviceListJson {
    fn from_list(list: &DeviceList) -> Self {
        Self {
            user_id: encode_uuid(&list.user_id),
            version: list.version,
            entries: list
                .entries
                .iter()
                .map(DeviceEntryJson::from_entry)
                .collect(),
            signatures: list
                .signatures
                .iter()
                .map(DeviceSignatureJson::from_signature)
                .collect(),
        }
    }

    fn into_list(self) -> Result<DeviceList, DeviceIdentityError> {
        Ok(DeviceList {
            user_id: decode_uuid(&self.user_id)?,
            version: self.version,
            entries: self
                .entries
                .into_iter()
                .map(DeviceEntryJson::into_entry)
                .collect::<Result<Vec<_>, _>>()?,
            signatures: self
                .signatures
                .into_iter()
                .map(DeviceSignatureJson::into_signature)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceListPayloadJson {
    user_id: String,
    version: u64,
    entries: Vec<DeviceEntryJson>,
}

impl DeviceListPayloadJson {
    fn into_list(self) -> Result<DeviceList, DeviceIdentityError> {
        Ok(DeviceList {
            user_id: decode_uuid(&self.user_id)?,
            version: self.version,
            entries: self
                .entries
                .into_iter()
                .map(DeviceEntryJson::into_entry)
                .collect::<Result<Vec<_>, _>>()?,
            signatures: Vec::new(),
        })
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceSignerJson {
    device_id: String,
    signing_key: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceListSignJson {
    user_id: String,
    version: u64,
    entries: Vec<DeviceEntryJson>,
    signers: Vec<DeviceSignerJson>,
}

fn encode_uuid(bytes: &[u8; 16]) -> String {
    let hex = encode_lower_hex(bytes);
    let mut out = String::with_capacity(36);
    out.push_str(&hex[..8]);
    out.push('-');
    out.push_str(&hex[8..12]);
    out.push('-');
    out.push_str(&hex[12..16]);
    out.push('-');
    out.push_str(&hex[16..20]);
    out.push('-');
    out.push_str(&hex[20..]);
    out
}

pub(crate) fn decode_uuid(input: &str) -> Result<[u8; 16], DeviceIdentityError> {
    let bytes = input.as_bytes();
    if bytes.len() != 36 {
        return Err(DeviceIdentityError::InvalidField);
    }
    let mut nibbles = [0u8; 32];
    let mut nibble_index = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return Err(DeviceIdentityError::InvalidField);
            }
        } else {
            let nibble = hex_nibble(byte).ok_or(DeviceIdentityError::InvalidField)?;
            if nibble_index >= nibbles.len() {
                return Err(DeviceIdentityError::InvalidField);
            }
            nibbles[nibble_index] = nibble;
            nibble_index += 1;
        }
    }
    if nibble_index != nibbles.len() {
        return Err(DeviceIdentityError::InvalidField);
    }
    let mut out = [0u8; 16];
    for (index, pair) in nibbles.chunks_exact(2).enumerate() {
        out[index] = (pair[0] << 4) | pair[1];
    }
    if out == [0u8; 16] {
        return Err(DeviceIdentityError::InvalidField);
    }
    Ok(out)
}

fn decode_fixed_lower_hex<const N: usize>(input: &str) -> Result<[u8; N], DeviceIdentityError> {
    let bytes = input.as_bytes();
    if bytes.len() != N * 2 {
        return Err(DeviceIdentityError::InvalidLength);
    }
    let mut out = [0u8; N];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let high = hex_nibble(pair[0]).ok_or(DeviceIdentityError::InvalidHex)?;
        let low = hex_nibble(pair[1]).ok_or(DeviceIdentityError::InvalidHex)?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn ensure_input_size(input: &str) -> Result<(), DeviceIdentityError> {
    if input.len() > MAX_WIRE_BYTES * 4 {
        return Err(DeviceIdentityError::InvalidLength);
    }
    Ok(())
}

fn parse_json<T: for<'de> serde::Deserialize<'de>>(input: &str) -> Result<T, DeviceIdentityError> {
    ensure_input_size(input)?;
    serde_json::from_str(input).map_err(|_| DeviceIdentityError::InvalidField)
}

fn serialize_json<T: serde::Serialize>(value: &T) -> Result<String, DeviceIdentityError> {
    serde_json::to_string(value).map_err(|_| DeviceIdentityError::InvalidField)
}

fn device_link_to_json(link: &DeviceLink) -> Result<String, DeviceIdentityError> {
    link.verify_strict()?;
    serialize_json(&DeviceLinkJson::from_link(link))
}

fn device_list_to_json(list: &DeviceList) -> Result<String, DeviceIdentityError> {
    list.verify_strict()?;
    serialize_json(&DeviceListJson::from_list(list))
}

#[uniffi::export]
pub fn device_link_signing_payload(input: &str) -> Result<String, DeviceIdentityError> {
    let link = parse_json::<DeviceLinkPayloadJson>(input)?.into_link()?;
    link.validate_fields()?;
    Ok(encode_lower_hex(&link.signing_payload()))
}

#[uniffi::export]
pub fn device_link_assemble(input: &str) -> Result<String, DeviceIdentityError> {
    let link = parse_json::<DeviceLinkJson>(input)?.into_link()?;
    device_link_to_json(&link)
}

#[uniffi::export]
pub fn encode_device_link(input: &str) -> Result<String, DeviceIdentityError> {
    let dto: DeviceLinkJson = parse_json(input)?;
    let link = dto.into_link()?;
    link.to_hex()
}

#[uniffi::export]
pub fn decode_device_link(input: &str) -> Result<String, DeviceIdentityError> {
    ensure_input_size(input)?;
    let link = DeviceLink::from_hex(input)?;
    device_link_to_json(&link)
}

pub fn device_link_sign(input: &str) -> Result<String, DeviceIdentityError> {
    let DeviceLinkSignJson {
        user_id,
        old_device_id,
        new_device_id,
        old_signing_key,
        new_signing_key,
        list_version,
        challenge,
        issued_at,
        expires_at,
    } = parse_json::<DeviceLinkSignJson>(input)?;
    let user_id = decode_uuid(&user_id)?;
    let old_device_id = decode_uuid(&old_device_id)?;
    let new_device_id = decode_uuid(&new_device_id)?;
    let old_seed = decode_fixed_lower_hex::<32>(&old_signing_key)?;
    let new_seed = decode_fixed_lower_hex::<32>(&new_signing_key)?;
    let challenge = decode_fixed_lower_hex::<32>(&challenge)?;
    let old_key = SigningKey::from_bytes(&old_seed);
    let new_key = SigningKey::from_bytes(&new_seed);
    let link = DeviceLink::sign(
        user_id,
        old_device_id,
        &old_key,
        new_device_id,
        &new_key,
        list_version,
        challenge,
        issued_at,
        expires_at,
    )?;
    device_link_to_json(&link)
}

#[uniffi::export]
pub fn device_list_signing_payload(input: &str) -> Result<String, DeviceIdentityError> {
    let list = parse_json::<DeviceListPayloadJson>(input)?.into_list()?;
    list.validate_fields()?;
    Ok(encode_lower_hex(&list.signing_payload()?))
}

#[uniffi::export]
pub fn device_list_assemble(input: &str) -> Result<String, DeviceIdentityError> {
    let list = parse_json::<DeviceListJson>(input)?.into_list()?;
    device_list_to_json(&list)
}

#[uniffi::export]
pub fn encode_device_list(input: &str) -> Result<String, DeviceIdentityError> {
    let dto: DeviceListJson = parse_json(input)?;
    let list = dto.into_list()?;
    list.to_hex()
}

#[uniffi::export]
pub fn decode_device_list(input: &str) -> Result<String, DeviceIdentityError> {
    ensure_input_size(input)?;
    let list = DeviceList::from_hex(input)?;
    device_list_to_json(&list)
}

pub fn device_list_sign(input: &str) -> Result<String, DeviceIdentityError> {
    let DeviceListSignJson {
        user_id,
        version,
        entries,
        signers,
    } = parse_json::<DeviceListSignJson>(input)?;
    let user_id = decode_uuid(&user_id)?;
    let entries = entries
        .into_iter()
        .map(DeviceEntryJson::into_entry)
        .collect::<Result<Vec<_>, _>>()?;
    let mut device_ids = Vec::with_capacity(signers.len());
    let mut signing_keys = Vec::with_capacity(signers.len());
    for signer in signers {
        device_ids.push(decode_uuid(&signer.device_id)?);
        let seed = decode_fixed_lower_hex::<32>(&signer.signing_key)?;
        signing_keys.push(SigningKey::from_bytes(&seed));
    }
    let signer_refs: Vec<([u8; 16], &SigningKey)> = device_ids
        .iter()
        .copied()
        .zip(signing_keys.iter())
        .collect();
    let list = DeviceList::sign(user_id, version, entries, &signer_refs)?;
    device_list_to_json(&list)
}

pub const MAX_CHALLENGE_TOMBSTONES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeTombstone {
    pub challenge: [u8; 32],
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustState {
    pub user_id: [u8; 16],
    pub version: u64,
    pub entries: Vec<DeviceEntry>,
    pub challenge_tombstones: Vec<ChallengeTombstone>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAcceptor {
    state: Option<TrustState>,
}

fn validate_trust_state(state: &TrustState) -> Result<(), DeviceIdentityError> {
    if state.user_id == [0u8; 16]
        || state.version == 0
        || state.entries.is_empty()
        || state.entries.len() > MAX_TOTAL_DEVICES
        || state.challenge_tombstones.len() > MAX_CHALLENGE_TOMBSTONES
    {
        return Err(DeviceIdentityError::InvalidField);
    }

    let mut previous_device_id: Option<[u8; 16]> = None;
    let mut trusted_count = 0usize;
    let mut keys = std::collections::BTreeSet::new();
    for entry in &state.entries {
        if entry.device_id == [0u8; 16] {
            return Err(DeviceIdentityError::InvalidField);
        }
        if let Some(previous) = previous_device_id {
            if entry.device_id <= previous {
                return Err(DeviceIdentityError::InvalidField);
            }
        }
        previous_device_id = Some(entry.device_id);

        validate_public_key(&entry.public_key)?;
        if !keys.insert(entry.public_key) {
            return Err(DeviceIdentityError::InvalidKey);
        }
        if !entry.revoked {
            trusted_count += 1;
            if trusted_count > MAX_TRUSTED_DEVICES {
                return Err(DeviceIdentityError::InvalidField);
            }
        }
    }

    let mut previous_challenge: Option<[u8; 32]> = None;
    for tombstone in &state.challenge_tombstones {
        if tombstone.challenge == [0u8; 32] {
            return Err(DeviceIdentityError::InvalidField);
        }
        if let Some(previous) = previous_challenge {
            if tombstone.challenge <= previous {
                return Err(DeviceIdentityError::InvalidField);
            }
        }
        previous_challenge = Some(tombstone.challenge);
    }
    Ok(())
}

fn entry_map(entries: &[DeviceEntry]) -> std::collections::BTreeMap<[u8; 16], DeviceEntry> {
    entries
        .iter()
        .cloned()
        .map(|entry| (entry.device_id, entry))
        .collect()
}

fn normalize_entries(
    prior_entries: &[DeviceEntry],
    list_entries: &[DeviceEntry],
) -> Result<(Vec<DeviceEntry>, Vec<DeviceEntry>), DeviceIdentityError> {
    let prior = entry_map(prior_entries);
    let mut listed = std::collections::BTreeMap::new();
    let mut additions = Vec::new();
    for entry in list_entries {
        if let Some(old) = prior.get(&entry.device_id) {
            if entry.public_key != old.public_key {
                return Err(DeviceIdentityError::InvalidKey);
            }
            if old.revoked && !entry.revoked {
                return Err(DeviceIdentityError::InvalidField);
            }
            listed.insert(entry.device_id, entry.clone());
        } else {
            additions.push(entry.clone());
        }
    }

    let mut merged = std::collections::BTreeMap::new();
    for (device_id, old) in &prior {
        let entry = match listed.get(device_id) {
            Some(entry) => entry.clone(),
            None => DeviceEntry {
                device_id: *device_id,
                public_key: old.public_key,
                revoked: true,
            },
        };
        merged.insert(*device_id, entry);
    }
    for entry in &additions {
        merged.insert(entry.device_id, entry.clone());
    }
    Ok((merged.into_values().collect(), additions))
}

impl TrustAcceptor {
    pub fn empty() -> Self {
        Self { state: None }
    }

    pub fn from_explicit_trust(
        user_id: [u8; 16],
        version: u64,
        entries: Vec<DeviceEntry>,
    ) -> Result<Self, DeviceIdentityError> {
        Self::from_explicit_state(TrustState {
            user_id,
            version,
            entries,
            challenge_tombstones: Vec::new(),
        })
    }

    pub fn from_explicit_state(state: TrustState) -> Result<Self, DeviceIdentityError> {
        validate_trust_state(&state)?;
        Ok(Self { state: Some(state) })
    }

    pub fn state(&self) -> Option<&TrustState> {
        self.state.as_ref()
    }

    pub fn accept_add(
        &mut self,
        link: &DeviceLink,
        list: &DeviceList,
        now: u64,
    ) -> Result<(), DeviceIdentityError> {
        let current = self
            .state
            .as_ref()
            .ok_or(DeviceIdentityError::InvalidField)?;
        let mut candidate = current.clone();

        list.verify_strict()?;
        link.verify_at(now)?;
        let next_version = current
            .version
            .checked_add(1)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if list.version != next_version || link.list_version != next_version {
            return Err(DeviceIdentityError::InvalidField);
        }
        if list.user_id != current.user_id || link.user_id != current.user_id {
            return Err(DeviceIdentityError::InvalidField);
        }

        let (entries, additions) = normalize_entries(&current.entries, &list.entries)?;
        if additions.len() != 1 {
            return Err(DeviceIdentityError::InvalidField);
        }
        let new_entry = &additions[0];
        if new_entry.revoked {
            return Err(DeviceIdentityError::InvalidField);
        }
        if new_entry.device_id != link.new_device_id {
            return Err(DeviceIdentityError::InvalidField);
        }
        if new_entry.public_key != link.new_public_key {
            return Err(DeviceIdentityError::InvalidKey);
        }

        let prior_map = entry_map(&current.entries);
        let old_link_prior = prior_map
            .get(&link.old_device_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if old_link_prior.revoked {
            return Err(DeviceIdentityError::InvalidField);
        }
        if old_link_prior.public_key != link.old_public_key {
            return Err(DeviceIdentityError::InvalidKey);
        }

        let candidate_map = entry_map(&entries);
        let old_link_after = candidate_map
            .get(&link.old_device_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if old_link_after.revoked || old_link_after.public_key != old_link_prior.public_key {
            return Err(DeviceIdentityError::InvalidField);
        }

        if list.signatures.len() != 2 {
            return Err(DeviceIdentityError::InvalidField);
        }
        if !list
            .signatures
            .iter()
            .any(|signature| signature.device_id == link.new_device_id)
        {
            return Err(DeviceIdentityError::InvalidField);
        }
        let old_signature = list
            .signatures
            .iter()
            .find(|signature| signature.device_id != link.new_device_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        let old_signer_prior = prior_map
            .get(&old_signature.device_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if old_signer_prior.revoked {
            return Err(DeviceIdentityError::InvalidField);
        }
        let old_signer_after = candidate_map
            .get(&old_signature.device_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if old_signer_after.revoked || old_signer_after.public_key != old_signer_prior.public_key {
            return Err(DeviceIdentityError::InvalidField);
        }

        candidate.version = next_version;
        candidate.entries = entries;
        candidate
            .challenge_tombstones
            .retain(|tombstone| tombstone.expires_at > now);
        if candidate
            .challenge_tombstones
            .iter()
            .any(|tombstone| tombstone.challenge == link.challenge)
        {
            return Err(DeviceIdentityError::InvalidField);
        }
        if candidate.challenge_tombstones.len() >= MAX_CHALLENGE_TOMBSTONES {
            return Err(DeviceIdentityError::InvalidField);
        }
        let position = match candidate
            .challenge_tombstones
            .binary_search_by_key(&link.challenge, |tombstone| tombstone.challenge)
        {
            Ok(_) => return Err(DeviceIdentityError::InvalidField),
            Err(position) => position,
        };
        candidate.challenge_tombstones.insert(
            position,
            ChallengeTombstone {
                challenge: link.challenge,
                expires_at: link.expires_at,
            },
        );

        validate_trust_state(&candidate)?;
        self.state = Some(candidate);
        Ok(())
    }

    pub fn accept_revoke_or_update(
        &mut self,
        list: &DeviceList,
        now: u64,
    ) -> Result<(), DeviceIdentityError> {
        let current = self
            .state
            .as_ref()
            .ok_or(DeviceIdentityError::InvalidField)?;
        let mut candidate = current.clone();

        list.verify_strict()?;
        let next_version = current
            .version
            .checked_add(1)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if list.version != next_version || list.user_id != current.user_id {
            return Err(DeviceIdentityError::InvalidField);
        }

        let (entries, additions) = normalize_entries(&current.entries, &list.entries)?;
        if !additions.is_empty() {
            return Err(DeviceIdentityError::InvalidField);
        }
        if list.signatures.len() != 1 {
            return Err(DeviceIdentityError::InvalidField);
        }
        let signer_id = list.signatures[0].device_id;
        let prior_map = entry_map(&current.entries);
        let signer_prior = prior_map
            .get(&signer_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if signer_prior.revoked {
            return Err(DeviceIdentityError::InvalidField);
        }
        let candidate_map = entry_map(&entries);
        let signer_after = candidate_map
            .get(&signer_id)
            .ok_or(DeviceIdentityError::InvalidField)?;
        if signer_after.revoked || signer_after.public_key != signer_prior.public_key {
            return Err(DeviceIdentityError::InvalidField);
        }

        candidate.version = next_version;
        candidate.entries = entries;
        candidate
            .challenge_tombstones
            .retain(|tombstone| tombstone.expires_at > now);
        validate_trust_state(&candidate)?;
        self.state = Some(candidate);
        Ok(())
    }

    pub fn to_state_json(&self) -> Result<String, DeviceIdentityError> {
        let state = self
            .state
            .as_ref()
            .ok_or(DeviceIdentityError::InvalidField)?;
        validate_trust_state(state)?;
        serialize_json(&TrustStateJson::from_state(state))
    }

    pub fn from_state_json(input: &str) -> Result<Self, DeviceIdentityError> {
        let dto: TrustStateJson = parse_json(input)?;
        Self::from_explicit_state(dto.into_state()?)
    }
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ChallengeTombstoneJson {
    challenge: String,
    expires_at: u64,
}

impl ChallengeTombstoneJson {
    fn from_tombstone(tombstone: &ChallengeTombstone) -> Self {
        Self {
            challenge: encode_lower_hex(&tombstone.challenge),
            expires_at: tombstone.expires_at,
        }
    }

    fn into_tombstone(self) -> Result<ChallengeTombstone, DeviceIdentityError> {
        Ok(ChallengeTombstone {
            challenge: decode_fixed_lower_hex::<32>(&self.challenge)?,
            expires_at: self.expires_at,
        })
    }
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct TrustStateJson {
    user_id: String,
    version: u64,
    entries: Vec<DeviceEntryJson>,
    challenge_tombstones: Vec<ChallengeTombstoneJson>,
}

impl TrustStateJson {
    fn from_state(state: &TrustState) -> Self {
        Self {
            user_id: encode_uuid(&state.user_id),
            version: state.version,
            entries: state
                .entries
                .iter()
                .map(DeviceEntryJson::from_entry)
                .collect(),
            challenge_tombstones: state
                .challenge_tombstones
                .iter()
                .map(ChallengeTombstoneJson::from_tombstone)
                .collect(),
        }
    }

    fn into_state(self) -> Result<TrustState, DeviceIdentityError> {
        Ok(TrustState {
            user_id: decode_uuid(&self.user_id)?,
            version: self.version,
            entries: self
                .entries
                .into_iter()
                .map(DeviceEntryJson::into_entry)
                .collect::<Result<Vec<_>, _>>()?,
            challenge_tombstones: self
                .challenge_tombstones
                .into_iter()
                .map(ChallengeTombstoneJson::into_tombstone)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum TrustError {
    InvalidTrustOperation(String),
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTrustOperation(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for TrustError {}

fn trust_wrapper_error(_error: DeviceIdentityError) -> TrustError {
    TrustError::InvalidTrustOperation("invalid trust operation".to_string())
}

#[uniffi::export]
pub fn trust_bootstrap(input: &str) -> Result<String, TrustError> {
    TrustAcceptor::from_state_json(input)
        .and_then(|acceptor| acceptor.to_state_json())
        .map_err(trust_wrapper_error)
}

#[uniffi::export]
pub fn trust_accept_add(
    state_json: &str,
    link_hex: &str,
    list_hex: &str,
    now: u64,
) -> Result<String, TrustError> {
    let mut acceptor = TrustAcceptor::from_state_json(state_json).map_err(trust_wrapper_error)?;
    let link = DeviceLink::from_hex(link_hex).map_err(trust_wrapper_error)?;
    let list = DeviceList::from_hex(list_hex).map_err(trust_wrapper_error)?;
    acceptor
        .accept_add(&link, &list, now)
        .map_err(trust_wrapper_error)?;
    acceptor.to_state_json().map_err(trust_wrapper_error)
}

#[uniffi::export]
pub fn trust_accept_revoke_or_update(
    state_json: &str,
    list_hex: &str,
    now: u64,
) -> Result<String, TrustError> {
    let mut acceptor = TrustAcceptor::from_state_json(state_json).map_err(trust_wrapper_error)?;
    let list = DeviceList::from_hex(list_hex).map_err(trust_wrapper_error)?;
    acceptor
        .accept_revoke_or_update(&list, now)
        .map_err(trust_wrapper_error)?;
    acceptor.to_state_json().map_err(trust_wrapper_error)
}

pub fn trust_accept_update(
    state_json: &str,
    list_hex: &str,
    link_hex: Option<String>,
    now: u64,
) -> Result<String, TrustError> {
    match link_hex {
        Some(link_hex) => trust_accept_add(state_json, &link_hex, list_hex, now),
        None => trust_accept_revoke_or_update(state_json, list_hex, now),
    }
}
