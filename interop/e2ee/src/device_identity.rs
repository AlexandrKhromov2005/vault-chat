use ed25519_dalek::SigningKey;
use std::fmt;

pub const MAX_WIRE_BYTES: usize = 65_536;
pub const MAX_LINK_TTL_SECONDS: u64 = 600;
pub const MAX_TOTAL_DEVICES: usize = 256;
pub const MAX_TRUSTED_DEVICES: usize = 16;
pub const MAX_CHALLENGE_TOMBSTONES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("device identity Red stub")
    }
}

impl std::error::Error for DeviceIdentityError {}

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
        _user_id: [u8; 16],
        _old_device_id: [u8; 16],
        _old_signing_key: &SigningKey,
        _new_device_id: [u8; 16],
        _new_signing_key: &SigningKey,
        _list_version: u64,
        _challenge: [u8; 32],
        _issued_at: u64,
        _expires_at: u64,
    ) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn from_wire(_bytes: &[u8]) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn to_hex(&self) -> Result<String, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn from_hex(_hex: &str) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn verify_at(&self, _now: u64) -> Result<(), DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn verify_strict(&self) -> Result<(), DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }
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
        _user_id: [u8; 16],
        _version: u64,
        _entries: Vec<DeviceEntry>,
        _signers: &[([u8; 16], &SigningKey)],
    ) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn from_wire(_bytes: &[u8]) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn to_hex(&self) -> Result<String, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn from_hex(_hex: &str) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn verify_strict(&self) -> Result<(), DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }
}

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

impl TrustAcceptor {
    pub fn empty() -> Self {
        Self { state: None }
    }

    pub fn from_explicit_trust(
        _user_id: [u8; 16],
        _version: u64,
        _entries: Vec<DeviceEntry>,
    ) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn from_explicit_state(_state: TrustState) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn state(&self) -> Option<&TrustState> {
        self.state.as_ref()
    }

    pub fn accept_add(
        &mut self,
        _link: &DeviceLink,
        _list: &DeviceList,
        _now: u64,
    ) -> Result<(), DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn accept_revoke_or_update(
        &mut self,
        _list: &DeviceList,
        _now: u64,
    ) -> Result<(), DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn to_state_json(&self) -> Result<String, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }

    pub fn from_state_json(_input: &str) -> Result<Self, DeviceIdentityError> {
        Err(DeviceIdentityError::InvalidField)
    }
}

pub fn encode_device_link(_input: &str) -> Result<String, DeviceIdentityError> {
    Err(DeviceIdentityError::InvalidField)
}

pub fn decode_device_link(_input: &str) -> Result<String, DeviceIdentityError> {
    Err(DeviceIdentityError::InvalidField)
}

pub fn device_link_sign(_input: &str) -> Result<String, DeviceIdentityError> {
    Err(DeviceIdentityError::InvalidField)
}

pub fn encode_device_list(_input: &str) -> Result<String, DeviceIdentityError> {
    Err(DeviceIdentityError::InvalidField)
}

pub fn decode_device_list(_input: &str) -> Result<String, DeviceIdentityError> {
    Err(DeviceIdentityError::InvalidField)
}

pub fn device_list_sign(_input: &str) -> Result<String, DeviceIdentityError> {
    Err(DeviceIdentityError::InvalidField)
}

pub fn trust_bootstrap(_input: &str) -> Result<String, String> {
    Err("trust Red stub".into())
}

pub fn trust_accept_add(
    _state_json: &str,
    _link_hex: &str,
    _list_hex: &str,
    _now: u64,
) -> Result<String, String> {
    Err("trust Red stub".into())
}

pub fn trust_accept_revoke_or_update(
    _state_json: &str,
    _list_hex: &str,
    _now: u64,
) -> Result<String, String> {
    Err("trust Red stub".into())
}

pub fn trust_accept_update(
    _state_json: &str,
    _list_hex: &str,
    _link_hex: Option<String>,
    _now: u64,
) -> Result<String, String> {
    Err("trust Red stub".into())
}
