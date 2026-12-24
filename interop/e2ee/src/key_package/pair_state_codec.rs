//! Private native framing codec for bounded pair-state map bodies.
//!
//! The canonical body is an explicit big-endian u32 entry count (1..128),
//! followed by strictly ordered unique nonempty entries with fixed big-endian
//! u32 key and value lengths. Its ceiling is the 1 MiB sealed-record total less
//! the fixed record overhead. The decoder validates the full count, lengths,
//! ordering and exact end into a borrowed view before any copy.
//!
//! This module adds no public crate, FFI or WASM API, no file I/O and no
//! cryptography. Native owner integration is the next stage; until then it is
//! exercised only by `trusted_pair` tests, so dead-code analysis is allowed
//! narrowly for this private module only.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;
use zeroize::Zeroizing;

pub(super) const MAX_SNAPSHOT_ENTRIES: usize = 128;
pub(super) const MAX_SNAPSHOT_KEY_BYTES: usize = 1024;
pub(super) const MAX_SNAPSHOT_VALUE_BYTES: usize = 128 * 1024;
pub(super) const SNAPSHOT_NONCE_LEN: usize = 12;
pub(super) const SNAPSHOT_TAG_LEN: usize = 16;
pub(super) const SNAPSHOT_HEADER_LEN: usize = 1 + SNAPSHOT_NONCE_LEN + 4;
pub(super) const SNAPSHOT_OVERHEAD: usize = SNAPSHOT_HEADER_LEN + SNAPSHOT_TAG_LEN;
// The sealed record ceiling includes header, nonce, length, ciphertext and
// tag. The encoded map plaintext therefore has the remaining 1 MiB less fixed
// record overhead.
pub(super) const MAX_SNAPSHOT_RECORD_SIZE: usize = 1024 * 1024;
pub(super) const MAX_SNAPSHOT_TOTAL_BYTES: usize = MAX_SNAPSHOT_RECORD_SIZE - SNAPSHOT_OVERHEAD;

/// Verified borrowed view of a strictly ordered framed map.
///
/// Construction validates the complete count, every key/value bound, strict
/// key ordering and exact end before exposing any entry. No key or value bytes
/// are copied or allocated by this view.
pub(super) struct VerifiedSnapshotMap<'a> {
    entries: [Option<(&'a [u8], &'a [u8])>; MAX_SNAPSHOT_ENTRIES],
    count: usize,
}

impl<'a> VerifiedSnapshotMap<'a> {
    pub(super) fn len(&self) -> usize {
        self.count
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        self.entries
            .iter()
            .take(self.count)
            .filter_map(|entry| *entry)
    }
}

pub(super) fn encode_ordered_entries(entries: &[(&[u8], &[u8])]) -> Result<Zeroizing<Vec<u8>>, ()> {
    if entries.is_empty() || entries.len() > MAX_SNAPSHOT_ENTRIES {
        return Err(());
    }
    let count = u32::try_from(entries.len()).map_err(|_| ())?;
    // Preflight includes the explicit 4-byte big-endian entry count.
    let mut total = 4usize;
    if total > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(());
    }
    let mut previous: Option<&[u8]> = None;
    for &(key, value) in entries {
        if key.is_empty()
            || key.len() > MAX_SNAPSHOT_KEY_BYTES
            || value.is_empty()
            || value.len() > MAX_SNAPSHOT_VALUE_BYTES
        {
            return Err(());
        }
        if let Some(previous) = previous {
            if key <= previous {
                return Err(());
            }
        }
        previous = Some(key);
        total = total
            .checked_add(4)
            .and_then(|total| total.checked_add(key.len()))
            .and_then(|total| total.checked_add(4))
            .and_then(|total| total.checked_add(value.len()))
            .ok_or(())?;
        if total > MAX_SNAPSHOT_TOTAL_BYTES {
            return Err(());
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(total));
    bytes.extend_from_slice(&count.to_be_bytes());
    for &(key, value) in entries {
        let key_len = u32::try_from(key.len()).map_err(|_| ())?;
        let value_len = u32::try_from(value.len()).map_err(|_| ())?;
        bytes.extend_from_slice(&key_len.to_be_bytes());
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&value_len.to_be_bytes());
        bytes.extend_from_slice(value);
    }
    if bytes.len() != total {
        return Err(());
    }
    Ok(bytes)
}

pub(super) fn encode_bounded_snapshot_map(
    map: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, ()> {
    if map.is_empty() || map.len() > MAX_SNAPSHOT_ENTRIES {
        return Err(());
    }
    let entries: Vec<(&[u8], &[u8])> = map
        .iter()
        .map(|(key, value)| (key.as_slice(), value.as_slice()))
        .collect();
    encode_ordered_entries(&entries)
}

pub(super) fn encode_bounded_provider_snapshot(
    values: &RwLock<HashMap<Vec<u8>, Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>, ()> {
    let values = values.read().map_err(|_| ())?;
    if values.is_empty() || values.len() > MAX_SNAPSHOT_ENTRIES {
        return Err(());
    }
    let mut entries: Vec<(&[u8], &[u8])> = Vec::with_capacity(values.len());
    for (key, value) in values.iter() {
        // Bound comparisons before sorting, even if a provider entry is malformed.
        if key.is_empty()
            || key.len() > MAX_SNAPSHOT_KEY_BYTES
            || value.is_empty()
            || value.len() > MAX_SNAPSHOT_VALUE_BYTES
        {
            return Err(());
        }
        entries.push((key.as_slice(), value.as_slice()));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    encode_ordered_entries(&entries)
}

pub(super) fn decode_bounded_snapshot_map<'a>(
    bytes: &'a [u8],
) -> Result<VerifiedSnapshotMap<'a>, ()> {
    if bytes.len() < 4 || bytes.len() > MAX_SNAPSHOT_TOTAL_BYTES {
        return Err(());
    }
    let count_bytes: [u8; 4] = bytes[..4].try_into().map_err(|_| ())?;
    let count = u32::from_be_bytes(count_bytes);
    if count == 0 || count > MAX_SNAPSHOT_ENTRIES as u32 {
        return Err(());
    }
    let count = count as usize;
    // Pass one stores only borrowed slices in a fixed stack array and
    // validates count, all bounds, strict key order and exact end before
    // any key/value allocation or copy.
    let mut entries: [Option<(&'a [u8], &'a [u8])>; MAX_SNAPSHOT_ENTRIES] =
        [None; MAX_SNAPSHOT_ENTRIES];
    let mut offset = 4usize;
    let mut previous_key: Option<&'a [u8]> = None;
    for entry in entries.iter_mut().take(count) {
        let key_len_end = offset.checked_add(4).ok_or(())?;
        if key_len_end > bytes.len() {
            return Err(());
        }
        let key_len_bytes: [u8; 4] = bytes[offset..key_len_end].try_into().map_err(|_| ())?;
        let key_len = u32::from_be_bytes(key_len_bytes) as usize;
        if key_len == 0 || key_len > MAX_SNAPSHOT_KEY_BYTES {
            return Err(());
        }
        offset = key_len_end;
        let key_end = offset.checked_add(key_len).ok_or(())?;
        if key_end > bytes.len() {
            return Err(());
        }
        let key = &bytes[offset..key_end];
        if let Some(previous_key) = previous_key {
            if key <= previous_key {
                return Err(());
            }
        }
        previous_key = Some(key);
        offset = key_end;
        let value_len_end = offset.checked_add(4).ok_or(())?;
        if value_len_end > bytes.len() {
            return Err(());
        }
        let value_len_bytes: [u8; 4] = bytes[offset..value_len_end].try_into().map_err(|_| ())?;
        let value_len = u32::from_be_bytes(value_len_bytes) as usize;
        if value_len == 0 || value_len > MAX_SNAPSHOT_VALUE_BYTES {
            return Err(());
        }
        offset = value_len_end;
        let value_end = offset.checked_add(value_len).ok_or(())?;
        if value_end > bytes.len() {
            return Err(());
        }
        let value = &bytes[offset..value_end];
        offset = value_end;
        *entry = Some((key, value));
    }
    if offset != bytes.len() {
        return Err(());
    }
    Ok(VerifiedSnapshotMap { entries, count })
}
