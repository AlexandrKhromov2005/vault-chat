// Pure validation and lossless identity extraction for the device-trust Worker
// slice. Trust state remains opaque canonical JSON text: this module extracts
// only the top-level user_id and version without JSON.parse or re-serialization.

import {
  DeviceIdentityError,
  isCanonicalUuid,
  isPlainObject,
  storageKey,
  utf8Bytes,
} from './device-identity-core.mjs';

export const TRUST_DB_NAME = 'vault-device-trust';
export const TRUST_DB_VERSION = 2;
export const TRUST_STORE_NAME = 'accepted';
export const TRUST_PENDING_STORE_NAME = 'pending';
export const TRUST_WIRE_MAX_BYTES = 65536;
export const TRUST_WIRE_MAX_HEX_CHARS = TRUST_WIRE_MAX_BYTES * 2;
export const TRUST_JSON_MAX_BYTES = TRUST_WIRE_MAX_BYTES * 4;
export const TRUST_STATE_MAX_BYTES = 262144;
export const TRUST_MESSAGE_MAX_BYTES = 614400;
export const TRUST_U64_MAX = 18446744073709551615n;
export const TRUST_KEY_PACKAGE_HEX_MAX_CHARS = 32768;
export const TRUST_KEY_PACKAGE_METADATA_MAX_BYTES = 2048;

const invalidTrust = () => new DeviceIdentityError('invalid_trust_operation');

export function trustRecordKey(server, accountId, subjectUserId) {
  return `${storageKey(server, accountId)}|${subjectUserId}`;
}

export function validateTrustWire(value) {
  if (typeof value !== 'string' || value.length < 2 ||
    value.length > TRUST_WIRE_MAX_HEX_CHARS || value.length % 2 !== 0) {
    throw invalidTrust();
  }
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (!((code >= 0x30 && code <= 0x39) || (code >= 0x61 && code <= 0x66))) {
      throw invalidTrust();
    }
  }
  return value;
}

// Lowercase even-length hex of a serialized KeyPackage, bounded to 16 KiB of
// decoded bytes (32768 hex characters) before the FFI call.
export function validateKeyPackageWireHex(value) {
  if (typeof value !== 'string' || value.length < 2 ||
    value.length > TRUST_KEY_PACKAGE_HEX_MAX_CHARS || value.length % 2 !== 0) {
    throw invalidTrust();
  }
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (!((code >= 0x30 && code <= 0x39) || (code >= 0x61 && code <= 0x66))) {
      throw invalidTrust();
    }
  }
  return value;
}

export function validateTrustStateText(value) {
  if (typeof value !== 'string' || value.length === 0 ||
    value.length > TRUST_STATE_MAX_BYTES) {
    throw invalidTrust();
  }
  let bytes;
  try {
    bytes = utf8Bytes(value);
  } catch {
    throw invalidTrust();
  }
  if (bytes.length > TRUST_STATE_MAX_BYTES) throw invalidTrust();
  return value;
}

export function validateTrustNow(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 20 ||
    !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    throw invalidTrust();
  }
  const parsed = BigInt(value);
  if (parsed > TRUST_U64_MAX) throw invalidTrust();
  return parsed;
}

export function validateTrustVersionText(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 20 ||
    !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    throw invalidTrust();
  }
  const parsed = BigInt(value);
  if (parsed === 0n || parsed > TRUST_U64_MAX) throw invalidTrust();
  return value;
}

export function validateTrustJsonText(value) {
  if (typeof value !== 'string' || value.length === 0 ||
    value.length > TRUST_JSON_MAX_BYTES) {
    throw invalidTrust();
  }
  let bytes;
  try {
    bytes = utf8Bytes(value);
  } catch {
    throw invalidTrust();
  }
  if (bytes.length > TRUST_JSON_MAX_BYTES) throw invalidTrust();
  return value;
}

export function trustHexToBytes(value, expectedBytes = null) {
  if (typeof value !== 'string' || value.length < 2 ||
    value.length > TRUST_WIRE_MAX_HEX_CHARS || value.length % 2 !== 0) {
    throw invalidTrust();
  }
  if (expectedBytes !== null && value.length !== expectedBytes * 2) {
    throw invalidTrust();
  }
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (!((code >= 0x30 && code <= 0x39) || (code >= 0x61 && code <= 0x66))) {
      throw invalidTrust();
    }
  }
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export function validateTrustSignatureHex(value) {
  trustHexToBytes(value, 64);
  return value;
}

const isWhitespace = (code) =>
  code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;

const isDigit = (code) => code >= 0x30 && code <= 0x39;

function skipWhitespace(text, index) {
  while (index < text.length && isWhitespace(text.charCodeAt(index))) index++;
  return index;
}

function scanString(text, start) {
  let index = start + 1;
  let escaped = false;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 0x22) {
      return { end: index + 1, raw: text.slice(start + 1, index), escaped };
    }
    if (code === 0x5c) {
      escaped = true;
      index++;
      if (index >= text.length) throw invalidTrust();
      const escape = text[index];
      if (escape === 'u') {
        const hex = text.slice(index + 1, index + 5);
        if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) throw invalidTrust();
        index += 5;
      } else if ('"\\/bfnrt'.includes(escape)) {
        index++;
      } else {
        throw invalidTrust();
      }
      continue;
    }
    if (code < 0x20) throw invalidTrust();
    index++;
  }
  throw invalidTrust();
}

function scanNumber(text, start) {
  let index = start;
  if (text[index] === '-') index++;
  if (text[index] === '0') {
    index++;
  } else if (text[index] >= '1' && text[index] <= '9') {
    index++;
    while (isDigit(text.charCodeAt(index))) index++;
  } else {
    throw invalidTrust();
  }
  if (text[index] === '.') {
    index++;
    if (!isDigit(text.charCodeAt(index))) throw invalidTrust();
    while (isDigit(text.charCodeAt(index))) index++;
  }
  if (text[index] === 'e' || text[index] === 'E') {
    index++;
    if (text[index] === '+' || text[index] === '-') index++;
    if (!isDigit(text.charCodeAt(index))) throw invalidTrust();
    while (isDigit(text.charCodeAt(index))) index++;
  }
  return index;
}

const MAX_JSON_DEPTH = 64;

function skipValue(text, start, depth) {
  if (depth > MAX_JSON_DEPTH) throw invalidTrust();
  let index = skipWhitespace(text, start);
  const code = text.charCodeAt(index);
  if (code === 0x22) return scanString(text, index).end;
  if (code === 0x7b) {
    index = skipWhitespace(text, index + 1);
    if (text[index] === '}') return index + 1;
    for (;;) {
      index = skipWhitespace(text, index);
      if (text[index] !== '"') throw invalidTrust();
      index = scanString(text, index).end;
      index = skipWhitespace(text, index);
      if (text[index] !== ':') throw invalidTrust();
      index = skipValue(text, index + 1, depth + 1);
      index = skipWhitespace(text, index);
      if (text[index] === ',') {
        index++;
        continue;
      }
      if (text[index] === '}') return index + 1;
      throw invalidTrust();
    }
  }
  if (code === 0x5b) {
    index = skipWhitespace(text, index + 1);
    if (text[index] === ']') return index + 1;
    for (;;) {
      index = skipValue(text, index, depth + 1);
      index = skipWhitespace(text, index);
      if (text[index] === ',') {
        index++;
        continue;
      }
      if (text[index] === ']') return index + 1;
      throw invalidTrust();
    }
  }
  if (code === 0x74) {
    if (text.slice(index, index + 4) !== 'true') throw invalidTrust();
    return index + 4;
  }
  if (code === 0x66) {
    if (text.slice(index, index + 5) !== 'false') throw invalidTrust();
    return index + 5;
  }
  if (code === 0x6e) {
    if (text.slice(index, index + 4) !== 'null') throw invalidTrust();
    return index + 4;
  }
  if (code === 0x2d || isDigit(code)) return scanNumber(text, index);
  throw invalidTrust();
}

export function extractTrustStateIdentity(stateJson) {
  validateTrustStateText(stateJson);
  let index = skipWhitespace(stateJson, 0);
  if (stateJson[index] !== '{') throw invalidTrust();
  index = skipWhitespace(stateJson, index + 1);
  if (stateJson[index] === '}') throw invalidTrust();

  let userId = null;
  let version = null;
  let seenUserId = false;
  let seenVersion = false;
  for (;;) {
    index = skipWhitespace(stateJson, index);
    if (stateJson[index] !== '"') throw invalidTrust();
    const keyToken = scanString(stateJson, index);
    if (keyToken.escaped) throw invalidTrust();
    const key = keyToken.raw;
    index = skipWhitespace(stateJson, keyToken.end);
    if (stateJson[index] !== ':') throw invalidTrust();
    index = skipWhitespace(stateJson, index + 1);
    if (key === 'user_id') {
      if (seenUserId || stateJson[index] !== '"') throw invalidTrust();
      seenUserId = true;
      const valueToken = scanString(stateJson, index);
      if (valueToken.escaped || !isCanonicalUuid(valueToken.raw)) throw invalidTrust();
      userId = valueToken.raw;
      index = valueToken.end;
    } else if (key === 'version') {
      if (seenVersion) throw invalidTrust();
      seenVersion = true;
      const start = index;
      index = scanNumber(stateJson, index);
      const raw = stateJson.slice(start, index);
      if (raw.length > 20 || !/^(?:0|[1-9][0-9]*)$/.test(raw)) throw invalidTrust();
      const parsed = BigInt(raw);
      if (parsed === 0n || parsed > TRUST_U64_MAX) throw invalidTrust();
      version = raw;
    } else {
      index = skipValue(stateJson, index, 0);
    }
    index = skipWhitespace(stateJson, index);
    if (stateJson[index] === ',') {
      index++;
      continue;
    }
    if (stateJson[index] === '}') {
      index++;
      break;
    }
    throw invalidTrust();
  }
  index = skipWhitespace(stateJson, index);
  if (index !== stateJson.length || !seenUserId || !seenVersion) throw invalidTrust();
  return { userId, version };
}

const KEY_PACKAGE_METADATA_KEYS = Object.freeze([
  'ref',
  'user_id',
  'device_id',
  'trust_version',
  'ciphersuite',
  'not_before',
  'not_after',
  'last_resort',
]);

const isU64DecimalText = (value) => {
  if (typeof value !== 'string' || value.length === 0 || value.length > 20 ||
    !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    return false;
  }
  const parsed = BigInt(value);
  return parsed <= TRUST_U64_MAX;
};

// Strict structural validation of the bounded canonical JSON produced by
// key_package_metadata_wasm: exactly the eight public fields, lowercase-hex
// ref, canonical UUID identities, decimal-string version and u64 timestamps,
// ciphersuite 1 and a boolean last-resort flag. It never echoes input bytes.
export function parseKeyPackageMetadataJson(value) {
  if (typeof value !== 'string' || value.length === 0 ||
    value.length > TRUST_KEY_PACKAGE_METADATA_MAX_BYTES) {
    throw invalidTrust();
  }
  let bytes;
  try {
    bytes = utf8Bytes(value);
  } catch {
    throw invalidTrust();
  }
  if (bytes.length > TRUST_KEY_PACKAGE_METADATA_MAX_BYTES) throw invalidTrust();
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw invalidTrust();
  }
  if (!isPlainObject(parsed)) throw invalidTrust();
  if (JSON.stringify(parsed) !== value) throw invalidTrust();
  const keys = Object.keys(parsed);
  if (keys.length !== KEY_PACKAGE_METADATA_KEYS.length) throw invalidTrust();
  for (let index = 0; index < keys.length; index++) {
    if (keys[index] !== KEY_PACKAGE_METADATA_KEYS[index]) throw invalidTrust();
  }
  if (typeof parsed.ref !== 'string' || !/^[0-9a-f]{64}$/.test(parsed.ref)) throw invalidTrust();
  if (!isCanonicalUuid(parsed.user_id)) throw invalidTrust();
  if (!isCanonicalUuid(parsed.device_id)) throw invalidTrust();
  if (!isU64DecimalText(parsed.trust_version)) throw invalidTrust();
  if (BigInt(parsed.trust_version) === 0n) throw invalidTrust();
  if (parsed.ciphersuite !== 1) throw invalidTrust();
  if (!isU64DecimalText(parsed.not_before)) throw invalidTrust();
  if (!isU64DecimalText(parsed.not_after)) throw invalidTrust();
  if (typeof parsed.last_resort !== 'boolean') throw invalidTrust();
  return parsed;
}
