// Shared validation and encoding for browser device identity. The canonical
// statement is the same one described in docs/device-identity.md and verified
// by the Auth service.

export const DEVICE_ENROLLMENT_DOMAIN = 'vault-device-enroll-v1';
export const DEVICE_ENROLLMENT_AUDIENCE = 'vault-chat-auth';
export const DEVICE_ALGORITHM = 'ed25519';
export const DEVICE_CHALLENGE_BYTES = 32;
export const DEVICE_PUBLIC_KEY_BYTES = 32;
export const DEVICE_SIGNATURE_BYTES = 64;
export const DEVICE_MAX_STATEMENT_BYTES = 2048;
export const DEVICE_MAX_AUDIENCE_BYTES = 512;
export const DEVICE_MAX_SERVER_BYTES = 512;
export const MAX_WORKER_MESSAGE_BYTES = 4096;
export const DEVICE_REQUEST_TIMEOUT_MS = 15_000;
export const WORKER_REQUEST_TIMEOUT_MS = 15_000;
export const DEVICE_DB_NAME = 'vault-device-identity';
export const DEVICE_DB_VERSION = 1;
export const DEVICE_STORE_NAME = 'identities';
export const DEVICE_RECORD_VERSION = 1;
export const DEVICE_LOCK_PREFIX = 'vault-device-identity:';

export class DeviceIdentityError extends Error {
  constructor(code, options = {}) {
    super(options.message ?? code);
    this.name = 'DeviceIdentityError';
    this.code = code;
    if (options.status !== undefined) this.status = options.status;
  }
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_LOOKUP = new Map([...BASE64_ALPHABET].map((char, index) => [char, index]));
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ZERO_UUID = '00000000-0000-0000-0000-000000000000';

export const isPlainObject = (value) => {
  if (value === null || typeof value !== 'object') return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
};

export function isCanonicalUuid(value) {
  return typeof value === 'string' && UUID_PATTERN.test(value) && value !== ZERO_UUID;
}

export function assertCanonicalUuid(value, code = 'invalid_uuid') {
  if (!isCanonicalUuid(value)) throw new DeviceIdentityError(code);
  return value;
}

export function utf8Bytes(value) {
  if (typeof value !== 'string') throw new DeviceIdentityError('invalid_input');
  const bytes = new TextEncoder().encode(value);
  if (typeof TextDecoder === 'function') {
    try {
      if (new TextDecoder('utf-8', { fatal: true }).decode(bytes) !== value) {
        throw new DeviceIdentityError('invalid_input');
      }
    } catch {
      throw new DeviceIdentityError('invalid_input');
    }
  }
  return bytes;
}

export function bytesToBase64(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new DeviceIdentityError('invalid_input');
  let output = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    output += BASE64_ALPHABET[a >> 2];
    output += BASE64_ALPHABET[((a & 0x03) << 4) | ((b ?? 0) >> 4)];
    output += b === undefined ? '=' : BASE64_ALPHABET[((b & 0x0f) << 2) | ((c ?? 0) >> 6)];
    output += c === undefined ? '=' : BASE64_ALPHABET[c & 0x3f];
  }
  return output;
}

export function base64ToBytes(value, expectedLength = null, code = 'invalid_encoding') {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) {
    throw new DeviceIdentityError(code);
  }
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new DeviceIdentityError(code);
  }
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  const bytes = new Uint8Array((value.length / 4) * 3 - padding);
  let offset = 0;
  for (let i = 0; i < value.length; i += 4) {
    const a = BASE64_LOOKUP.get(value[i]);
    const b = BASE64_LOOKUP.get(value[i + 1]);
    const c = value[i + 2] === '=' ? 0 : BASE64_LOOKUP.get(value[i + 2]);
    const d = value[i + 3] === '=' ? 0 : BASE64_LOOKUP.get(value[i + 3]);
    if (a === undefined || b === undefined || c === undefined || d === undefined) {
      throw new DeviceIdentityError(code);
    }
    if (value[i + 2] === '=' && (b & 0x0f) !== 0) throw new DeviceIdentityError(code);
    if (value[i + 3] === '=' && value[i + 2] !== '=' && (c & 0x03) !== 0) throw new DeviceIdentityError(code);
    if (offset < bytes.length) bytes[offset++] = (a << 2) | (b >> 4);
    if (offset < bytes.length) bytes[offset++] = ((b & 0x0f) << 4) | (c >> 2);
    if (offset < bytes.length) bytes[offset++] = ((c & 0x03) << 6) | d;
  }
  if (expectedLength !== null && bytes.length !== expectedLength) throw new DeviceIdentityError(code);
  return bytes;
}

export function bytesToHex(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new DeviceIdentityError('invalid_input');
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function validateServer(server) {
  if (typeof server !== 'string' || server.length === 0 || server.length > DEVICE_MAX_SERVER_BYTES) {
    throw new DeviceIdentityError('invalid_server');
  }
  utf8Bytes(server);
  return server;
}

export function validateAudience(audience) {
  if (typeof audience !== 'string' || audience.length === 0) {
    throw new DeviceIdentityError('invalid_input');
  }
  const bytes = utf8Bytes(audience);
  if (bytes.length > DEVICE_MAX_AUDIENCE_BYTES) throw new DeviceIdentityError('invalid_input');
  return bytes;
}

export function storageKey(server, accountId) {
  validateServer(server);
  assertCanonicalUuid(accountId, 'invalid_account');
  return `v1|${encodeURIComponent(server)}|${accountId}`;
}

export function lockName(server, accountId) {
  return `${DEVICE_LOCK_PREFIX}${storageKey(server, accountId)}`;
}

function appendField(parts, bytes) {
  const prefix = new Uint8Array(4);
  new DataView(prefix.buffer).setUint32(0, bytes.length, false);
  parts.push(prefix, bytes);
}

export function encodeCanonicalDeviceEnrollmentStatement(inputOrAudience, userIdArg, deviceIdArg, challengeArg, publicKeyArg) {
  const input = typeof inputOrAudience === 'object' && inputOrAudience !== null
    ? inputOrAudience
    : {
      audience: inputOrAudience,
      userId: userIdArg,
      deviceId: deviceIdArg,
      challenge: challengeArg,
      publicKey: publicKeyArg,
    };
  const { audience, userId, deviceId, challenge, publicKey } = input;
  const audienceBytes = validateAudience(audience);
  if (!isCanonicalUuid(userId)) throw new DeviceIdentityError('invalid_input');
  if (!isCanonicalUuid(deviceId)) throw new DeviceIdentityError('invalid_device_id');
  if (!(challenge instanceof Uint8Array) || challenge.length !== DEVICE_CHALLENGE_BYTES) {
    throw new DeviceIdentityError('invalid_challenge');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== DEVICE_PUBLIC_KEY_BYTES) {
    throw new DeviceIdentityError('invalid_public_key');
  }
  const parts = [utf8Bytes(DEVICE_ENROLLMENT_DOMAIN)];
  appendField(parts, audienceBytes);
  appendField(parts, utf8Bytes(userId));
  appendField(parts, utf8Bytes(deviceId));
  appendField(parts, utf8Bytes(DEVICE_ALGORITHM));
  appendField(parts, challenge);
  appendField(parts, publicKey);
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  if (total > DEVICE_MAX_STATEMENT_BYTES) throw new DeviceIdentityError('invalid_input');
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export async function fingerprintHex(publicKey, subtle) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== DEVICE_PUBLIC_KEY_BYTES) {
    throw new DeviceIdentityError('invalid_public_key');
  }
  if (!subtle || typeof subtle.digest !== 'function') throw new DeviceIdentityError('unsupported');
  const digest = await subtle.digest('SHA-256', publicKey);
  const bytes = digest instanceof Uint8Array ? digest : new Uint8Array(digest);
  if (bytes.length !== 32) throw new DeviceIdentityError('digest_failed');
  return bytesToHex(bytes);
}

export function messageByteLength(value) {
  try {
    return utf8Bytes(JSON.stringify(value)).length;
  } catch {
    return Infinity;
  }
}
