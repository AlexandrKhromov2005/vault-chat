// Same-origin Worker that owns the browser device-identity CryptoKey and all
// IndexedDB access. Private key material is never exported or returned to the
// page; only public values and fixed-length signatures cross the boundary.

import {
  DEVICE_DB_NAME,
  DEVICE_DB_VERSION,
  DEVICE_RECORD_VERSION,
  DEVICE_STORE_NAME,
  DEVICE_ENROLLMENT_AUDIENCE,
  MAX_WORKER_MESSAGE_BYTES,
  DeviceIdentityError,
  assertCanonicalUuid,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  encodeCanonicalDeviceEnrollmentStatement,
  fingerprintHex,
  isPlainObject,
  messageByteLength,
  storageKey,
  validateServer,
} from './device-identity-core.mjs';
import {
  TRUST_DB_NAME,
  TRUST_DB_VERSION,
  TRUST_MESSAGE_MAX_BYTES,
  TRUST_PENDING_STORE_NAME,
  TRUST_STORE_NAME,
  TRUST_U64_MAX,
  extractTrustStateIdentity,
  trustHexToBytes,
  trustRecordKey,
  validateTrustJsonText,
  validateTrustNow,
  validateTrustSignatureHex,
  validateTrustStateText,
  validateTrustVersionText,
  validateTrustWire,
  validateKeyPackageWireHex,
  parseKeyPackageMetadataJson,
} from './device-trust-core.mjs';
import { loadDeviceTrustEngine } from './device-trust-wasm.mjs';

const RFC8032_PUBLIC_KEY = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const RFC8032_EMPTY_SIGNATURE =
  'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
  '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';

const OPERATIONS = {
  probe: [],
  inspectIdentity: ['server', 'accountId'],
  ensureIdentity: ['server', 'accountId'],
  sign: ['server', 'accountId', 'deviceId', 'userId', 'audience', 'challenge', 'publicKey'],
  markRegistered: ['server', 'accountId', 'deviceId', 'publicKey', 'enrolledAt'],
  beginForget: ['server', 'accountId'],
  completeForget: ['server', 'accountId', 'deviceId'],
};

const TRUST_OPERATIONS = {
  trustPreview: ['server', 'accountId', 'subjectUserId', 'list_wire', 'link_wire'],
  trustInspect: ['server', 'accountId', 'subjectUserId'],
  trustBootstrap: ['server', 'accountId', 'subjectUserId', 'state_json', 'now'],
  trustAcceptAdd: ['server', 'accountId', 'subjectUserId', 'link_wire', 'list_wire', 'now'],
  trustAcceptRevokeOrUpdate: ['server', 'accountId', 'subjectUserId', 'list_wire', 'now'],
  trustPreparePublication: [
    'server', 'accountId', 'subjectUserId', 'operation',
    'unsigned_list_json', 'peer_list_signatures',
    'unsigned_link_json', 'peer_link_signatures',
    'local_link_role', 'now',
  ],
  trustInspectPending: ['server', 'accountId', 'subjectUserId'],
  trustCommitPublication: [
    'server', 'accountId', 'subjectUserId',
    'base_version', 'version', 'list_wire', 'link_wire',
  ],
  trustKeyPackageMetadata: ['server', 'accountId', 'subjectUserId', 'deviceId', 'wire_hex'],
};

const validId = (value) => (typeof value === 'string' && value.length > 0 && value.length <= 64) ||
  (Number.isSafeInteger(value) && value >= 0);

const isTrustJsonWhitespace = (code) =>
  code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;

function appendSignedJsonFields(unsignedJsonText, fieldsText) {
  let objectStart = -1;
  let objectEnd = -1;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = 0; index < unsignedJsonText.length; index++) {
    const code = unsignedJsonText.charCodeAt(index);
    if (inString) {
      if (escaped) escaped = false;
      else if (code === 0x5c) escaped = true;
      else if (code === 0x22) inString = false;
      continue;
    }
    if (isTrustJsonWhitespace(code)) continue;
    if (objectEnd !== -1) throw new DeviceIdentityError('invalid_trust_operation');
    if (code === 0x22) {
      if (objectStart === -1) throw new DeviceIdentityError('invalid_trust_operation');
      inString = true;
      continue;
    }
    if (objectStart === -1) {
      if (code !== 0x7b) throw new DeviceIdentityError('invalid_trust_operation');
      objectStart = index;
      depth = 1;
      continue;
    }
    if (code === 0x7b || code === 0x5b) {
      depth++;
    } else if (code === 0x7d || code === 0x5d) {
      depth--;
      if (depth < 0) throw new DeviceIdentityError('invalid_trust_operation');
      if (depth === 0) objectEnd = index + 1;
    }
  }
  if (objectStart === -1 || objectEnd === -1 || depth !== 0 || inString) {
    throw new DeviceIdentityError('invalid_trust_operation');
  }
  let hasMembers = false;
  for (let index = objectStart + 1; index < objectEnd - 1; index++) {
    if (!isTrustJsonWhitespace(unsignedJsonText.charCodeAt(index))) {
      hasMembers = true;
      break;
    }
  }
  const separator = hasMembers ? ',' : '';
  return `${unsignedJsonText.slice(0, objectEnd - 1)}${separator}${fieldsText}}` +
    unsignedJsonText.slice(objectEnd);
}

const errorCode = (code) => (typeof code === 'string' && /^[a-z_]{1,64}$/.test(code) ? code : 'internal');

function replyError(id, code) {
  return { id: validId(id) ? id : null, ok: false, error: { code: errorCode(code) } };
}

function replyResult(id, result) {
  const reply = { id, ok: true, result };
  if (messageByteLength(reply) > MAX_WORKER_MESSAGE_BYTES) {
    return replyError(id, 'message_too_large');
  }
  return reply;
}

function replyTrustResult(id, result) {
  const reply = { id, ok: true, result };
  if (messageByteLength(reply) > TRUST_MESSAGE_MAX_BYTES) {
    return replyError(id, 'message_too_large');
  }
  return reply;
}

function requestPromise(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('request failed'));
  });
}

function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('transaction failed'));
    tx.onabort = () => reject(tx.error ?? new Error('transaction aborted'));
  });
}

function openDatabase(factory) {
  return new Promise((resolve, reject) => {
    let request;
    try {
      request = factory.open(DEVICE_DB_NAME, DEVICE_DB_VERSION);
    } catch {
      reject(new DeviceIdentityError('storage_error'));
      return;
    }
    request.onupgradeneeded = () => {
      try {
        const db = request.result;
        if (!db.objectStoreNames || !db.objectStoreNames.contains(DEVICE_STORE_NAME)) {
          db.createObjectStore(DEVICE_STORE_NAME, { keyPath: 'storageKey' });
        }
      } catch {
        // The open request's error path reports the failure.
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new DeviceIdentityError('storage_error'));
    request.onblocked = () => reject(new DeviceIdentityError('storage_error'));
  });
}

function openTrustDatabase(factory) {
  return new Promise((resolve, reject) => {
    let request;
    try {
      request = factory.open(TRUST_DB_NAME, TRUST_DB_VERSION);
    } catch {
      reject(new DeviceIdentityError('storage_error'));
      return;
    }
    request.onupgradeneeded = () => {
      try {
        const db = request.result;
        if (!db.objectStoreNames || !db.objectStoreNames.contains(TRUST_STORE_NAME)) {
          db.createObjectStore(TRUST_STORE_NAME, { keyPath: 'storageKey' });
        }
        if (!db.objectStoreNames || !db.objectStoreNames.contains(TRUST_PENDING_STORE_NAME)) {
          db.createObjectStore(TRUST_PENDING_STORE_NAME, { keyPath: 'storageKey' });
        }
      } catch {
        // The open request's error path reports the failure.
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new DeviceIdentityError('storage_error'));
    request.onblocked = () => reject(new DeviceIdentityError('storage_error'));
  });
}

const trustWriteLocks = new WeakMap();

function withTrustWriteLock(target, operation) {
  if (target === null || (typeof target !== 'object' && typeof target !== 'function')) {
    return Promise.resolve().then(operation);
  }
  const previous = trustWriteLocks.get(target) ?? Promise.resolve();
  const current = previous.catch(() => {}).then(operation);
  trustWriteLocks.set(target, current.catch(() => {}));
  return current;
}

export function createDeviceIdentityWorkerHandler(dependencies = {}) {
  const factory = dependencies.indexedDB;
  const crypto = dependencies.crypto;
  const now = typeof dependencies.now === 'function' ? dependencies.now : () => Date.now();
  const makeUuid = typeof dependencies.randomUUID === 'function'
    ? dependencies.randomUUID
    : () => {
      if (typeof crypto?.randomUUID === 'function') return crypto.randomUUID();
      const bytes = new Uint8Array(16);
      if (!crypto?.getRandomValues) throw new DeviceIdentityError('unsupported');
      crypto.getRandomValues(bytes);
      bytes[6] = (bytes[6] & 0x0f) | 0x40;
      bytes[8] = (bytes[8] & 0x3f) | 0x80;
      const hex = bytesToHex(bytes);
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    };

  let databasePromise = null;
  let trustDatabasePromise = null;
  let trustEnginePromise = null;

  const getTrustEngine = () => {
    if (trustEnginePromise === null) {
      trustEnginePromise = loadDeviceTrustEngine().catch((error) => {
        trustEnginePromise = null;
        throw error instanceof DeviceIdentityError ? error : new DeviceIdentityError('trust_unavailable');
      });
    }
    return trustEnginePromise;
  };

  const getDatabase = () => {
    if (!factory || typeof factory.open !== 'function') {
      return Promise.reject(new DeviceIdentityError('unsupported'));
    }
    if (!databasePromise) {
      databasePromise = openDatabase(factory).catch((err) => {
        databasePromise = null;
        throw err;
      });
    }
    return databasePromise;
  };

  const getTrustDatabase = () => {
    if (!factory || typeof factory.open !== 'function') {
      return Promise.reject(new DeviceIdentityError('storage_error'));
    }
    if (!trustDatabasePromise) {
      trustDatabasePromise = openTrustDatabase(factory).catch((err) => {
        trustDatabasePromise = null;
        throw err;
      });
    }
    return trustDatabasePromise;
  };

  const readRecord = async (db, key) => {
    let tx;
    let request;
    try {
      tx = db.transaction([DEVICE_STORE_NAME], 'readonly');
      request = tx.objectStore(DEVICE_STORE_NAME).get(key);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
    try {
      return await requestPromise(request);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
  };

  const putRecord = async (db, value) => {
    const tx = db.transaction([DEVICE_STORE_NAME], 'readwrite');
    const done = transactionDone(tx);
    let request;
    try {
      request = tx.objectStore(DEVICE_STORE_NAME).put(value);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
    try {
      await Promise.all([requestPromise(request), done]);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
  };

  const deleteRecord = async (db, key) => {
    const tx = db.transaction([DEVICE_STORE_NAME], 'readwrite');
    const done = transactionDone(tx);
    let request;
    try {
      request = tx.objectStore(DEVICE_STORE_NAME).delete(key);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
    try {
      await Promise.all([requestPromise(request), done]);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
  };

  const replaceWithTombstone = async (db, key, tombstone) => {
    const tx = db.transaction([DEVICE_STORE_NAME], 'readwrite');
    const done = transactionDone(tx);
    try {
      const store = tx.objectStore(DEVICE_STORE_NAME);
      const deletion = store.delete(key);
      const insertion = store.put(tombstone);
      await Promise.all([requestPromise(deletion), requestPromise(insertion), done]);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
  };

  const subtle = () => {
    if (!crypto?.subtle || typeof crypto.subtle.generateKey !== 'function' ||
      typeof crypto.subtle.exportKey !== 'function' || typeof crypto.subtle.sign !== 'function' ||
      typeof crypto.subtle.digest !== 'function' || typeof crypto.subtle.importKey !== 'function' ||
      typeof crypto.subtle.verify !== 'function') {
      throw new DeviceIdentityError('unsupported');
    }
    return crypto.subtle;
  };

  const probe = async () => {
    const api = subtle();
    try {
      const key = await api.importKey(
        'raw',
        hexToBytes(RFC8032_PUBLIC_KEY),
        'Ed25519',
        false,
        ['verify'],
      );
      const signature = hexToBytes(RFC8032_EMPTY_SIGNATURE);
      const valid = await api.verify('Ed25519', key, signature, new Uint8Array(0));
      if (valid !== true) throw new Error('unexpected Ed25519 verification result');
    } catch {
      throw new DeviceIdentityError('unsupported');
    }
    return { ed25519: true };
  };

  const describeRecord = async (record, server, accountId, key) => {
    if (!isPlainObject(record)) throw new DeviceIdentityError('corrupt_storage');
    if (record.storageKey !== key || record.version !== DEVICE_RECORD_VERSION ||
      record.server !== server || record.accountId !== accountId) {
      throw new DeviceIdentityError('corrupt_storage');
    }
    assertCanonicalUuid(record.deviceId, 'corrupt_storage');
    if (typeof record.publicKey !== 'string' || typeof record.fingerprint !== 'string' ||
      !/^[0-9a-f]{64}$/.test(record.fingerprint)) {
      throw new DeviceIdentityError('corrupt_storage');
    }
    let publicRaw;
    try {
      publicRaw = base64ToBytes(record.publicKey, 32, 'corrupt_storage');
    } catch {
      throw new DeviceIdentityError('corrupt_storage');
    }
    let digest;
    try {
      digest = await fingerprintHex(publicRaw, subtle());
    } catch {
      throw new DeviceIdentityError('corrupt_storage');
    }
    if (digest !== record.fingerprint) throw new DeviceIdentityError('corrupt_storage');

    if (record.state === 'revocation_pending') {
      if ('keyPair' in record || 'privateKey' in record || 'publicKeyKey' in record) {
        throw new DeviceIdentityError('corrupt_storage');
      }
      return {
        kind: 'tombstone',
        state: 'revocation_pending',
        deviceId: record.deviceId,
        publicKey: record.publicKey,
        fingerprint: record.fingerprint,
      };
    }
    if (record.state !== 'local' && record.state !== 'registered') {
      throw new DeviceIdentityError('corrupt_storage');
    }
    if (!isPlainObject(record.keyPair)) throw new DeviceIdentityError('missing_key');
    const { privateKey, publicKey: publicKeyObject } = record.keyPair;
    if (!privateKey || !publicKeyObject) throw new DeviceIdentityError('missing_key');
    const algorithmName = (keyObject) => keyObject?.algorithm?.name ?? keyObject?.algorithm;
    if (privateKey.type !== 'private' || algorithmName(privateKey) !== 'Ed25519' ||
      privateKey.extractable !== false || !Array.isArray(privateKey.usages) ||
      !privateKey.usages.includes('sign')) {
      throw new DeviceIdentityError('corrupt_storage');
    }
    if (publicKeyObject.type !== 'public' || algorithmName(publicKeyObject) !== 'Ed25519') {
      throw new DeviceIdentityError('corrupt_storage');
    }
    let exported;
    try {
      exported = await subtle().exportKey('raw', publicKeyObject);
    } catch {
      throw new DeviceIdentityError('corrupt_storage');
    }
    const raw = exported instanceof Uint8Array ? exported : new Uint8Array(exported);
    if (raw.length !== 32 || bytesToBase64(raw) !== record.publicKey) {
      throw new DeviceIdentityError('corrupt_storage');
    }
    return {
      kind: 'identity',
      state: record.state,
      deviceId: record.deviceId,
      publicKey: record.publicKey,
      fingerprint: record.fingerprint,
    };
  };

  const inspect = async (server, accountId) => {
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    const key = storageKey(server, accountId);
    const db = await getDatabase();
    const record = await readRecord(db, key);
    if (record === undefined) return { kind: 'none' };
    return describeRecord(record, server, accountId, key);
  };

  const ensureIdentity = async (server, accountId) => {
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    const key = storageKey(server, accountId);
    const db = await getDatabase();
    const existing = await readRecord(db, key);
    if (existing !== undefined) {
      const summary = await describeRecord(existing, server, accountId, key);
      if (summary.kind === 'tombstone') throw new DeviceIdentityError('revocation_pending');
      return { ...summary, existed: true };
    }
    const api = subtle();
    let pair;
    try {
      pair = await api.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    } catch (err) {
      if (err?.name === 'NotSupportedError' || err?.name === 'TypeError') {
        throw new DeviceIdentityError('unsupported');
      }
      throw new DeviceIdentityError('key_operation_failed');
    }
    if (!pair?.privateKey || !pair?.publicKey || pair.privateKey.type !== 'private' ||
      pair.privateKey.extractable !== false || pair.publicKey.type !== 'public') {
      throw new DeviceIdentityError('key_operation_failed');
    }
    let raw;
    try {
      const exported = await api.exportKey('raw', pair.publicKey);
      raw = exported instanceof Uint8Array ? exported : new Uint8Array(exported);
    } catch {
      throw new DeviceIdentityError('key_operation_failed');
    }
    if (raw.length !== 32) throw new DeviceIdentityError('key_operation_failed');
    const publicKey = bytesToBase64(raw);
    let fingerprint;
    try {
      fingerprint = await fingerprintHex(raw, api);
    } catch {
      throw new DeviceIdentityError('key_operation_failed');
    }
    let deviceId;
    try {
      deviceId = makeUuid();
    } catch {
      throw new DeviceIdentityError('unsupported');
    }
    assertCanonicalUuid(deviceId, 'key_operation_failed');
    const record = {
      storageKey: key,
      version: DEVICE_RECORD_VERSION,
      server,
      accountId,
      deviceId,
      publicKey,
      fingerprint,
      state: 'local',
      createdAt: new Date(now()).toISOString(),
      keyPair: { privateKey: pair.privateKey, publicKey: pair.publicKey },
    };
    await putRecord(db, record);
    return { kind: 'identity', existed: false, state: 'local', deviceId, publicKey, fingerprint };
  };

  const signIdentity = async (fields) => {
    const { server, accountId, deviceId, userId, audience, challenge, publicKey } = fields;
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    assertCanonicalUuid(userId, 'invalid_input');
    assertCanonicalUuid(deviceId, 'invalid_device_id');
    if (userId !== accountId || audience !== DEVICE_ENROLLMENT_AUDIENCE) {
      throw new DeviceIdentityError('invalid_input');
    }
    const key = storageKey(server, accountId);
    const challengeBytes = base64ToBytes(challenge, 32, 'invalid_challenge');
    const publicBytes = base64ToBytes(publicKey, 32, 'invalid_public_key');
    const db = await getDatabase();
    const record = await readRecord(db, key);
    if (record === undefined) throw new DeviceIdentityError('missing_key');
    const summary = await describeRecord(record, server, accountId, key);
    if (summary.kind !== 'identity') throw new DeviceIdentityError('missing_key');
    if (summary.deviceId !== deviceId || summary.publicKey !== publicKey) {
      throw new DeviceIdentityError('key_mismatch');
    }
    const statement = encodeCanonicalDeviceEnrollmentStatement({
      audience,
      userId,
      deviceId: summary.deviceId,
      challenge: challengeBytes,
      publicKey: publicBytes,
    });
    let signature;
    try {
      const signed = await subtle().sign('Ed25519', record.keyPair.privateKey, statement);
      signature = signed instanceof Uint8Array ? signed : new Uint8Array(signed);
    } catch {
      throw new DeviceIdentityError('key_operation_failed');
    }
    if (signature.length !== 64) throw new DeviceIdentityError('key_operation_failed');
    return { signature: bytesToBase64(signature) };
  };

  const markRegistered = async (fields) => {
    const { server, accountId, deviceId, publicKey, enrolledAt } = fields;
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    assertCanonicalUuid(deviceId, 'invalid_device_id');
    base64ToBytes(publicKey, 32, 'invalid_public_key');
    if (typeof enrolledAt !== 'string' || enrolledAt.length > 64 || !Number.isFinite(Date.parse(enrolledAt))) {
      throw new DeviceIdentityError('invalid_input');
    }
    const key = storageKey(server, accountId);
    const db = await getDatabase();
    const record = await readRecord(db, key);
    if (record === undefined) throw new DeviceIdentityError('missing_key');
    const summary = await describeRecord(record, server, accountId, key);
    if (summary.kind !== 'identity') throw new DeviceIdentityError('missing_key');
    if (summary.deviceId !== deviceId || summary.publicKey !== publicKey) {
      throw new DeviceIdentityError('key_mismatch');
    }
    if (record.state === 'registered') return summary;
    const updated = { ...record, state: 'registered', enrolledAt };
    await putRecord(db, updated);
    return { ...summary, state: 'registered' };
  };

  const beginForget = async (server, accountId) => {
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    const key = storageKey(server, accountId);
    const db = await getDatabase();
    const record = await readRecord(db, key);
    if (record === undefined) return { kind: 'none' };
    const summary = await describeRecord(record, server, accountId, key);
    if (summary.kind === 'tombstone') return summary;
    const tombstone = {
      storageKey: key,
      version: DEVICE_RECORD_VERSION,
      server,
      accountId,
      deviceId: summary.deviceId,
      publicKey: summary.publicKey,
      fingerprint: summary.fingerprint,
      state: 'revocation_pending',
      forgottenAt: new Date(now()).toISOString(),
    };
    await replaceWithTombstone(db, key, tombstone);
    return {
      kind: 'tombstone',
      state: 'revocation_pending',
      deviceId: summary.deviceId,
      publicKey: summary.publicKey,
      fingerprint: summary.fingerprint,
    };
  };

  const completeForget = async (server, accountId, deviceId) => {
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    assertCanonicalUuid(deviceId, 'invalid_device_id');
    const key = storageKey(server, accountId);
    const db = await getDatabase();
    const record = await readRecord(db, key);
    if (record === undefined) return { kind: 'none' };
    const summary = await describeRecord(record, server, accountId, key);
    if (summary.kind !== 'tombstone') throw new DeviceIdentityError('corrupt_storage');
    if (summary.deviceId !== deviceId) throw new DeviceIdentityError('device_mismatch');
    await deleteRecord(db, key);
    return { kind: 'none' };
  };

  const validateTrustTarget = (server, accountId, subjectUserId) => {
    validateServer(server);
    assertCanonicalUuid(accountId, 'invalid_account');
    assertCanonicalUuid(subjectUserId, 'invalid_input');
    return trustRecordKey(server, accountId, subjectUserId);
  };

  const invokeTrustEngine = async (methodName, ...args) => {
    let engine = dependencies.trustEngine;
    if (engine === undefined) {
      engine = await getTrustEngine();
    }
    if (engine === null || (typeof engine !== 'object' && typeof engine !== 'function')) {
      throw new DeviceIdentityError('trust_unavailable');
    }
    let method;
    try {
      method = engine[methodName];
    } catch {
      throw new DeviceIdentityError('trust_unavailable');
    }
    if (typeof method !== 'function') throw new DeviceIdentityError('trust_unavailable');
    let result;
    try {
      result = await method.apply(engine, args);
    } catch {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    if (typeof result !== 'string') throw new DeviceIdentityError('invalid_trust_operation');
    return result;
  };

  const readStoreRecord = async (db, storeName, key) => {
    let tx;
    let request;
    let done;
    try {
      tx = db.transaction([storeName], 'readonly');
      done = transactionDone(tx);
      request = tx.objectStore(storeName).get(key);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
    try {
      const [record] = await Promise.all([requestPromise(request), done]);
      return record;
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
  };

  const readTrustRecord = (db, key) => readStoreRecord(db, TRUST_STORE_NAME, key);
  const readPendingRecord = (db, key) => readStoreRecord(db, TRUST_PENDING_STORE_NAME, key);

  // One readonly transaction over the accepted and pending trust stores for a
  // single target key. Both records are read together so a caller can decide
  // against one consistent snapshot instead of two sequential reads.
  const readTrustPairRecord = async (db, key) => new Promise((resolve, reject) => {
    let tx;
    let acceptedStore;
    let pendingStore;
    try {
      tx = db.transaction([TRUST_STORE_NAME, TRUST_PENDING_STORE_NAME], 'readonly');
      acceptedStore = tx.objectStore(TRUST_STORE_NAME);
      pendingStore = tx.objectStore(TRUST_PENDING_STORE_NAME);
    } catch {
      reject(new DeviceIdentityError('storage_error'));
      return;
    }
    let settled = false;
    let acceptedRaw;
    let pendingRaw;
    const failStorage = () => {
      if (settled) return;
      settled = true;
      reject(new DeviceIdentityError('storage_error'));
    };
    tx.oncomplete = () => {
      if (settled) return;
      settled = true;
      resolve({ accepted: acceptedRaw, pending: pendingRaw });
    };
    tx.onerror = failStorage;
    tx.onabort = failStorage;
    let acceptedGet;
    let pendingGet;
    try {
      acceptedGet = acceptedStore.get(key);
      pendingGet = pendingStore.get(key);
    } catch {
      failStorage();
      return;
    }
    acceptedGet.onerror = failStorage;
    pendingGet.onerror = failStorage;
    acceptedGet.onsuccess = () => {
      if (settled) return;
      acceptedRaw = acceptedGet.result;
    };
    pendingGet.onsuccess = () => {
      if (settled) return;
      pendingRaw = pendingGet.result;
    };
  });

  const describeTrustRecord = (record, key, server, accountId, subjectUserId) => {
    if (!isPlainObject(record) || record.storageKey !== key ||
      record.server !== server || record.accountId !== accountId ||
      record.subjectUserId !== subjectUserId ||
      typeof record.state_json !== 'string') {
      throw new DeviceIdentityError('storage_error');
    }
    let identity;
    try {
      identity = extractTrustStateIdentity(record.state_json);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
    if (identity.userId !== subjectUserId ||
      typeof record.version !== 'string' || record.version !== identity.version) {
      throw new DeviceIdentityError('storage_error');
    }
    return { state_json: record.state_json, version: identity.version };
  };

  const makeTrustRecord = (key, server, accountId, subjectUserId, stateJson, version) => ({
    storageKey: key,
    server,
    accountId,
    subjectUserId,
    version,
    state_json: stateJson,
  });

  const describePendingRecord = (record, key, server, accountId, subjectUserId) => {
    if (!isPlainObject(record) || record.storageKey !== key ||
      record.server !== server || record.accountId !== accountId ||
      record.subjectUserId !== subjectUserId || record.operation !== 'add' ||
      typeof record.base_version !== 'string' || typeof record.version !== 'string' ||
      typeof record.state_json !== 'string' || typeof record.list_wire !== 'string' ||
      typeof record.link_wire !== 'string') {
      throw new DeviceIdentityError('storage_error');
    }
    let baseVersion;
    let version;
    let identity;
    try {
      baseVersion = validateTrustVersionText(record.base_version);
      version = validateTrustVersionText(record.version);
      validateTrustStateText(record.state_json);
      validateTrustWire(record.list_wire);
      validateTrustWire(record.link_wire);
      identity = extractTrustStateIdentity(record.state_json);
    } catch {
      throw new DeviceIdentityError('storage_error');
    }
    if (identity.userId !== subjectUserId || identity.version !== version ||
      BigInt(version) !== BigInt(baseVersion) + 1n) {
      throw new DeviceIdentityError('storage_error');
    }
    return {
      kind: 'pending',
      operation: 'add',
      base_version: baseVersion,
      version,
      state_json: record.state_json,
      list_wire: record.list_wire,
      link_wire: record.link_wire,
    };
  };

  const makePendingRecord = (key, server, accountId, subjectUserId, pending) => ({
    storageKey: key,
    server,
    accountId,
    subjectUserId,
    operation: pending.operation,
    base_version: pending.base_version,
    version: pending.version,
    state_json: pending.state_json,
    list_wire: pending.list_wire,
    link_wire: pending.link_wire,
  });

  const samePendingPublication = (left, right) =>
    left.operation === right.operation &&
    left.base_version === right.base_version &&
    left.version === right.version &&
    left.state_json === right.state_json &&
    left.list_wire === right.list_wire &&
    left.link_wire === right.link_wire;

  const compareAndWriteTrustPublication = (db, key, decide) => new Promise((resolve, reject) => {
    let tx;
    let acceptedStore;
    let pendingStore;
    try {
      tx = db.transaction([TRUST_STORE_NAME, TRUST_PENDING_STORE_NAME], 'readwrite');
      acceptedStore = tx.objectStore(TRUST_STORE_NAME);
      pendingStore = tx.objectStore(TRUST_PENDING_STORE_NAME);
    } catch {
      reject(new DeviceIdentityError('storage_error'));
      return;
    }
    let settled = false;
    let failure = null;
    let outcome;
    let acceptedRaw;
    let pendingRaw;
    let readsRemaining = 2;
    const failStorage = () => {
      if (settled) return;
      settled = true;
      reject(new DeviceIdentityError('storage_error'));
    };
    tx.oncomplete = () => {
      if (settled) return;
      settled = true;
      if (failure) reject(failure);
      else resolve(outcome);
    };
    tx.onerror = failStorage;
    tx.onabort = failStorage;
    const onRead = () => {
      if (settled) return;
      readsRemaining--;
      if (readsRemaining !== 0) return;
      try {
        const decision = decide(acceptedRaw, pendingRaw);
        outcome = decision.value;
        if (decision.writeAccepted !== undefined) {
          const putRequest = acceptedStore.put(decision.writeAccepted);
          putRequest.onerror = failStorage;
        }
        if (decision.deletePending === true) {
          const deleteRequest = pendingStore.delete(key);
          deleteRequest.onerror = failStorage;
        }
        if (decision.writePending !== undefined) {
          const putRequest = pendingStore.put(decision.writePending);
          putRequest.onerror = failStorage;
        }
      } catch (error) {
        failure = error instanceof DeviceIdentityError
          ? error
          : new DeviceIdentityError('storage_error');
      }
    };
    let acceptedGet;
    let pendingGet;
    try {
      acceptedGet = acceptedStore.get(key);
      pendingGet = pendingStore.get(key);
    } catch {
      failStorage();
      return;
    }
    acceptedGet.onerror = failStorage;
    pendingGet.onerror = failStorage;
    acceptedGet.onsuccess = () => {
      acceptedRaw = acceptedGet.result;
      onRead();
    };
    pendingGet.onsuccess = () => {
      pendingRaw = pendingGet.result;
      onRead();
    };
  });

  const compareAndWriteTrustRecord = (db, key, decide) => new Promise((resolve, reject) => {
    let tx;
    let store;
    try {
      tx = db.transaction([TRUST_STORE_NAME], 'readwrite');
      store = tx.objectStore(TRUST_STORE_NAME);
    } catch {
      reject(new DeviceIdentityError('storage_error'));
      return;
    }
    let settled = false;
    let failure = null;
    let outcome;
    const failStorage = () => {
      if (settled) return;
      settled = true;
      reject(new DeviceIdentityError('storage_error'));
    };
    tx.oncomplete = () => {
      if (settled) return;
      settled = true;
      if (failure) reject(failure);
      else resolve(outcome);
    };
    tx.onerror = failStorage;
    tx.onabort = failStorage;
    let getRequest;
    try {
      getRequest = store.get(key);
    } catch {
      failStorage();
      return;
    }
    getRequest.onerror = () => {};
    getRequest.onsuccess = () => {
      if (settled) return;
      try {
        const decision = decide(getRequest.result);
        outcome = decision.value;
        if (decision.write !== undefined) {
          const putRequest = store.put(decision.write);
          putRequest.onerror = () => {};
        }
      } catch (error) {
        failure = error instanceof DeviceIdentityError
          ? error
          : new DeviceIdentityError('storage_error');
      }
    };
  });

  const trustPreview = async (fields) => {
    validateTrustTarget(fields.server, fields.accountId, fields.subjectUserId);
    const listWire = validateTrustWire(fields.list_wire);
    const hasLink = fields.link_wire !== undefined && fields.link_wire !== null;
    const linkWire = hasLink ? validateTrustWire(fields.link_wire) : null;
    const listJson = await invokeTrustEngine('decode_device_list_wasm', listWire);
    let linkJson = null;
    if (hasLink) {
      linkJson = await invokeTrustEngine('decode_device_link_wasm', linkWire);
    }
    return { list_json: listJson, link_json: linkJson };
  };

  const trustInspect = async (server, accountId, subjectUserId) => {
    const key = validateTrustTarget(server, accountId, subjectUserId);
    const db = await getTrustDatabase();
    const record = await readTrustRecord(db, key);
    if (record === undefined) return { kind: 'none' };
    const accepted = describeTrustRecord(record, key, server, accountId, subjectUserId);
    return { kind: 'accepted', state_json: accepted.state_json, version: accepted.version };
  };

  const trustInspectPending = async (server, accountId, subjectUserId) => {
    const key = validateTrustTarget(server, accountId, subjectUserId);
    const db = await getTrustDatabase();
    const record = await readPendingRecord(db, key);
    if (record === undefined) return { kind: 'none' };
    return describePendingRecord(record, key, server, accountId, subjectUserId);
  };

  const trustBootstrap = async (fields) => {
    const { server, accountId, subjectUserId, state_json: inputState, now } = fields;
    const key = validateTrustTarget(server, accountId, subjectUserId);
    validateTrustStateText(inputState);
    validateTrustNow(now);
    const outputState = validateTrustStateText(
      await invokeTrustEngine('trust_bootstrap_wasm', inputState),
    );
    const identity = extractTrustStateIdentity(outputState);
    if (identity.userId !== subjectUserId) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const db = await getTrustDatabase();
    const record = makeTrustRecord(key, server, accountId, subjectUserId, outputState, identity.version);
    return withTrustWriteLock(factory, () => compareAndWriteTrustRecord(db, key, (existingRaw) => {
      if (existingRaw === undefined) {
        return {
          write: record,
          value: { kind: 'accepted', state_json: outputState, version: identity.version },
        };
      }
      const existing = describeTrustRecord(existingRaw, key, server, accountId, subjectUserId);
      if (existing.state_json !== outputState) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      return {
        value: { kind: 'accepted', state_json: existing.state_json, version: existing.version },
      };
    }));
  };

  const trustAcceptAdd = async (fields) => {
    const { server, accountId, subjectUserId, link_wire: linkWireInput,
      list_wire: listWireInput, now } = fields;
    const key = validateTrustTarget(server, accountId, subjectUserId);
    const linkWire = validateTrustWire(linkWireInput);
    const listWire = validateTrustWire(listWireInput);
    const parsedNow = validateTrustNow(now);
    const db = await getTrustDatabase();
    const currentRaw = await readTrustRecord(db, key);
    if (currentRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
    const current = describeTrustRecord(currentRaw, key, server, accountId, subjectUserId);
    const outputState = validateTrustStateText(
      await invokeTrustEngine(
        'trust_accept_add_wasm',
        current.state_json,
        linkWire,
        listWire,
        parsedNow,
      ),
    );
    const identity = extractTrustStateIdentity(outputState);
    if (identity.userId !== subjectUserId ||
      BigInt(identity.version) !== BigInt(current.version) + 1n) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const record = makeTrustRecord(key, server, accountId, subjectUserId, outputState, identity.version);
    return withTrustWriteLock(factory, () => compareAndWriteTrustRecord(db, key, (existingRaw) => {
      if (existingRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
      const existing = describeTrustRecord(existingRaw, key, server, accountId, subjectUserId);
      if (existing.version !== current.version || existing.state_json !== current.state_json) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      return {
        write: record,
        value: { kind: 'accepted', state_json: outputState, version: identity.version },
      };
    }));
  };

  const trustAcceptRevokeOrUpdate = async (fields) => {
    const { server, accountId, subjectUserId, list_wire: listWireInput, now } = fields;
    const key = validateTrustTarget(server, accountId, subjectUserId);
    const listWire = validateTrustWire(listWireInput);
    const parsedNow = validateTrustNow(now);
    const db = await getTrustDatabase();
    const currentRaw = await readTrustRecord(db, key);
    if (currentRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
    const current = describeTrustRecord(currentRaw, key, server, accountId, subjectUserId);
    const outputState = validateTrustStateText(
      await invokeTrustEngine(
        'trust_accept_revoke_or_update_wasm',
        current.state_json,
        listWire,
        parsedNow,
      ),
    );
    const identity = extractTrustStateIdentity(outputState);
    if (identity.userId !== subjectUserId ||
      BigInt(identity.version) !== BigInt(current.version) + 1n) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const record = makeTrustRecord(key, server, accountId, subjectUserId, outputState, identity.version);
    return withTrustWriteLock(factory, () => compareAndWriteTrustRecord(db, key, (existingRaw) => {
      if (existingRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
      const existing = describeTrustRecord(existingRaw, key, server, accountId, subjectUserId);
      if (existing.version !== current.version || existing.state_json !== current.state_json) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      return {
        write: record,
        value: { kind: 'accepted', state_json: outputState, version: identity.version },
      };
    }));
  };

  const trustPreparePublication = async (fields) => {
    const {
      server,
      accountId,
      subjectUserId,
      operation,
      unsigned_list_json: unsignedListInput,
      peer_list_signatures: peerListSignaturesInput,
      unsigned_link_json: unsignedLinkInput,
      peer_link_signatures: peerLinkSignaturesInput,
      local_link_role: localLinkRole,
      now,
    } = fields;
    const key = validateTrustTarget(server, accountId, subjectUserId);
    if (operation !== 'add' || subjectUserId !== accountId) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const parsedNow = validateTrustNow(now);
    const unsignedListText = validateTrustJsonText(unsignedListInput);
    const unsignedLinkText = validateTrustJsonText(unsignedLinkInput);
    let unsignedList;
    let unsignedLink;
    try {
      unsignedList = JSON.parse(unsignedListText);
      unsignedLink = JSON.parse(unsignedLinkText);
    } catch {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    if (!isPlainObject(unsignedList) || !isPlainObject(unsignedLink) ||
      unsignedList.user_id !== subjectUserId || unsignedLink.user_id !== subjectUserId) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    if (localLinkRole !== 'old' && localLinkRole !== 'new') {
      throw new DeviceIdentityError('invalid_trust_operation');
    }

    if (!Array.isArray(peerListSignaturesInput) ||
      peerListSignaturesInput.length > 256) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const seenListSigners = new Set();
    const peerListSignatures = [];
    for (const entry of peerListSignaturesInput) {
      if (!isPlainObject(entry) || Object.keys(entry).length !== 2 ||
        !Object.hasOwn(entry, 'device_id') || !Object.hasOwn(entry, 'signature')) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      assertCanonicalUuid(entry.device_id, 'invalid_trust_operation');
      validateTrustSignatureHex(entry.signature);
      if (seenListSigners.has(entry.device_id)) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      seenListSigners.add(entry.device_id);
      peerListSignatures.push({
        device_id: entry.device_id,
        signature: entry.signature,
      });
    }

    if (!isPlainObject(peerLinkSignaturesInput)) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const peerLinkField = localLinkRole === 'old' ? 'new_signature' : 'old_signature';
    const peerLinkKeys = Object.keys(peerLinkSignaturesInput);
    if (peerLinkKeys.length !== 1 || peerLinkKeys[0] !== peerLinkField) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const peerLinkSignature = validateTrustSignatureHex(peerLinkSignaturesInput[peerLinkField]);

    const deviceKey = storageKey(server, accountId);
    const deviceDb = await getDatabase();
    const identityRaw = await readRecord(deviceDb, deviceKey);
    if (identityRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
    const identitySummary = await describeRecord(identityRaw, server, accountId, deviceKey);
    if (identitySummary.kind !== 'identity' || identitySummary.state !== 'registered') {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const localDeviceId = identitySummary.deviceId;
    let localPublicKeyHex;
    try {
      localPublicKeyHex = bytesToHex(base64ToBytes(identitySummary.publicKey, 32));
    } catch {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    if (localLinkRole === 'old') {
      if (unsignedLink.old_device_id !== localDeviceId ||
        unsignedLink.old_public_key !== localPublicKeyHex) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
    } else if (unsignedLink.new_device_id !== localDeviceId ||
      unsignedLink.new_public_key !== localPublicKeyHex) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    if (seenListSigners.has(localDeviceId)) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }

    const listPayloadBytes = trustHexToBytes(
      await invokeTrustEngine('device_list_signing_payload_wasm', unsignedListText),
    );
    const linkPayloadBytes = trustHexToBytes(
      await invokeTrustEngine('device_link_signing_payload_wasm', unsignedLinkText),
    );

    const trustDb = await getTrustDatabase();
    const currentRaw = await readTrustRecord(trustDb, key);
    if (currentRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
    const current = describeTrustRecord(currentRaw, key, server, accountId, subjectUserId);

    const signPayload = async (payloadBytes) => {
      let signed;
      try {
        signed = await subtle().sign('Ed25519', identityRaw.keyPair.privateKey, payloadBytes);
      } catch {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      const bytes = signed instanceof Uint8Array ? signed : new Uint8Array(signed);
      if (bytes.length !== 64) throw new DeviceIdentityError('invalid_trust_operation');
      return bytesToHex(bytes);
    };
    const localListSignature = await signPayload(listPayloadBytes);
    const localLinkSignature = await signPayload(linkPayloadBytes);

    const listSignatures = [
      ...peerListSignatures,
      { device_id: localDeviceId, signature: localListSignature },
    ].sort((left, right) => (
      left.device_id < right.device_id ? -1 : left.device_id > right.device_id ? 1 : 0
    ));
    const signedListJson = appendSignedJsonFields(
      unsignedListText,
      `"signatures":${JSON.stringify(listSignatures)}`,
    );
    const assembledListJson = validateTrustJsonText(
      await invokeTrustEngine('device_list_assemble_wasm', signedListJson),
    );
    const listWire = validateTrustWire(
      await invokeTrustEngine('encode_device_list_wasm', assembledListJson),
    );

    const oldLinkSignature = localLinkRole === 'old'
      ? localLinkSignature
      : peerLinkSignature;
    const newLinkSignature = localLinkRole === 'old'
      ? peerLinkSignature
      : localLinkSignature;
    const signedLinkJson = appendSignedJsonFields(
      unsignedLinkText,
      `"old_signature":${JSON.stringify(oldLinkSignature)},` +
        `"new_signature":${JSON.stringify(newLinkSignature)}`,
    );
    const assembledLinkJson = validateTrustJsonText(
      await invokeTrustEngine('device_link_assemble_wasm', signedLinkJson),
    );
    const linkWire = validateTrustWire(
      await invokeTrustEngine('encode_device_link_wasm', assembledLinkJson),
    );

    const outputState = validateTrustStateText(
      await invokeTrustEngine(
        'trust_accept_add_wasm',
        current.state_json,
        linkWire,
        listWire,
        parsedNow,
      ),
    );
    const outputIdentity = extractTrustStateIdentity(outputState);
    if (outputIdentity.userId !== subjectUserId ||
      BigInt(outputIdentity.version) !== BigInt(current.version) + 1n) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }

    const pending = {
      kind: 'pending',
      operation: 'add',
      base_version: current.version,
      version: outputIdentity.version,
      state_json: outputState,
      list_wire: listWire,
      link_wire: linkWire,
    };
    return withTrustWriteLock(factory, () => compareAndWriteTrustPublication(
      trustDb,
      key,
      (acceptedRaw, pendingRaw) => {
        if (acceptedRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
        const accepted = describeTrustRecord(acceptedRaw, key, server, accountId, subjectUserId);
        if (accepted.version !== current.version || accepted.state_json !== current.state_json) {
          throw new DeviceIdentityError('invalid_trust_operation');
        }
        if (pendingRaw !== undefined) {
          const existing = describePendingRecord(
            pendingRaw,
            key,
            server,
            accountId,
            subjectUserId,
          );
          if (!samePendingPublication(existing, pending)) {
            throw new DeviceIdentityError('invalid_trust_operation');
          }
          return { value: existing };
        }
        return {
          writePending: makePendingRecord(
            key,
            server,
            accountId,
            subjectUserId,
            pending,
          ),
          value: pending,
        };
      },
    ));
  };

  const trustCommitPublication = async (fields) => {
    const {
      server,
      accountId,
      subjectUserId,
      base_version: baseVersionInput,
      version: versionInput,
      list_wire: listWireInput,
      link_wire: linkWireInput,
    } = fields;
    const key = validateTrustTarget(server, accountId, subjectUserId);
    const baseVersion = validateTrustVersionText(baseVersionInput);
    const version = validateTrustVersionText(versionInput);
    const listWire = validateTrustWire(listWireInput);
    const linkWire = validateTrustWire(linkWireInput);
    if (BigInt(version) !== BigInt(baseVersion) + 1n) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const db = await getTrustDatabase();
    return withTrustWriteLock(factory, () => compareAndWriteTrustPublication(
      db,
      key,
      (acceptedRaw, pendingRaw) => {
        if (pendingRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
        const pending = describePendingRecord(
          pendingRaw,
          key,
          server,
          accountId,
          subjectUserId,
        );
        if (pending.base_version !== baseVersion || pending.version !== version ||
          pending.list_wire !== listWire || pending.link_wire !== linkWire) {
          throw new DeviceIdentityError('invalid_trust_operation');
        }
        if (acceptedRaw === undefined) throw new DeviceIdentityError('invalid_trust_operation');
        const accepted = describeTrustRecord(acceptedRaw, key, server, accountId, subjectUserId);
        if (accepted.version !== pending.base_version || accepted.version !== baseVersion) {
          throw new DeviceIdentityError('invalid_trust_operation');
        }
        return {
          writeAccepted: makeTrustRecord(
            key,
            server,
            accountId,
            subjectUserId,
            pending.state_json,
            pending.version,
          ),
          deletePending: true,
          value: {
            kind: 'accepted',
            state_json: pending.state_json,
            version: pending.version,
          },
        };
      },
    ));
  };

  // Read-only adapter: validate the caller KeyPackage wire against the
  // locally accepted trust state for one target user, using only that state.
  // A pending publication would mean the accepted snapshot is stale, so both
  // records are read from one readonly transaction and a missing accepted
  // record or any pending record rejects. The engine call is bounded by the
  // Worker's own clock, and the whole snapshot is re-read afterwards so a
  // concurrent trust change rejects instead of returning metadata for state
  // that already moved. Nothing here writes or fetches remotely.
  const readTrustNowSeconds = () => {
    let milliseconds;
    try {
      milliseconds = now();
    } catch {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    if (typeof milliseconds !== 'number' || !Number.isFinite(milliseconds) ||
      milliseconds < 0) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const seconds = BigInt(Math.floor(milliseconds / 1000));
    if (seconds > TRUST_U64_MAX) throw new DeviceIdentityError('invalid_trust_operation');
    return seconds;
  };

  const trustKeyPackageMetadata = async (fields) => {
    const {
      server,
      accountId,
      subjectUserId,
      deviceId,
      wire_hex: wireHexInput,
    } = fields;
    const key = validateTrustTarget(server, accountId, subjectUserId);
    assertCanonicalUuid(deviceId, 'invalid_input');
    const wireHex = validateKeyPackageWireHex(wireHexInput);
    const db = await getTrustDatabase();
    const initial = await readTrustPairRecord(db, key);
    if (initial.accepted === undefined || initial.pending !== undefined) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const accepted = describeTrustRecord(initial.accepted, key, server, accountId, subjectUserId);
    const nowSeconds = readTrustNowSeconds();
    const metadataText = await invokeTrustEngine(
      'key_package_metadata_wasm',
      accepted.state_json,
      subjectUserId,
      deviceId,
      wireHex,
      nowSeconds,
    );
    const metadata = parseKeyPackageMetadataJson(metadataText);
    if (metadata.user_id !== subjectUserId || metadata.device_id !== deviceId ||
      metadata.trust_version !== accepted.version) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const after = await readTrustPairRecord(db, key);
    if (after.accepted === undefined || after.pending !== undefined) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    const afterAccepted = describeTrustRecord(after.accepted, key, server, accountId, subjectUserId);
    if (afterAccepted.state_json !== accepted.state_json ||
      afterAccepted.version !== accepted.version) {
      throw new DeviceIdentityError('invalid_trust_operation');
    }
    return { metadata_json: metadataText };
  };

  const handle = async (message) => {
    const size = messageByteLength(message);
    const plain = isPlainObject(message);
    const rawType = plain && typeof message.type === 'string' ? message.type : null;
    const trustOperation = rawType !== null && Object.hasOwn(TRUST_OPERATIONS, rawType);
    const messageLimit = trustOperation ? TRUST_MESSAGE_MAX_BYTES : MAX_WORKER_MESSAGE_BYTES;
    if (size > messageLimit) {
      return replyError(plain ? message.id : null, 'message_too_large');
    }
    if (!plain) return replyError(null, 'invalid_request');
    if (!validId(message.id)) return replyError(null, 'invalid_request');
    const id = message.id;
    const operation = message.type;
    const isTrust = typeof operation === 'string' && Object.hasOwn(TRUST_OPERATIONS, operation);
    if (typeof operation !== 'string' ||
      (!Object.hasOwn(OPERATIONS, operation) && !isTrust)) {
      return replyError(id, 'invalid_request');
    }
    const allowed = new Set([
      'id',
      'type',
      ...(isTrust ? TRUST_OPERATIONS[operation] : OPERATIONS[operation]),
    ]);
    if (Object.keys(message).some((key) => !allowed.has(key))) {
      return replyError(id, 'invalid_request');
    }
    try {
      let result;
      switch (operation) {
        case 'probe':
          result = await probe();
          break;
        case 'inspectIdentity':
          result = await inspect(message.server, message.accountId);
          break;
        case 'ensureIdentity':
          result = await ensureIdentity(message.server, message.accountId);
          break;
        case 'sign':
          result = await signIdentity(message);
          break;
        case 'markRegistered':
          result = await markRegistered(message);
          break;
        case 'beginForget':
          result = await beginForget(message.server, message.accountId);
          break;
        case 'completeForget':
          result = await completeForget(message.server, message.accountId, message.deviceId);
          break;
        case 'trustPreview':
          result = await trustPreview(message);
          break;
        case 'trustInspect':
          result = await trustInspect(message.server, message.accountId, message.subjectUserId);
          break;
        case 'trustBootstrap':
          result = await trustBootstrap(message);
          break;
        case 'trustAcceptAdd':
          result = await trustAcceptAdd(message);
          break;
        case 'trustAcceptRevokeOrUpdate':
          result = await trustAcceptRevokeOrUpdate(message);
          break;
        case 'trustPreparePublication':
          result = await trustPreparePublication(message);
          break;
        case 'trustInspectPending':
          result = await trustInspectPending(
            message.server,
            message.accountId,
            message.subjectUserId,
          );
          break;
        case 'trustCommitPublication':
          result = await trustCommitPublication(message);
          break;
        case 'trustKeyPackageMetadata':
          result = await trustKeyPackageMetadata(message);
          break;
        default:
          return replyError(id, 'invalid_request');
      }
      return isTrust ? replyTrustResult(id, result) : replyResult(id, result);
    } catch (err) {
      if (isTrust) {
        return replyError(id, err instanceof DeviceIdentityError
          ? err.code
          : 'invalid_trust_operation');
      }
      return replyError(id, err instanceof DeviceIdentityError ? err.code : 'storage_error');
    }
  };
  return handle;
}

function hexToBytes(value) {
  const output = new Uint8Array(value.length / 2);
  for (let i = 0; i < output.length; i++) output[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return output;
}

const isWorkerScope = typeof self !== 'undefined' && typeof self.postMessage === 'function' &&
  typeof window === 'undefined';
if (isWorkerScope) {
  const handler = createDeviceIdentityWorkerHandler({
    indexedDB: self.indexedDB,
    crypto: self.crypto,
    randomUUID: typeof self.crypto?.randomUUID === 'function' ? () => self.crypto.randomUUID() : undefined,
    now: () => Date.now(),
  });
  self.onmessage = async (event) => {
    const reply = await handler(event.data);
    self.postMessage(reply);
  };
}
