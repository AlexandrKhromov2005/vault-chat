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

const validId = (value) => (typeof value === 'string' && value.length > 0 && value.length <= 64) ||
  (Number.isSafeInteger(value) && value >= 0);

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

  const handle = async (message) => {
    if (messageByteLength(message) > MAX_WORKER_MESSAGE_BYTES) {
      return replyError(isPlainObject(message) ? message.id : null, 'message_too_large');
    }
    if (!isPlainObject(message)) return replyError(null, 'invalid_request');
    if (!validId(message.id)) return replyError(null, 'invalid_request');
    const id = message.id;
    const operation = message.type;
    if (typeof operation !== 'string' || !Object.hasOwn(OPERATIONS, operation)) {
      return replyError(id, 'invalid_request');
    }
    const allowed = new Set(['id', 'type', ...OPERATIONS[operation]]);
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
        default:
          return replyError(id, 'invalid_request');
      }
      return replyResult(id, result);
    } catch (err) {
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
