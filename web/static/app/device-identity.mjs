// Browser device identity: one non-extractable Ed25519 key per server/account
// in this browser profile. The Worker owns key creation, signing and
// IndexedDB; this module owns API calls and the origin-wide Web Lock that
// serializes setup, retry, reconcile and forget across tabs.

import {
  DEVICE_ALGORITHM,
  DEVICE_ENROLLMENT_AUDIENCE,
  DEVICE_REQUEST_TIMEOUT_MS,
  MAX_WORKER_MESSAGE_BYTES,
  WORKER_REQUEST_TIMEOUT_MS,
  DeviceIdentityError,
  assertCanonicalUuid,
  base64ToBytes,
  isPlainObject,
  lockName,
  messageByteLength,
  validateServer,
} from './device-identity-core.mjs';
import {
  TRUST_MESSAGE_MAX_BYTES,
  TRUST_U64_MAX,
  extractTrustStateIdentity,
  parseKeyPackageMetadataJson,
  validateKeyPackageWireHex,
  validateTrustNow,
  validateTrustStateText,
  validateTrustVersionText,
  validateTrustWire,
} from './device-trust-core.mjs';

export { DeviceIdentityError };

const WORKER_CODES = new Set([
  'unsupported', 'message_too_large', 'invalid_request', 'storage_error', 'corrupt_storage',
  'missing_key', 'invalid_account', 'invalid_server', 'invalid_input', 'invalid_device_id',
  'invalid_public_key', 'invalid_challenge', 'invalid_encoding', 'key_mismatch',
  'key_operation_failed', 'device_mismatch', 'revocation_pending', 'internal',
  'invalid_trust_operation', 'trust_unavailable',
]);

const TRUST_WORKER_OPERATIONS = new Set([
  'trustPreview', 'trustInspect', 'trustBootstrap', 'trustAcceptAdd', 'trustAcceptRevokeOrUpdate',
  'trustPreparePublication', 'trustInspectPending', 'trustCommitPublication',
  'trustKeyPackageMetadata',
]);

const WORKER_OPERATIONS = new Set([
  'probe', 'inspectIdentity', 'ensureIdentity', 'sign', 'markRegistered', 'beginForget', 'completeForget',
  ...TRUST_WORKER_OPERATIONS,
]);

const defaultServer = (env) => {
  if (typeof env.location?.origin === 'string' && env.location.origin) return env.location.origin;
  if (typeof env.location?.protocol === 'string' && typeof env.location?.host === 'string') {
    return `${env.location.protocol}//${env.location.host}`;
  }
  return 'http://localhost';
};

const requireExactKeys = (value, keys) => {
  if (!isPlainObject(value)) throw new DeviceIdentityError('worker_protocol');
  const actual = Object.keys(value).sort().join('|');
  const expected = [...keys].sort().join('|');
  if (actual !== expected) throw new DeviceIdentityError('worker_protocol');
  return value;
};

const validatePublicSummary = (value) => {
  assertCanonicalUuid(value.deviceId, 'worker_protocol');
  base64ToBytes(value.publicKey, 32, 'worker_protocol');
  if (typeof value.fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(value.fingerprint)) {
    throw new DeviceIdentityError('worker_protocol');
  }
  return value;
};

const validateInspectResult = (value) => {
  if (!isPlainObject(value) || typeof value.kind !== 'string') {
    throw new DeviceIdentityError('worker_protocol');
  }
  if (value.kind === 'none') {
    return requireExactKeys(value, ['kind']);
  }
  if (value.kind === 'tombstone') {
    requireExactKeys(value, ['kind', 'state', 'deviceId', 'publicKey', 'fingerprint']);
    if (value.state !== 'revocation_pending') throw new DeviceIdentityError('worker_protocol');
    return validatePublicSummary(value);
  }
  if (value.kind === 'identity') {
    requireExactKeys(value, ['kind', 'state', 'deviceId', 'publicKey', 'fingerprint']);
    if (value.state !== 'local' && value.state !== 'registered') {
      throw new DeviceIdentityError('worker_protocol');
    }
    return validatePublicSummary(value);
  }
  throw new DeviceIdentityError('worker_protocol');
};

const validateEnsureResult = (value) => {
  requireExactKeys(value, ['kind', 'state', 'deviceId', 'publicKey', 'fingerprint', 'existed']);
  if (value.kind !== 'identity' || (value.state !== 'local' && value.state !== 'registered') ||
    typeof value.existed !== 'boolean') {
    throw new DeviceIdentityError('worker_protocol');
  }
  return validatePublicSummary(value);
};

const validateSignResult = (value) => {
  requireExactKeys(value, ['signature']);
  if (typeof value.signature !== 'string') throw new DeviceIdentityError('worker_protocol');
  base64ToBytes(value.signature, 64, 'worker_protocol');
  return value;
};

const validateMarkRegisteredResult = (value) => {
  requireExactKeys(value, ['kind', 'state', 'deviceId', 'publicKey', 'fingerprint']);
  if (value.kind !== 'identity' || value.state !== 'registered') {
    throw new DeviceIdentityError('worker_protocol');
  }
  return validatePublicSummary(value);
};

const validateForgetResult = (value) => {
  if (!isPlainObject(value) || typeof value.kind !== 'string') {
    throw new DeviceIdentityError('worker_protocol');
  }
  if (value.kind === 'none') return requireExactKeys(value, ['kind']);
  if (value.kind === 'tombstone') {
    requireExactKeys(value, ['kind', 'state', 'deviceId', 'publicKey', 'fingerprint']);
    if (value.state !== 'revocation_pending') throw new DeviceIdentityError('worker_protocol');
    return validatePublicSummary(value);
  }
  throw new DeviceIdentityError('worker_protocol');
};

const validateCompleteForgetResult = (value) => {
  requireExactKeys(value, ['kind']);
  if (value.kind !== 'none') throw new DeviceIdentityError('worker_protocol');
  return value;
};

const validateProbeResult = (value) => {
  requireExactKeys(value, ['ed25519']);
  if (value.ed25519 !== true) throw new DeviceIdentityError('unsupported');
  return value;
};

const validateTrustAcceptedResult = (subjectUserId) => (value) => {
  requireExactKeys(value, ['kind', 'state_json', 'version']);
  if (value.kind !== 'accepted' || typeof value.version !== 'string' ||
    !/^(?:0|[1-9][0-9]*)$/.test(value.version) || value.version === '0') {
    throw new DeviceIdentityError('worker_protocol');
  }
  let identity;
  try {
    validateTrustStateText(value.state_json);
    identity = extractTrustStateIdentity(value.state_json);
  } catch {
    throw new DeviceIdentityError('worker_protocol');
  }
  if (identity.userId !== subjectUserId || identity.version !== value.version) {
    throw new DeviceIdentityError('worker_protocol');
  }
  return {
    kind: 'accepted',
    state_json: value.state_json,
    version: value.version,
  };
};

const validateTrustInspectResult = (subjectUserId) => (value) => {
  if (!isPlainObject(value) || typeof value.kind !== 'string') {
    throw new DeviceIdentityError('worker_protocol');
  }
  if (value.kind === 'none') {
    requireExactKeys(value, ['kind']);
    return { kind: 'none' };
  }
  if (value.kind === 'accepted') return validateTrustAcceptedResult(subjectUserId)(value);
  throw new DeviceIdentityError('worker_protocol');
};

const validateTrustPreviewResult = (hasLink) => (value) => {
  requireExactKeys(value, ['list_json', 'link_json']);
  if (typeof value.list_json !== 'string') throw new DeviceIdentityError('worker_protocol');
  if (hasLink) {
    if (typeof value.link_json !== 'string') throw new DeviceIdentityError('worker_protocol');
  } else if (value.link_json !== null) {
    throw new DeviceIdentityError('worker_protocol');
  }
  return { list_json: value.list_json, link_json: value.link_json };
};

const validateTrustPendingResult = (subjectUserId) => (value) => {
  if (!isPlainObject(value) || typeof value.kind !== 'string') {
    throw new DeviceIdentityError('worker_protocol');
  }
  if (value.kind === 'none') {
    requireExactKeys(value, ['kind']);
    return { kind: 'none' };
  }
  requireExactKeys(value, [
    'kind', 'operation', 'base_version', 'version', 'state_json', 'list_wire', 'link_wire',
  ]);
  try {
    if (value.kind !== 'pending' || value.operation !== 'add') throw new Error('invalid pending');
    validateTrustVersionText(value.base_version);
    validateTrustVersionText(value.version);
    if (BigInt(value.version) !== BigInt(value.base_version) + 1n) throw new Error('invalid version');
    validateTrustStateText(value.state_json);
    validateTrustWire(value.list_wire);
    validateTrustWire(value.link_wire);
    const identity = extractTrustStateIdentity(value.state_json);
    if (identity.userId !== subjectUserId || identity.version !== value.version) {
      throw new Error('wrong pending identity');
    }
  } catch {
    throw new DeviceIdentityError('worker_protocol');
  }
  return {
    kind: 'pending',
    operation: 'add',
    base_version: value.base_version,
    version: value.version,
    state_json: value.state_json,
    list_wire: value.list_wire,
    link_wire: value.link_wire,
  };
};

const validateTrustKeyPackageMetadataResult = (subjectUserId, deviceId) => (value) => {
  requireExactKeys(value, ['metadata_json']);
  if (typeof value.metadata_json !== 'string') {
    throw new DeviceIdentityError('worker_protocol');
  }
  let metadata;
  try {
    metadata = parseKeyPackageMetadataJson(value.metadata_json);
  } catch {
    throw new DeviceIdentityError('worker_protocol');
  }
  if (metadata.user_id !== subjectUserId || metadata.device_id !== deviceId) {
    throw new DeviceIdentityError('worker_protocol');
  }
  return { metadata_json: value.metadata_json };
};

function normalizeApiError(err) {
  if (err instanceof DeviceIdentityError) return err;
  const code = typeof err?.code === 'string' && /^[a-z_]{1,64}$/.test(err.code)
    ? err.code
    : 'http_error';
  return new DeviceIdentityError(code, { status: err?.status });
}

function parseChallengeResponse(raw) {
  if (!isPlainObject(raw)) throw new DeviceIdentityError('invalid_response');
  const keys = Object.keys(raw);
  if (keys.some((key) => !['challenge', 'expires_at', 'audience'].includes(key)) ||
    typeof raw.challenge !== 'string' || typeof raw.expires_at !== 'string' ||
    typeof raw.audience !== 'string' || raw.audience !== DEVICE_ENROLLMENT_AUDIENCE) {
    throw new DeviceIdentityError('invalid_response');
  }
  base64ToBytes(raw.challenge, 32, 'invalid_response');
  if (!Number.isFinite(Date.parse(raw.expires_at)) || raw.expires_at.length > 64) {
    throw new DeviceIdentityError('invalid_response');
  }
  return { challenge: raw.challenge, audience: raw.audience };
}

function parseDeviceResponse(raw) {
  if (!isPlainObject(raw)) throw new DeviceIdentityError('invalid_response');
  const keys = Object.keys(raw);
  if (keys.some((key) => !['device_id', 'public_key', 'algorithm', 'enrolled_at', 'revoked_at'].includes(key))) {
    throw new DeviceIdentityError('invalid_response');
  }
  assertCanonicalUuid(raw.device_id, 'invalid_response');
  base64ToBytes(raw.public_key, 32, 'invalid_response');
  if (raw.algorithm !== DEVICE_ALGORITHM) throw new DeviceIdentityError('invalid_response');
  if (typeof raw.enrolled_at !== 'string' || raw.enrolled_at.length > 64 ||
    !Number.isFinite(Date.parse(raw.enrolled_at))) {
    throw new DeviceIdentityError('invalid_response');
  }
  let revoked = false;
  if (raw.revoked_at !== undefined && raw.revoked_at !== null) {
    if (typeof raw.revoked_at !== 'string' || raw.revoked_at.length > 64 ||
      !Number.isFinite(Date.parse(raw.revoked_at))) {
      throw new DeviceIdentityError('invalid_response');
    }
    revoked = true;
  }
  return {
    deviceId: raw.device_id,
    publicKey: raw.public_key,
    enrolledAt: raw.enrolled_at,
    revoked,
  };
}

function parseTrustResponseText(text) {
  let identity;
  try {
    identity = extractTrustStateIdentity(text);
  } catch {
    throw new DeviceIdentityError('invalid_response');
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new DeviceIdentityError('invalid_response');
  }
  if (!isPlainObject(raw) || raw.user_id !== identity.userId) {
    throw new DeviceIdentityError('invalid_response');
  }
  raw.version = BigInt(identity.version);
  return raw;
}

function parseTrustResponse(raw, subjectUserId) {
  if (!isPlainObject(raw)) throw new DeviceIdentityError('invalid_response');
  const allowed = new Set(['user_id', 'version', 'list_wire', 'link_wire', 'updated_at']);
  if (Object.keys(raw).some((key) => !allowed.has(key)) ||
    !Object.hasOwn(raw, 'user_id') || !Object.hasOwn(raw, 'version') ||
    !Object.hasOwn(raw, 'list_wire') || !Object.hasOwn(raw, 'updated_at')) {
    throw new DeviceIdentityError('invalid_response');
  }
  assertCanonicalUuid(raw.user_id, 'invalid_response');
  if (raw.user_id !== subjectUserId) throw new DeviceIdentityError('invalid_response');
  if (typeof raw.version === 'bigint') {
    if (raw.version <= 0n || raw.version > TRUST_U64_MAX) {
      throw new DeviceIdentityError('invalid_response');
    }
  } else if (typeof raw.version !== 'number' || !Number.isSafeInteger(raw.version) || raw.version <= 0) {
    throw new DeviceIdentityError('invalid_response');
  }
  if (typeof raw.updated_at !== 'string' || raw.updated_at.length === 0 ||
    raw.updated_at.length > 64 || !Number.isFinite(Date.parse(raw.updated_at))) {
    throw new DeviceIdentityError('invalid_response');
  }
  let listWire;
  let linkWire = null;
  try {
    listWire = validateTrustWire(raw.list_wire);
    if (Object.hasOwn(raw, 'link_wire')) linkWire = validateTrustWire(raw.link_wire);
  } catch {
    throw new DeviceIdentityError('invalid_response');
  }
  return {
    userId: raw.user_id,
    version: String(raw.version),
    listWire,
    linkWire,
    updatedAt: raw.updated_at,
  };
}

export class DeviceIdentity {
  #api;
  #session;
  #server;
  #WorkerCtor;
  #workerUrl;
  #locks;
  #indexedDB;
  #crypto;
  #requestTimeoutMs;
  #workerTimeoutMs;
  #timers;
  #worker = null;
  #pending = new Map();
  #requestId = 0;
  #probeOutcome = null;

  constructor(options = {}) {
    const env = globalThis.window ?? globalThis;
    this.#api = options.api;
    this.#session = options.session;
    this.#server = validateServer(options.server ?? defaultServer(env));
    this.#WorkerCtor = Object.hasOwn(options, 'WorkerCtor') ? options.WorkerCtor : env.Worker;
    this.#locks = Object.hasOwn(options, 'locks') ? options.locks : env.navigator?.locks;
    this.#indexedDB = Object.hasOwn(options, 'indexedDB') ? options.indexedDB : env.indexedDB;
    this.#crypto = Object.hasOwn(options, 'crypto') ? options.crypto : env.crypto;
    this.#workerUrl = options.workerUrl ??
      new URL('./device-identity-worker.mjs', import.meta.url);
    this.#requestTimeoutMs = options.requestTimeoutMs ?? DEVICE_REQUEST_TIMEOUT_MS;
    this.#workerTimeoutMs = options.workerTimeoutMs ?? WORKER_REQUEST_TIMEOUT_MS;
    this.#timers = options.timers ?? {
      setTimeout: (fn, ms) => setTimeout(fn, ms),
      clearTimeout: (id) => clearTimeout(id),
    };
  }

  #missingCapabilities() {
    const missing = [];
    if (typeof this.#WorkerCtor !== 'function') missing.push('Worker');
    if (!this.#indexedDB || typeof this.#indexedDB.open !== 'function') missing.push('IndexedDB');
    if (!this.#locks || typeof this.#locks.request !== 'function') missing.push('Web Locks');
    if (!this.#crypto || !this.#crypto.subtle || typeof this.#crypto.subtle.generateKey !== 'function') {
      missing.push('WebCrypto Ed25519');
    }
    return missing;
  }

  #unsupportedState(missing) {
    return {
      state: 'unsupported',
      supported: false,
      code: 'unsupported',
      missing,
      deviceId: null,
      publicKey: null,
      fingerprint: null,
    };
  }

  #captureSession() {
    const user = this.#session?.user;
    if (!user || typeof user.id !== 'string') throw new DeviceIdentityError('unauthenticated');
    const accountId = assertCanonicalUuid(user.id, 'invalid_account');
    const generation = this.#session.generation;
    return { accountId, generation };
  }

  #assertSession(captured) {
    if (this.#session?.generation !== captured.generation ||
      this.#session?.user?.id !== captured.accountId) {
      throw new DeviceIdentityError('unauthenticated');
    }
  }

  #ensureWorker() {
    if (this.#worker) return this.#worker;
    let worker;
    try {
      worker = new this.#WorkerCtor(this.#workerUrl, { type: 'module' });
    } catch {
      throw new DeviceIdentityError('worker_error');
    }
    if (!worker || typeof worker.postMessage !== 'function') {
      throw new DeviceIdentityError('worker_error');
    }
    worker.onmessage = (event) => this.#onWorkerMessage(event);
    worker.onerror = () => this.#failWorker('worker_error');
    worker.onmessageerror = () => this.#failWorker('worker_protocol');
    this.#worker = worker;
    return worker;
  }

  #failWorker(code) {
    const error = new DeviceIdentityError(code);
    const pending = [...this.#pending.values()];
    this.#pending.clear();
    for (const entry of pending) entry.reject(error);
    const worker = this.#worker;
    this.#worker = null;
    this.#probeOutcome = null;
    try {
      worker?.terminate?.();
    } catch {
      // A failed worker is already discarded.
    }
  }

  #onWorkerMessage(event) {
    let data;
    let size;
    try {
      data = event?.data;
      if (!isPlainObject(data) || !(typeof data.id === 'string' || Number.isSafeInteger(data.id))) {
        throw new Error('malformed worker reply');
      }
      size = messageByteLength(data);
    } catch {
      this.#failWorker('worker_protocol');
      return;
    }
    const pending = this.#pending.get(data.id);
    if (!pending) {
      if (size > MAX_WORKER_MESSAGE_BYTES || this.#pending.size > 0) {
        this.#failWorker('worker_protocol');
      }
      return;
    }
    if (size > pending.maxBytes) {
      this.#failWorker('worker_protocol');
      return;
    }
    this.#pending.delete(data.id);
    if (data.ok === true) {
      if (!Object.hasOwn(data, 'result') || Object.keys(data).some((key) => !['id', 'ok', 'result'].includes(key))) {
        pending.reject(new DeviceIdentityError('worker_protocol'));
        return;
      }
      pending.resolve(data.result);
      return;
    }
    if (data.ok === false && isPlainObject(data.error) && typeof data.error.code === 'string' &&
      WORKER_CODES.has(data.error.code) && Object.keys(data).every((key) => ['id', 'ok', 'error'].includes(key)) &&
      Object.keys(data.error).length === 1) {
      pending.reject(new DeviceIdentityError(data.error.code));
      return;
    }
    pending.reject(new DeviceIdentityError('worker_protocol'));
  }

  #workerCall(type, fields, validate) {
    let worker;
    try {
      worker = this.#ensureWorker();
    } catch (err) {
      return Promise.reject(err);
    }
    if (!WORKER_OPERATIONS.has(type)) {
      return Promise.reject(new DeviceIdentityError('worker_protocol'));
    }
    const id = `r${++this.#requestId}`;
    const message = { id, type, ...fields };
    const maxBytes = TRUST_WORKER_OPERATIONS.has(type)
      ? TRUST_MESSAGE_MAX_BYTES
      : MAX_WORKER_MESSAGE_BYTES;
    if (messageByteLength(message) > maxBytes) {
      return Promise.reject(new DeviceIdentityError('worker_message_too_large'));
    }
    return new Promise((resolve, reject) => {
      const timer = this.#timers.setTimeout(() => {
        if (!this.#pending.has(id)) return;
        this.#pending.delete(id);
        reject(new DeviceIdentityError('worker_timeout'));
        this.#failWorker('worker_timeout');
      }, this.#workerTimeoutMs);
      this.#pending.set(id, {
        maxBytes,
        resolve: (result) => {
          this.#timers.clearTimeout(timer);
          try {
            resolve(validate ? validate(result) : result);
          } catch (err) {
            reject(err instanceof DeviceIdentityError ? err : new DeviceIdentityError('worker_protocol'));
          }
        },
        reject: (err) => {
          this.#timers.clearTimeout(timer);
          reject(err);
        },
      });
      try {
        worker.postMessage(message);
      } catch {
        this.#timers.clearTimeout(timer);
        this.#pending.delete(id);
        reject(new DeviceIdentityError('worker_error'));
      }
    });
  }

  #probe() {
    if (this.#probeOutcome) return this.#probeOutcome;
    const outcome = this.#workerCall('probe', {}, validateProbeResult)
      .then(() => true)
      .catch((err) => {
        if (err.code !== 'unsupported') this.#probeOutcome = null;
        throw err;
      });
    this.#probeOutcome = outcome;
    return outcome;
  }

  async #withLock(captured, callback) {
    try {
      return await this.#locks.request(lockName(this.#server, captured.accountId), { mode: 'exclusive' }, async () => {
        this.#assertSession(captured);
        return callback();
      });
    } catch (err) {
      if (err instanceof DeviceIdentityError) throw err;
      throw new DeviceIdentityError('lock_unavailable');
    }
  }

  async #prepareOperation() {
    const missing = this.#missingCapabilities();
    if (missing.length) throw new DeviceIdentityError('unsupported');
    const captured = this.#captureSession();
    await this.#probe();
    return captured;
  }

  async #sessionApi(captured, method, path, options = {}) {
    this.#assertSession(captured);
    let result;
    try {
      const request = {};
      if (Object.hasOwn(options, 'body')) request.body = options.body;
      if (Object.hasOwn(options, 'parseResponse')) request.parseResponse = options.parseResponse;
      request.timeoutMs = this.#requestTimeoutMs;
      result = await this.#api.call(method, path, request);
    } catch (err) {
      this.#assertSession(captured);
      throw normalizeApiError(err);
    }
    this.#assertSession(captured);
    return result;
  }

  #resolveTrustSubject(captured, subjectUserId) {
    if (subjectUserId === undefined) return captured.accountId;
    return assertCanonicalUuid(subjectUserId, 'invalid_input');
  }

  #pendingMatchesRemote(remote, pending, subjectUserId) {
    return remote.userId === subjectUserId && remote.version === pending.version &&
      remote.listWire === pending.list_wire && remote.linkWire === pending.link_wire;
  }

  async #commitTrustPublication(captured, subject, pending) {
    const result = await this.#workerCall('trustCommitPublication', {
      server: this.#server,
      accountId: captured.accountId,
      subjectUserId: subject,
      base_version: pending.base_version,
      version: pending.version,
      list_wire: pending.list_wire,
      link_wire: pending.link_wire,
    }, validateTrustAcceptedResult(subject));
    this.#assertSession(captured);
    return result;
  }

  async #sendTrustPublication(captured, subject, pending) {
    const numericVersion = BigInt(pending.version);
    if (numericVersion > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new DeviceIdentityError('version_unsupported');
    }
    const body = {
      version: Number(numericVersion),
      list_wire: pending.list_wire,
      link_wire: pending.link_wire,
    };
    let raw;
    try {
      raw = await this.#sessionApi(captured, 'PUT', '/api/v1/devices/trust', {
        body,
        parseResponse: parseTrustResponseText,
      });
    } catch (error) {
      const retryable = error instanceof DeviceIdentityError &&
        ['network', 'timeout', 'unavailable', 'internal', 'http_error'].includes(error.code);
      if (!retryable) throw error;
      let remoteRaw;
      try {
        remoteRaw = await this.#sessionApi(
          captured,
          'GET',
          `/api/v1/users/${encodeURIComponent(subject)}/device-trust`,
          { parseResponse: parseTrustResponseText },
        );
        const remote = parseTrustResponse(remoteRaw, subject);
        if (!this.#pendingMatchesRemote(remote, pending, subject)) throw error;
      } catch (reconcileError) {
        if (reconcileError instanceof DeviceIdentityError && reconcileError.code === 'unauthenticated') {
          throw reconcileError;
        }
        throw error;
      }
      return this.#commitTrustPublication(captured, subject, pending);
    }
    const remote = parseTrustResponse(raw, subject);
    if (!this.#pendingMatchesRemote(remote, pending, subject)) {
      throw new DeviceIdentityError('invalid_response');
    }
    return this.#commitTrustPublication(captured, subject, pending);
  }

  #summaryState(summary) {
    return {
      state: summary.state,
      supported: true,
      code: null,
      deviceId: summary.deviceId,
      publicKey: summary.publicKey,
      fingerprint: summary.fingerprint,
    };
  }

  #pendingState(summary) {
    return {
      state: 'error',
      supported: true,
      code: 'revocation_pending',
      revocationPending: true,
      deviceId: summary.deviceId,
      publicKey: summary.publicKey,
      fingerprint: summary.fingerprint,
    };
  }

  #noneState() {
    return {
      state: 'none',
      supported: true,
      code: null,
      deviceId: null,
      publicKey: null,
      fingerprint: null,
    };
  }

  async #getDevice(identity, captured) {
    let raw;
    try {
      raw = await this.#sessionApi(captured, 'GET', `/api/v1/devices/${encodeURIComponent(identity.deviceId)}`);
    } catch (err) {
      if (err.code === 'not_found') return { status: 'missing' };
      throw err;
    }
    const parsed = parseDeviceResponse(raw);
    if (parsed.deviceId !== identity.deviceId) throw new DeviceIdentityError('invalid_response');
    if (parsed.publicKey !== identity.publicKey) throw new DeviceIdentityError('key_conflict');
    if (parsed.revoked) throw new DeviceIdentityError('remote_revoked');
    return { status: 'active', enrolledAt: parsed.enrolledAt };
  }

  async #markRegistered(identity, captured, enrolledAt) {
    this.#assertSession(captured);
    const result = await this.#workerCall('markRegistered', {
      server: this.#server,
      accountId: captured.accountId,
      deviceId: identity.deviceId,
      publicKey: identity.publicKey,
      enrolledAt,
    }, validateMarkRegisteredResult);
    return this.#summaryState(result);
  }

  async #reconcileAfterComplete(identity, captured, originalError) {
    const result = await this.#getDevice(identity, captured);
    if (result.status === 'active') return this.#markRegistered(identity, captured, result.enrolledAt);
    throw originalError;
  }

  async #setupLocked(captured) {
    const ensured = await this.#workerCall('ensureIdentity', {
      server: this.#server,
      accountId: captured.accountId,
    }, validateEnsureResult);
    const identity = {
      deviceId: ensured.deviceId,
      publicKey: ensured.publicKey,
      fingerprint: ensured.fingerprint,
    };
    if (ensured.existed) {
      if (ensured.state === 'registered') {
        const remote = await this.#getDevice(identity, captured);
        if (remote.status === 'missing') throw new DeviceIdentityError('remote_missing');
        return this.#markRegistered(identity, captured, remote.enrolledAt);
      }
      const remote = await this.#getDevice(identity, captured);
      if (remote.status === 'active') return this.#markRegistered(identity, captured, remote.enrolledAt);
    }

    const challengeResponse = await this.#sessionApi(captured, 'POST', '/api/v1/devices/enrollment/challenge', {
      body: { device_id: identity.deviceId, public_key: identity.publicKey },
    });
    const challenge = parseChallengeResponse(challengeResponse);
    const signed = await this.#workerCall('sign', {
      server: this.#server,
      accountId: captured.accountId,
      deviceId: identity.deviceId,
      userId: captured.accountId,
      audience: challenge.audience,
      challenge: challenge.challenge,
      publicKey: identity.publicKey,
    }, validateSignResult);
    this.#assertSession(captured);
    let completeResponse;
    try {
      completeResponse = await this.#sessionApi(captured, 'POST', '/api/v1/devices/enrollment/complete', {
        body: {
          device_id: identity.deviceId,
          public_key: identity.publicKey,
          challenge: challenge.challenge,
          signature: signed.signature,
        },
      });
    } catch (err) {
      if (err instanceof DeviceIdentityError && err.code === 'already_exists') {
        throw new DeviceIdentityError('key_conflict');
      }
      if (err instanceof DeviceIdentityError &&
        ['network', 'timeout', 'unavailable', 'internal', 'http_error', 'failed_precondition'].includes(err.code)) {
        return this.#reconcileAfterComplete(identity, captured, err);
      }
      throw err;
    }
    const parsed = parseDeviceResponse(completeResponse);
    if (parsed.deviceId !== identity.deviceId || parsed.publicKey !== identity.publicKey) {
      throw new DeviceIdentityError('invalid_response');
    }
    if (parsed.revoked) throw new DeviceIdentityError('remote_revoked');
    return this.#markRegistered(identity, captured, parsed.enrolledAt);
  }

  async setup() {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => this.#setupLocked(captured));
  }

  retry() {
    return this.setup();
  }

  async reconcile() {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const inspected = await this.#workerCall('inspectIdentity', {
        server: this.#server,
        accountId: captured.accountId,
      }, validateInspectResult);
      if (inspected.kind === 'none') return this.#noneState();
      if (inspected.kind === 'tombstone') return this.#pendingState(inspected);
      const identity = {
        deviceId: inspected.deviceId,
        publicKey: inspected.publicKey,
        fingerprint: inspected.fingerprint,
      };
      const remote = await this.#getDevice(identity, captured);
      if (remote.status === 'missing') {
        if (inspected.state === 'registered') throw new DeviceIdentityError('remote_missing');
        return this.#summaryState(inspected);
      }
      return this.#markRegistered(identity, captured, remote.enrolledAt);
    });
  }

  async forget() {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const local = await this.#workerCall('beginForget', {
        server: this.#server,
        accountId: captured.accountId,
      }, validateForgetResult);
      if (local.kind === 'none') {
        return { ...this.#noneState(), forgotten: true };
      }
      try {
        await this.#sessionApi(captured, 'DELETE', `/api/v1/devices/${encodeURIComponent(local.deviceId)}`);
      } catch (err) {
        if (!(err instanceof DeviceIdentityError && err.code === 'not_found')) {
          throw new DeviceIdentityError('revocation_pending');
        }
      }
      try {
        await this.#workerCall('completeForget', {
          server: this.#server,
          accountId: captured.accountId,
          deviceId: local.deviceId,
        }, validateCompleteForgetResult);
      } catch {
        throw new DeviceIdentityError('revocation_pending');
      }
      return {
        ...this.#noneState(),
        forgotten: true,
        deviceId: local.deviceId,
        publicKey: local.publicKey,
        fingerprint: local.fingerprint,
      };
    });
  }

  async trustStatus(subjectUserId) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const result = await this.#workerCall('trustInspect', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
      }, validateTrustInspectResult(subject));
      this.#assertSession(captured);
      return result;
    });
  }

  async trustKeyPackageMetadata(subjectUserId, deviceId, wireHex) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const device = assertCanonicalUuid(deviceId, 'invalid_input');
      const wire = validateKeyPackageWireHex(wireHex);
      const result = await this.#workerCall('trustKeyPackageMetadata', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
        deviceId: device,
        wire_hex: wire,
      }, validateTrustKeyPackageMetadataResult(subject, device));
      this.#assertSession(captured);
      return result;
    });
  }

  async trustPreview(subjectUserId) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const raw = await this.#sessionApi(
        captured,
        'GET',
        `/api/v1/users/${encodeURIComponent(subject)}/device-trust`,
        { parseResponse: parseTrustResponseText },
      );
      const parsed = parseTrustResponse(raw, subject);
      const hasLink = parsed.linkWire !== null;
      const fields = {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
        list_wire: parsed.listWire,
      };
      if (hasLink) fields.link_wire = parsed.linkWire;
      const decoded = await this.#workerCall(
        'trustPreview',
        fields,
        validateTrustPreviewResult(hasLink),
      );
      this.#assertSession(captured);
      return {
        userId: parsed.userId,
        subjectUserId: subject,
        version: parsed.version,
        listWire: parsed.listWire,
        linkWire: parsed.linkWire,
        updatedAt: parsed.updatedAt,
        listJson: decoded.list_json,
        linkJson: decoded.link_json,
      };
    });
  }

  async trustBootstrap(subjectUserId, stateJson, now) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const stateText = validateTrustStateText(stateJson);
      validateTrustNow(now);
      const result = await this.#workerCall('trustBootstrap', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
        state_json: stateText,
        now,
      }, validateTrustAcceptedResult(subject));
      this.#assertSession(captured);
      return result;
    });
  }

  async trustAcceptAdd(subjectUserId, listWire, linkWire, now) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const list = validateTrustWire(listWire);
      const link = validateTrustWire(linkWire);
      validateTrustNow(now);
      const result = await this.#workerCall('trustAcceptAdd', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
        link_wire: link,
        list_wire: list,
        now,
      }, validateTrustAcceptedResult(subject));
      this.#assertSession(captured);
      return result;
    });
  }

  async trustAcceptRevokeOrUpdate(subjectUserId, listWire, now) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const list = validateTrustWire(listWire);
      validateTrustNow(now);
      const result = await this.#workerCall('trustAcceptRevokeOrUpdate', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
        list_wire: list,
        now,
      }, validateTrustAcceptedResult(subject));
      this.#assertSession(captured);
      return result;
    });
  }

  async trustPendingStatus(subjectUserId) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const result = await this.#workerCall('trustInspectPending', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
      }, validateTrustPendingResult(subject));
      this.#assertSession(captured);
      return result;
    });
  }

  async trustPublish(subjectUserId, publication) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const existing = await this.#workerCall('trustInspectPending', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
      }, validateTrustPendingResult(subject));
      if (existing.kind !== 'none' || !isPlainObject(publication)) {
        throw new DeviceIdentityError('invalid_trust_operation');
      }
      const pending = await this.#workerCall('trustPreparePublication', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
        operation: publication.operation,
        unsigned_list_json: publication.unsignedListJson,
        peer_list_signatures: publication.peerListSignatures,
        unsigned_link_json: publication.unsignedLinkJson,
        peer_link_signatures: publication.peerLinkSignatures,
        local_link_role: publication.localLinkRole,
        now: publication.now,
      }, validateTrustPendingResult(subject));
      this.#assertSession(captured);
      return this.#sendTrustPublication(captured, subject, pending);
    });
  }

  async trustRetryPublication(subjectUserId) {
    const captured = await this.#prepareOperation();
    return this.#withLock(captured, async () => {
      const subject = this.#resolveTrustSubject(captured, subjectUserId);
      const pending = await this.#workerCall('trustInspectPending', {
        server: this.#server,
        accountId: captured.accountId,
        subjectUserId: subject,
      }, validateTrustPendingResult(subject));
      if (pending.kind === 'none') throw new DeviceIdentityError('invalid_trust_operation');
      this.#assertSession(captured);
      return this.#sendTrustPublication(captured, subject, pending);
    });
  }

  async status() {
    const missing = this.#missingCapabilities();
    if (missing.length) return this.#unsupportedState(missing);
    let captured;
    try {
      captured = this.#captureSession();
      await this.#probe();
    } catch (err) {
      if (err instanceof DeviceIdentityError && err.code === 'unsupported') {
        return this.#unsupportedState(['WebCrypto Ed25519']);
      }
      return {
        state: 'error',
        supported: true,
        code: err instanceof DeviceIdentityError ? err.code : 'worker_error',
        deviceId: null,
        publicKey: null,
        fingerprint: null,
      };
    }
    try {
      return await this.#withLock(captured, async () => {
        const inspected = await this.#workerCall('inspectIdentity', {
          server: this.#server,
          accountId: captured.accountId,
        }, validateInspectResult);
        if (inspected.kind === 'none') return this.#noneState();
        if (inspected.kind === 'tombstone') return this.#pendingState(inspected);
        return this.#summaryState(inspected);
      });
    } catch (err) {
      if (err instanceof DeviceIdentityError && err.code === 'unsupported') {
        return this.#unsupportedState(['WebCrypto Ed25519']);
      }
      return {
        state: 'error',
        supported: true,
        code: err instanceof DeviceIdentityError ? err.code : 'worker_error',
        deviceId: null,
        publicKey: null,
        fingerprint: null,
      };
    }
  }

  destroy() {
    const worker = this.#worker;
    this.#worker = null;
    this.#probeOutcome = null;
    const error = new DeviceIdentityError('worker_error');
    for (const pending of this.#pending.values()) pending.reject(error);
    this.#pending.clear();
    try {
      worker?.terminate?.();
    } catch {
      // Already disconnected.
    }
  }
}
