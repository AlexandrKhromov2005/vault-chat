import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomUUID, verify as verifySignature } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { AccountSecurity } from '../static/app/account-security.mjs';
import { DeviceIdentity, DeviceIdentityError } from '../static/app/device-identity.mjs';
import {
  DEVICE_ENROLLMENT_AUDIENCE,
  MAX_WORKER_MESSAGE_BYTES,
  base64ToBytes,
  encodeCanonicalDeviceEnrollmentStatement,
  lockName,
} from '../static/app/device-identity-core.mjs';
import { createDeviceIdentityWorkerHandler } from '../static/app/device-identity-worker.mjs';
import { ApiError } from '../static/app/http.mjs';
import { loadPage } from './minidom.mjs';
import { click, scriptedApi } from './ui.mjs';
import {
  FakeIndexedDB,
  FakeLocks,
  fakeDeviceApi,
  makeTestCrypto,
  makeWorkerHarness,
} from './device-fakes.mjs';

const SERVER = 'https://vault.example';
const ACCOUNT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const OTHER_ACCOUNT = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const ACCOUNT_DEVICE_ID = '33333333-3333-4333-8333-333333333333';
const OTHER_DEVICE_ID = '44444444-4444-4444-8444-444444444444';
const TEST_NOW = Date.parse('2026-12-18T12:00:00Z');

const wait = () => new Promise((resolve) => setTimeout(resolve, 0));

async function until(condition, message = 'condition') {
  const deadline = Date.now() + 2000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${message}`);
    await wait();
  }
}

function testSession(accountId = ACCOUNT) {
  return { generation: 1, user: { id: accountId, username: 'alice' } };
}

function localStatement({ audience, userId, deviceId, challenge, publicKey }) {
  const field = (bytes) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length, 0);
    return Buffer.concat([length, bytes]);
  };
  return Buffer.concat([
    Buffer.from('vault-device-enroll-v1', 'ascii'),
    field(Buffer.from(audience, 'utf8')),
    field(Buffer.from(userId, 'ascii')),
    field(Buffer.from(deviceId, 'ascii')),
    field(Buffer.from('ed25519', 'ascii')),
    field(Buffer.from(challenge)),
    field(Buffer.from(publicKey)),
  ]);
}

function publicKeyObject(raw) {
  return createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(raw)]),
    format: 'der',
    type: 'spki',
  });
}

function makeDeviceServer(options = {}) {
  const server = {
    userId: options.userId ?? ACCOUNT,
    enrolled: null,
    revoked: null,
    challengeCount: 0,
    completeCount: 0,
    getCount: 0,
    deleteCount: 0,
    lastChallenge: null,
    onChallenge: null,
    onComplete: null,
    onGet: null,
    onDelete: null,
  };
  server.api = fakeDeviceApi(async (call) => {
    const { method, path, body } = call;
    if (method === 'POST' && path === '/api/v1/devices/enrollment/challenge') {
      server.challengeCount++;
      if (server.onChallenge) {
        const result = await server.onChallenge(server, body, call);
        if (result !== undefined) return result;
      }
      const challenge = Buffer.alloc(32, 0x50 + server.challengeCount);
      server.lastChallenge = challenge;
      return {
        challenge: challenge.toString('base64'),
        expires_at: '2099-01-01T00:00:00Z',
        audience: DEVICE_ENROLLMENT_AUDIENCE,
      };
    }
    if (method === 'POST' && path === '/api/v1/devices/enrollment/complete') {
      server.completeCount++;
      const publicKey = Buffer.from(body.public_key, 'base64');
      const challenge = Buffer.from(body.challenge, 'base64');
      const signature = Buffer.from(body.signature, 'base64');
      const statement = localStatement({
        audience: DEVICE_ENROLLMENT_AUDIENCE,
        userId: server.userId,
        deviceId: body.device_id,
        challenge,
        publicKey,
      });
      if (!verifySignature(null, statement, publicKeyObject(publicKey), signature)) {
        throw new ApiError(409, 'failed_precondition', 'invalid proof');
      }
      const record = {
        device_id: body.device_id,
        public_key: body.public_key,
        algorithm: 'ed25519',
        enrolled_at: '2026-12-18T12:00:00Z',
      };
      if (server.onComplete) {
        const result = await server.onComplete(server, body, call, record);
        if (result !== undefined) return result;
      }
      server.enrolled = { ...record };
      return record;
    }
    if (method === 'GET' && path.startsWith('/api/v1/devices/')) {
      server.getCount++;
      const deviceId = decodeURIComponent(path.slice('/api/v1/devices/'.length));
      if (server.onGet) {
        const result = await server.onGet(server, deviceId, call);
        if (result !== undefined) return result;
      }
      if (!server.enrolled || server.enrolled.device_id !== deviceId) {
        throw new ApiError(404, 'not_found', 'device not found');
      }
      return { ...server.enrolled };
    }
    if (method === 'DELETE' && path.startsWith('/api/v1/devices/')) {
      server.deleteCount++;
      const deviceId = decodeURIComponent(path.slice('/api/v1/devices/'.length));
      if (server.onDelete) {
        const result = await server.onDelete(server, deviceId, call);
        if (result !== undefined) return result;
      }
      if (!server.enrolled || server.enrolled.device_id !== deviceId) {
        throw new ApiError(404, 'not_found', 'device not found');
      }
      server.revoked = server.enrolled;
      server.enrolled = null;
      return null;
    }
    throw new Error(`unexpected API ${method} ${path}`);
  });
  return server;
}

function makeContext({
  idb = new FakeIndexedDB(),
  locks = new FakeLocks(),
  cryptoBundle = makeTestCrypto(),
  server = makeDeviceServer(),
  session = testSession(),
  workerOptions = {},
  identityOptions = {},
} = {}) {
  const harness = makeWorkerHarness({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    now: () => TEST_NOW,
    ...workerOptions,
  });
  const make = (overrides = {}) => new DeviceIdentity({
    api: server.api,
    session,
    server: SERVER,
    WorkerCtor: harness.Worker,
    workerUrl: 'https://vault.example/app/device-identity-worker.mjs',
    locks,
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    requestTimeoutMs: 5000,
    ...identityOptions,
    ...overrides,
  });
  return {
    idb,
    locks,
    cryptoBundle,
    server,
    session,
    harness,
    identity: make(),
    newIdentity: make,
  };
}

const hasPrivateMaterial = (value, path = '') => {
  if (value === null || typeof value !== 'object') return false;
  if (value.type === 'private') return true;
  if (value instanceof Uint8Array) return false;
  for (const [key, item] of Object.entries(value)) {
    if (/^(privateKey|keyPair|seed|refreshToken|refresh_token|access_token|authorization)$/i.test(key)) return true;
    if (hasPrivateMaterial(item, `${path}.${key}`)) return true;
  }
  return false;
};

test('canonical statement matches independent fixed expected bytes and rejects malformed inputs', () => {
  const challenge = new Uint8Array(32).fill(0x11);
  const publicKey = Uint8Array.from({ length: 32 }, (_, index) => index);
  const first = encodeCanonicalDeviceEnrollmentStatement({
    audience: 'vault-chat-auth',
    userId: ACCOUNT,
    deviceId: ACCOUNT_DEVICE_ID,
    challenge,
    publicKey,
  });
  assert.equal(first.length, 204);
  assert.equal(
    Buffer.from(first).toString('hex'),
    '7661756c742d6465766963652d656e726f6c6c2d7631' +
    '0000000f7661756c742d636861742d61757468' +
    '0000002461616161616161612d616161612d346161612d386161612d616161616161616161616161' +
    '0000002433333333333333332d333333332d343333332d383333332d333333333333333333333333' +
    '0000000765643235353139' +
    '000000201111111111111111111111111111111111111111111111111111111111111111' +
    '00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  );

  const second = encodeCanonicalDeviceEnrollmentStatement({
    audience: 'other-audience',
    userId: OTHER_ACCOUNT,
    deviceId: OTHER_DEVICE_ID,
    challenge: new Uint8Array(32).fill(0x22),
    publicKey: new Uint8Array(32).fill(0x33),
  });
  assert.equal(second.length, 203);
  assert.equal(
    Buffer.from(second).toString('hex'),
    '7661756c742d6465766963652d656e726f6c6c2d7631' +
    '0000000e6f746865722d61756469656e6365' +
    '0000002462626262626262622d626262622d346262622d386262622d626262626262626262626262' +
    '0000002434343434343434342d343434342d343434342d383434342d343434343434343434343434' +
    '0000000765643235353139' +
    '000000202222222222222222222222222222222222222222222222222222222222222222' +
    '000000203333333333333333333333333333333333333333333333333333333333333333',
  );

  for (const bad of [
    { audience: '', userId: ACCOUNT, deviceId: ACCOUNT_DEVICE_ID, challenge, publicKey },
    { audience: 'a'.repeat(513), userId: ACCOUNT, deviceId: ACCOUNT_DEVICE_ID, challenge, publicKey },
    { audience: '\ud800', userId: ACCOUNT, deviceId: ACCOUNT_DEVICE_ID, challenge, publicKey },
    { audience: 'vault-chat-auth', userId: ACCOUNT.toUpperCase(), deviceId: ACCOUNT_DEVICE_ID, challenge, publicKey },
    { audience: 'vault-chat-auth', userId: '00000000-0000-0000-0000-000000000000', deviceId: ACCOUNT_DEVICE_ID, challenge, publicKey },
    { audience: 'vault-chat-auth', userId: ACCOUNT, deviceId: 'not-a-uuid', challenge, publicKey },
    { audience: 'vault-chat-auth', userId: ACCOUNT, deviceId: ACCOUNT_DEVICE_ID, challenge: challenge.slice(1), publicKey },
    { audience: 'vault-chat-auth', userId: ACCOUNT, deviceId: ACCOUNT_DEVICE_ID, challenge, publicKey: publicKey.slice(1) },
  ]) {
    assert.throws(() => encodeCanonicalDeviceEnrollmentStatement(bad), (err) => err instanceof DeviceIdentityError);
  }
});

test('Content-Security-Policy allows same-origin workers and WebAssembly without broad unsafe-eval', () => {
  const source = readFileSync(new URL('../../internal/gateway/handler/web.go', import.meta.url), 'utf8');
  assert.match(source, /script-src[^;]*'self'[^;]*'wasm-unsafe-eval'/);
  assert.match(source, /worker-src 'self'/);
  assert.doesNotMatch(source, /(?:^|[^-\w])['"]?unsafe-eval['"]?(?=$|[\s;])/m);
  assert.doesNotMatch(source, /script-src[^;]*\*/);
  assert.doesNotMatch(source, /worker-src[^;]*\*/);
});

test('setup stores one non-extractable key, registers its public identity and exposes only its fingerprint', async () => {
  const ctx = makeContext();
  const state = await ctx.identity.setup();
  assert.equal(state.state, 'registered');
  assert.match(state.deviceId, /^[0-9a-f-]{36}$/);
  assert.equal(base64ToBytes(state.publicKey).length, 32);
  const record = ctx.idb.records().get(`v1|${encodeURIComponent(SERVER)}|${ACCOUNT}`) ?? [...ctx.idb.records().values()][0];
  assert.ok(record);
  const publicKey = base64ToBytes(record.publicKey);
  const fingerprint = createHash('sha256').update(publicKey).digest('hex');
  assert.equal(state.fingerprint, fingerprint);
  assert.equal(record.fingerprint, fingerprint);
  assert.equal(record.keyPair.privateKey.type, 'private');
  assert.equal(record.keyPair.privateKey.extractable, false);
  assert.equal(record.keyPair.publicKey.type, 'public');
  const metadata = { ...record };
  delete metadata.keyPair;
  const metadataText = JSON.stringify(metadata);
  assert.doesNotMatch(metadataText, /private|seed|token|authorization/i);
  assert.equal(hasPrivateMaterial(metadata), false);
  assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'exportKey').every((call) => call.format === 'raw' && call.type === 'public'), true);
  assert.equal(ctx.cryptoBundle.calls.some((call) => call.op === 'exportKey' && call.type === 'private'), false);
  assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey')[0].extractable, false);
  assert.ok(ctx.harness.messages.every((message) => JSON.stringify(message).length <= MAX_WORKER_MESSAGE_BYTES));
  assert.ok(ctx.harness.replies.every((message) => JSON.stringify(message).length <= MAX_WORKER_MESSAGE_BYTES));
  assert.equal(hasPrivateMaterial(ctx.harness.messages), false);
  assert.equal(hasPrivateMaterial(ctx.harness.replies), false);
  for (const message of ctx.harness.messages) {
    assert.equal(JSON.stringify(message).includes('abc-token'), false);
  }
  assert.equal(ctx.locks.calls.length, 1);
  assert.deepEqual(ctx.locks.calls[0], { name: lockName(SERVER, ACCOUNT), mode: 'exclusive' });
  assert.ok(ctx.server.api.calls.every((call) => Number.isFinite(call.timeoutMs) && call.timeoutMs > 0));
  assert.equal(ctx.server.api.calls.some((call) => JSON.stringify(call).includes('ABC_TOKEN') || JSON.stringify(call).includes('abc-token')), false);
  assert.equal(ctx.server.enrolled.public_key, state.publicKey);
  assert.equal(ctx.server.enrolled.algorithm, 'ed25519');
});

test('two tabs serialize setup on the origin-wide server/account lock and share one key', async () => {
  let challengeRelease;
  const challengeGate = new Promise((resolve) => { challengeRelease = resolve; });
  const ctx = makeContext();
  ctx.server.onChallenge = async (server, body, call) => {
    if (server.challengeCount === 1) await challengeGate;
    return undefined;
  };
  const second = ctx.newIdentity();
  const first = ctx.identity.setup();
  const secondResult = second.setup();
  await until(() => ctx.server.api.calls.length === 1, 'first challenge request');
  await wait();
  assert.equal(ctx.server.challengeCount, 1, 'the second tab must wait for the same lock');
  assert.equal(ctx.locks.calls.length, 2);
  assert.equal(ctx.locks.calls[0].name, ctx.locks.calls[1].name);
  assert.equal(ctx.locks.maxActive, 1);
  challengeRelease();
  const [a, b] = await Promise.all([first, secondResult]);
  assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  assert.equal(ctx.server.challengeCount, 1, 'the second tab reconciles the already registered identity');
  assert.equal(ctx.server.completeCount, 1);
  assert.equal(a.state, 'registered');
  assert.equal(b.state, 'registered');
  assert.equal(a.deviceId, b.deviceId);
  assert.equal(a.publicKey, b.publicKey);
  assert.equal(b.fingerprint, a.fingerprint);
  assert.equal(ctx.locks.maxActive, 1);
});

test('setup retry reuses the same local key and device ID after challenge and complete network failures', async () => {
  for (const failurePoint of ['challenge', 'complete']) {
    const ctx = makeContext();
    if (failurePoint === 'challenge') {
      ctx.server.onChallenge = () => {
        throw new ApiError(0, 'network', 'offline');
      };
    } else {
      ctx.server.onComplete = () => {
        throw new ApiError(0, 'network', 'offline');
      };
    }
    await assert.rejects(ctx.identity.setup(), (err) => err instanceof DeviceIdentityError && err.code === 'network');
    const firstRecord = [...ctx.idb.records().values()][0];
    assert.ok(firstRecord);
    assert.equal(firstRecord.state, 'local');
    const firstKey = firstRecord.keyPair.privateKey;
    const firstPublic = firstRecord.publicKey;
    assert.equal(ctx.server.challengeCount, 1);
    const challengeCallsAfterFailure = ctx.server.challengeCount;

    ctx.server.onChallenge = null;
    ctx.server.onComplete = null;
    // A failed complete may or may not have enrolled on the server. If it
    // enrolled, GetDevice now reconciles it before a fresh challenge is issued.
    const retry = await ctx.identity.retry();
    assert.equal(retry.state, 'registered');
    const finalRecord = [...ctx.idb.records().values()][0];
    assert.equal(finalRecord.publicKey, firstPublic);
    assert.equal(finalRecord.deviceId, firstRecord.deviceId);
    assert.equal(finalRecord.keyPair.privateKey, firstKey);
    assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
    assert.equal(ctx.server.challengeCount, challengeCallsAfterFailure + 1, 'retry uses a fresh challenge');
    assert.notDeepEqual(ctx.server.lastChallenge, null);
  }
});

test('lost completion response reconciles through GetDevice and never creates another key', async () => {
  const ctx = makeContext();
  ctx.server.onComplete = (server, body, call, record) => {
    server.enrolled = { ...record };
    throw new ApiError(0, 'network', 'response lost after commit');
  };
  const state = await ctx.identity.setup();
  assert.equal(state.state, 'registered');
  assert.equal(ctx.server.challengeCount, 1);
  assert.equal(ctx.server.completeCount, 1);
  assert.equal(ctx.server.getCount, 1);
  assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  assert.equal([...ctx.idb.records().values()][0].state, 'registered');

  // If even the reconciliation lookup fails, a later retry must reconcile
  // without creating a second key or another challenge.
  const ctx2 = makeContext();
  ctx2.server.onComplete = (server, body, call, record) => {
    server.enrolled = { ...record };
    throw new ApiError(0, 'timeout', 'response timeout');
  };
  ctx2.server.onGet = (server) => {
    if (server.getCount === 1) throw new ApiError(0, 'network', 'lookup offline');
    return undefined;
  };
  await assert.rejects(ctx2.identity.setup(), (err) => err instanceof DeviceIdentityError && ['network', 'timeout'].includes(err.code));
  const localRecord = [...ctx2.idb.records().values()][0];
  assert.equal(localRecord.state, 'local');
  ctx2.server.onGet = null;
  const recovered = await ctx2.identity.retry();
  assert.equal(recovered.state, 'registered');
  assert.equal(ctx2.server.challengeCount, 1);
  assert.equal(ctx2.server.completeCount, 1);
  assert.equal(ctx2.server.getCount, 2);
  assert.equal(ctx2.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  assert.equal([...ctx2.idb.records().values()][0].keyPair.privateKey, localRecord.keyPair.privateKey);
});

test('tampered responses, wrong keys and revoked records fail closed without rotating the local key', async () => {
  // A Complete response naming another public key must not be accepted.
  {
    const ctx = makeContext();
    ctx.server.onComplete = (_server, body, _call, record) => ({
      ...record,
      public_key: Buffer.alloc(32, 0x77).toString('base64'),
    });
    await assert.rejects(ctx.identity.setup(), (err) => err instanceof DeviceIdentityError && err.code === 'invalid_response');
    const record = [...ctx.idb.records().values()][0];
    assert.equal(record.state, 'local');
    assert.equal(ctx.server.enrolled, null);
    assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  }

  // A conflicting remote key on retry is reported and never replaced.
  {
    const ctx = makeContext();
    ctx.server.onChallenge = () => { throw new ApiError(0, 'network', 'offline'); };
    await assert.rejects(ctx.identity.setup(), { code: 'network' });
    ctx.server.onChallenge = null;
    const local = [...ctx.idb.records().values()][0];
    ctx.server.enrolled = {
      device_id: local.deviceId,
      public_key: Buffer.alloc(32, 0x66).toString('base64'),
      algorithm: 'ed25519',
      enrolled_at: '2026-12-18T12:00:00Z',
    };
    await assert.rejects(ctx.identity.retry(), (err) => err instanceof DeviceIdentityError && err.code === 'key_conflict');
    assert.equal([...ctx.idb.records().values()][0].keyPair.privateKey, local.keyPair.privateKey);
    assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  }

  // A revoked server record is an error, not a reason to mint a new key.
  {
    const ctx = makeContext();
    await ctx.identity.setup();
    const first = [...ctx.idb.records().values()][0];
    ctx.server.onGet = (server) => ({ ...server.enrolled, revoked_at: '2026-12-18T13:00:00Z' });
    await assert.rejects(ctx.identity.reconcile(), (err) => err instanceof DeviceIdentityError && err.code === 'remote_revoked');
    await assert.rejects(ctx.identity.retry(), (err) => err instanceof DeviceIdentityError && err.code === 'remote_revoked');
    assert.equal([...ctx.idb.records().values()][0].keyPair.privateKey, first.keyPair.privateKey);
    assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  }

  // The worker rejects signing with a public key that does not match storage.
  {
    const ctx = makeContext();
    await ctx.identity.setup();
    const handler = createDeviceIdentityWorkerHandler({
      indexedDB: ctx.idb,
      crypto: ctx.cryptoBundle.crypto,
      randomUUID,
      now: () => TEST_NOW,
    });
    const reply = await handler({
      id: 'sign-wrong',
      type: 'sign',
      server: SERVER,
      accountId: ACCOUNT,
      deviceId: ACCOUNT_DEVICE_ID,
      userId: ACCOUNT,
      audience: DEVICE_ENROLLMENT_AUDIENCE,
      challenge: Buffer.alloc(32, 0x11).toString('base64'),
      publicKey: Buffer.alloc(32, 0x44).toString('base64'),
    });
    assert.equal(reply.ok, false);
    assert.equal(reply.error.code, 'key_mismatch');
    assert.equal(hasPrivateMaterial(reply), false);
  }
});

test('unsupported browser capabilities fail closed before storage, locks or network are used', async () => {
  const base = makeContext();
  for (const [name, overrides] of [
    ['Worker', { WorkerCtor: null }],
    ['IndexedDB', { indexedDB: null }],
    ['Web Locks', { locks: null }],
    ['WebCrypto', { crypto: null }],
  ]) {
    const local = new FakeLocks();
    const localIdb = new FakeIndexedDB();
    const identity = base.newIdentity({
      ...overrides,
      ...(name === 'Web Locks' ? {} : { locks: local }),
      ...(name === 'IndexedDB' ? {} : { indexedDB: localIdb }),
    });
    await assert.rejects(identity.setup(), (err) => err instanceof DeviceIdentityError && err.code === 'unsupported', name);
    const state = await identity.status();
    assert.equal(state.state, 'unsupported', name);
    assert.equal(local.calls.length, 0, name);
    assert.equal(localIdb.openCalls, 0, name);
    assert.equal(base.server.api.calls.length, 0, name);
  }

  // An implementation without Ed25519 support is unsupported too and stores
  // nothing and never calls the API.
  const unsupportedCrypto = makeTestCrypto({ unsupportedEd25519: true });
  const locks = new FakeLocks();
  const idb = new FakeIndexedDB();
  const server = makeDeviceServer();
  const harness = makeWorkerHarness({ indexedDB: idb, crypto: unsupportedCrypto.crypto, now: () => TEST_NOW });
  const identity = new DeviceIdentity({
    api: server.api,
    session: testSession(),
    server: SERVER,
    WorkerCtor: harness.Worker,
    locks,
    indexedDB: idb,
    crypto: unsupportedCrypto.crypto,
    requestTimeoutMs: 5000,
  });
  await assert.rejects(identity.setup(), (err) => err instanceof DeviceIdentityError && err.code === 'unsupported');
  assert.equal((await identity.status()).state, 'unsupported');
  assert.equal(locks.calls.length, 0);
  assert.equal(server.api.calls.length, 0);
  assert.equal(idb.openCalls, 0);
  assert.equal(unsupportedCrypto.calls.filter((call) => call.op === 'generateKey').length, 0);
});

test('corrupted storage, IDB errors and malformed worker messages fail closed', async () => {
  for (const corrupt of ['missing-key', 'wrong-key']) {
    const ctx = makeContext();
    const key = `v1|${encodeURIComponent(SERVER)}|${ACCOUNT}`;
    const record = {
      storageKey: key,
      version: 1,
      server: SERVER,
      accountId: ACCOUNT,
      deviceId: ACCOUNT_DEVICE_ID,
      publicKey: Buffer.alloc(32, 0x11).toString('base64'),
      fingerprint: createHash('sha256').update(Buffer.alloc(32, 0x11)).digest('hex'),
      state: 'local',
      createdAt: '2026-12-18T12:00:00Z',
    };
    if (corrupt === 'wrong-key') {
      record.keyPair = { privateKey: 'not-a-key', publicKey: 'not-a-key' };
    }
    const db = ctx.idb;
    // Create the database and inject the corrupted record directly.
    await new Promise((resolve) => {
      const request = db.open('vault-device-identity', 1);
      request.onupgradeneeded = () => request.result.createObjectStore('identities', { keyPath: 'storageKey' });
      request.onsuccess = () => {
        const tx = request.result.transaction(['identities'], 'readwrite');
        tx.objectStore('identities').put(record);
        tx.oncomplete = resolve;
      };
    });
    await assert.rejects(ctx.identity.setup(), (err) => err instanceof DeviceIdentityError && ['corrupt_storage', 'missing_key'].includes(err.code));
    assert.equal((await ctx.identity.status()).state, 'error');
    assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 0);
    assert.equal(ctx.server.api.calls.length, 0);
    const stored = ctx.idb.records().get(key);
    assert.equal(stored.deviceId, ACCOUNT_DEVICE_ID);
  }

  // A failed IndexedDB open is a local storage error, never a network call.
  {
    const ctx = makeContext({ idb: new FakeIndexedDB({ failOpen: true }) });
    await assert.rejects(ctx.identity.setup(), (err) => err instanceof DeviceIdentityError && err.code === 'storage_error');
    assert.equal(ctx.server.api.calls.length, 0);
    assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 0);
  }

  // A malformed/oversized worker reply is rejected without sending anything.
  {
    const server = makeDeviceServer();
    const idb = new FakeIndexedDB();
    const locks = new FakeLocks();
    const cryptoBundle = makeTestCrypto();
    const harness = makeWorkerHarness({
      indexedDB: idb,
      crypto: cryptoBundle.crypto,
      tamper: async (message) => ({ id: message.id, ok: true, result: { decision: 'x'.repeat(MAX_WORKER_MESSAGE_BYTES + 1) } }),
    });
    const identity = new DeviceIdentity({
      api: server.api,
      session: testSession(),
      server: SERVER,
      WorkerCtor: harness.Worker,
      locks,
      indexedDB: idb,
      crypto: cryptoBundle.crypto,
      requestTimeoutMs: 5000,
    });
    await assert.rejects(identity.setup(), (err) => err instanceof DeviceIdentityError && ['worker_protocol', 'worker_message_too_large'].includes(err.code));
    assert.equal(server.api.calls.length, 0);
    assert.equal(idb.records()?.size ?? 0, 0);
  }
});

test('forget deletes the local key before revoke and keeps only a public pending tombstone until retried', async () => {
  const ctx = makeContext();
  await ctx.identity.setup();
  const key = `v1|${encodeURIComponent(SERVER)}|${ACCOUNT}`;
  let releaseDelete;
  const deleteGate = new Promise((resolve) => { releaseDelete = resolve; });
  let tombstoneDuringDelete = null;
  ctx.server.onDelete = async (server, deviceId) => {
    tombstoneDuringDelete = ctx.idb.records().get(key);
    await deleteGate;
    server.revoked = server.enrolled;
    server.enrolled = null;
    return null;
  };
  const pending = ctx.identity.forget();
  await until(() => ctx.server.deleteCount === 1, 'delete request');
  assert.ok(tombstoneDuringDelete);
  assert.equal(tombstoneDuringDelete.state, 'revocation_pending');
  assert.equal(tombstoneDuringDelete.keyPair, undefined);
  assert.equal(hasPrivateMaterial(tombstoneDuringDelete), false);
  assert.equal(tombstoneDuringDelete.deviceId, ctx.server.revoked?.device_id ?? ctx.server.enrolled?.device_id ?? tombstoneDuringDelete.deviceId);
  releaseDelete();
  const result = await pending;
  assert.equal(result.state, 'none');
  assert.equal(ctx.idb.records().get(key), undefined);
  assert.equal(ctx.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);

  // A network failure after local deletion is explicitly pending, not revoked.
  const failed = makeContext();
  await failed.identity.setup();
  failed.server.onDelete = () => { throw new ApiError(0, 'network', 'offline'); };
  await assert.rejects(failed.identity.forget(), (err) => err instanceof DeviceIdentityError && err.code === 'revocation_pending');
  const state = await failed.identity.status();
  assert.equal(state.state, 'error');
  assert.equal(state.code, 'revocation_pending');
  assert.equal(state.revocationPending, true);
  assert.ok(state.deviceId);
  assert.ok(state.fingerprint);
  const tombstone = failed.idb.records().get(`v1|${encodeURIComponent(SERVER)}|${ACCOUNT}`);
  assert.equal(tombstone.state, 'revocation_pending');
  assert.equal(tombstone.keyPair, undefined);
  assert.equal(hasPrivateMaterial(tombstone), false);
  assert.equal(failed.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
  failed.server.onDelete = null;
  const retried = await failed.identity.forget();
  assert.equal(retried.state, 'none');
  assert.equal(failed.server.deleteCount, 2);
  assert.equal(failed.idb.records().get(`v1|${encodeURIComponent(SERVER)}|${ACCOUNT}`), undefined);
  assert.equal(failed.cryptoBundle.calls.filter((call) => call.op === 'generateKey').length, 1);
});

test('worker protocol enforces message bounds and never returns private key fields', async () => {
  const cryptoBundle = makeTestCrypto();
  const idb = new FakeIndexedDB();
  const handler = createDeviceIdentityWorkerHandler({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    randomUUID,
    now: () => TEST_NOW,
  });
  const oversized = await handler({ id: 'large', type: 'probe', padding: 'x'.repeat(MAX_WORKER_MESSAGE_BYTES) });
  assert.equal(oversized.ok, false);
  assert.equal(oversized.error.code, 'message_too_large');
  const unknown = await handler({ id: 'u', type: 'exportPrivateKey', server: SERVER, accountId: ACCOUNT });
  assert.equal(unknown.ok, false);
  assert.equal(unknown.error.code, 'invalid_request');
  assert.equal(hasPrivateMaterial(unknown), false);
});

test('Account Security UI shows encryption identity states, fingerprint and pending revocation wording', async () => {
  const document = loadPage();
  const location = { hash: '', pathname: '/', search: '?view=chat' };
  const history = { state: null, replaceState() { location.hash = ''; } };
  class UiSession extends EventTarget {
    generation = 1;
    user = { id: ACCOUNT, username: 'alice' };
  }
  const session = new UiSession();
  const browser = Object.assign(new EventTarget(), window, {
    location,
    history,
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    confirm: () => true,
  });
  globalThis.window = browser;
  const account = {
    user_id: ACCOUNT,
    email: 'alice@example.invalid',
    username: 'alice',
    email_verified: true,
  };
  const api = scriptedApi().on('GET /api/v1/auth/account', account);
  const fingerprint = 'ab'.repeat(32);
  let current = { state: 'unsupported', supported: false };
  let setupError = null;
  let setupResult = { state: 'registered', supported: true, deviceId: ACCOUNT_DEVICE_ID, fingerprint };
  let forgetError = null;
  let forgetResult = { state: 'none', supported: true };
  const calls = [];
  const device = {
    calls,
    async reconcile() { calls.push('reconcile'); return current; },
    async status() { calls.push('status'); return current; },
    async setup() { calls.push('setup'); if (setupError) throw setupError; current = setupResult; return current; },
    async forget() { calls.push('forget'); if (forgetError) throw forgetError; current = forgetResult; return current; },
  };
  const security = new AccountSecurity({ api, session, fetchFn: async () => { throw new Error('no fetch'); }, location, history, deviceIdentity: device });
  const $ = (id) => document.getElementById(id);
  await click($('account-settings-toggle'));
  await until(() => $('device-identity-state').textContent.includes('не поддерживается'), 'unsupported UI');
  assert.equal($('device-identity-state').dataset.state ?? $('device-identity').dataset.state, 'unsupported');
  assert.equal($('device-identity-setup').hidden, true);
  assert.equal($('device-identity-forget').hidden, true);
  assert.equal($('device-identity-fingerprint').hidden, true);
  assert.match($('device-identity-title').textContent, /Идентичность шифрования/);
  assert.doesNotMatch(document.body.textContent, /проверенное устройство|подтверждённое устройство|зашифрованные сообщения/i);

  // Local state shows its fingerprint and offers retry/forget.
  current = { state: 'local', supported: true, deviceId: ACCOUNT_DEVICE_ID, fingerprint };
  await security.refresh();
  await until(() => $('device-identity-state').textContent.includes('локально'), 'local UI');
  assert.equal($('device-identity').dataset.state, 'local');
  assert.equal($('device-identity-fingerprint').hidden, false);
  assert.match($('device-identity-fingerprint').textContent, new RegExp(fingerprint));
  assert.equal($('device-identity-setup').hidden, false);
  assert.match($('device-identity-setup').textContent, /Повторить/);
  assert.equal($('device-identity-forget').hidden, false);

  // Setup moves to registered without saying verified device or encrypted messages.
  await click($('device-identity-setup'));
  await until(() => $('device-identity-state').textContent.includes('зарегистрировано'), 'registered UI');
  assert.equal($('device-identity').dataset.state, 'registered');
  assert.equal($('device-identity-setup').hidden, true);
  assert.equal($('device-identity-forget').hidden, false);
  assert.match($('device-identity-notice').textContent, /Идентичность шифрования/);
  assert.doesNotMatch(document.body.textContent, /проверенное устройство|подтверждённое устройство|зашифрованные сообщения/i);

  // A failed server revoke is explicitly pending, never reported as revoked.
  forgetError = new DeviceIdentityError('revocation_pending');
  current = {
    state: 'error', supported: true, code: 'revocation_pending', revocationPending: true,
    deviceId: ACCOUNT_DEVICE_ID, fingerprint,
  };
  await click($('device-identity-forget'));
  await until(() => $('device-identity-state').textContent.includes('не подтверждён'), 'pending UI');
  assert.equal($('device-identity').dataset.state, 'error');
  assert.match($('device-identity-state').textContent, /ожидает|не подтверждён/i);
  assert.match($('device-identity-forget').textContent, /Повторить отзыв/);
  assert.equal($('device-identity-forget').hidden, false);
  assert.doesNotMatch($('device-identity-notice').textContent, /отозван[аоы]? на сервере|отзыв.*подтверждён/i);
});
