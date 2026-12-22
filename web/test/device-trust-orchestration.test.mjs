import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Api } from '../static/app/api.mjs';
import { DeviceIdentity } from '../static/app/device-identity.mjs';
import { lockName } from '../static/app/device-identity-core.mjs';
import { trustRecordKey } from '../static/app/device-trust-core.mjs';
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
const SUBJECT = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const TEST_NOW = Date.parse('2026-12-18T12:00:00Z');
const UPDATED_AT = '2026-12-18T12:00:00Z';
const NOW = '1766059200';
const LIST_WIRE = 'deadbeef';
const LINK_WIRE = 'c0ffee';
const DEVICE = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const KEY_PACKAGE_REF = 'ab'.repeat(32);
const KEY_PACKAGE_WIRE = '00112233';

const LIST_JSON = '{"decoded":"device-list"}';
const LINK_JSON = '{"decoded":"device-link"}';

const TRUST_DB = 'vault-device-trust';
const TRUST_STORE = 'accepted';
const PENDING_STORE = 'pending';

const metadataJson = ({
  ref = KEY_PACKAGE_REF,
  user_id = SUBJECT,
  device_id = DEVICE,
  trust_version = '1',
  ciphersuite = 1,
  not_before = '1766059100',
  not_after = '1766059300',
  last_resort = false,
} = {}) => `{"ref":"${ref}","user_id":"${user_id}","device_id":"${device_id}",` +
  `"trust_version":"${trust_version}","ciphersuite":${ciphersuite},` +
  `"not_before":"${not_before}","not_after":"${not_after}","last_resort":${last_resort}}`;
const METADATA_JSON = metadataJson();

const canonicalState = (subjectUserId, version) =>
  `{"user_id":"${subjectUserId}","version":${version},"entries":[],"challenge_tombstones":[]}`;

const BOOT_INPUT = canonicalState(SUBJECT, '1');
const BOOT_STATE = canonicalState(SUBJECT, '1');
const ADD_STATE = canonicalState(SUBJECT, '2');
const REVOKE_STATE = canonicalState(SUBJECT, '3');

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

function makeTrustEngine(overrides = {}) {
  const calls = [];
  const trustEngine = {
    decode_device_list_wasm(listWire) {
      calls.push({ op: 'decode_device_list_wasm', args: [listWire] });
      return overrides.decodeDeviceList ? overrides.decodeDeviceList(listWire) : LIST_JSON;
    },
    decode_device_link_wasm(linkWire) {
      calls.push({ op: 'decode_device_link_wasm', args: [linkWire] });
      return overrides.decodeDeviceLink ? overrides.decodeDeviceLink(linkWire) : LINK_JSON;
    },
    trust_bootstrap_wasm(stateJson) {
      calls.push({ op: 'trust_bootstrap_wasm', args: [stateJson] });
      return overrides.trustBootstrap ? overrides.trustBootstrap(stateJson) : BOOT_STATE;
    },
    trust_accept_add_wasm(stateJson, linkWire, listWire, now) {
      calls.push({ op: 'trust_accept_add_wasm', args: [stateJson, linkWire, listWire, now] });
      return overrides.trustAcceptAdd
        ? overrides.trustAcceptAdd(stateJson, linkWire, listWire, now)
        : ADD_STATE;
    },
    trust_accept_revoke_or_update_wasm(stateJson, listWire, now) {
      calls.push({ op: 'trust_accept_revoke_or_update_wasm', args: [stateJson, listWire, now] });
      return overrides.trustAcceptRevokeOrUpdate
        ? overrides.trustAcceptRevokeOrUpdate(stateJson, listWire, now)
        : REVOKE_STATE;
    },
    key_package_metadata_wasm(stateJson, subjectUserId, deviceId, wireHex, now) {
      calls.push({
        op: 'key_package_metadata_wasm',
        args: [stateJson, subjectUserId, deviceId, wireHex, now],
      });
      return overrides.keyPackageMetadata
        ? overrides.keyPackageMetadata(stateJson, subjectUserId, deviceId, wireHex, now)
        : METADATA_JSON;
    },
  };
  return { calls, trustEngine };
}

function makeContext({
  idb = new FakeIndexedDB(),
  locks = new FakeLocks(),
  cryptoBundle = makeTestCrypto(),
  session = testSession(),
  trust = makeTrustEngine(),
  apiHandler = null,
  api: suppliedApi = null,
  workerOptions = {},
  identityOptions = {},
} = {}) {
  const api = suppliedApi ?? fakeDeviceApi(apiHandler);
  const harness = makeWorkerHarness({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    now: () => TEST_NOW,
    trustEngine: trust.trustEngine,
    ...workerOptions,
  });
  const make = (overrides = {}) => new DeviceIdentity({
    api,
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
    api,
    session,
    harness,
    trust,
    identity: make(),
    newIdentity: make,
  };
}

function makeTrustResponse(overrides = {}) {
  return {
    user_id: SUBJECT,
    version: 1,
    list_wire: LIST_WIRE,
    link_wire: LINK_WIRE,
    updated_at: UPDATED_AT,
    ...overrides,
  };
}

function withoutProperty(value, key) {
  const copy = { ...value };
  delete copy[key];
  return copy;
}

function trustRecords(idb) {
  return idb.records(TRUST_DB, TRUST_STORE);
}

function trustRecordCount(idb) {
  return trustRecords(idb)?.size ?? 0;
}

function uniqueTrustRecord(idb) {
  const records = trustRecords(idb);
  assert.ok(records, 'trust store must exist');
  assert.equal(records.size, 1);
  return [...records.values()][0];
}

function snapshotTrust(idb) {
  const records = trustRecords(idb);
  if (!records) return { count: 0, value: null };
  return {
    count: records.size,
    value: JSON.stringify([...records.entries()].sort(([a], [b]) => a.localeCompare(b))),
  };
}

function viewAccepted(result) {
  assert.ok(result && typeof result === 'object', 'trust result must be an object');
  const source = result.result && typeof result.result === 'object' ? result.result : result;
  const stateJson = source.state_json ?? source.stateJson;
  const version = source.version;
  return {
    kind: source.kind ?? source.state,
    stateJson,
    version: version === undefined || version === null ? undefined : String(version),
  };
}

function assertAccepted(result, expectedState, expectedVersion, label = '') {
  const view = viewAccepted(result);
  assert.equal(view.stateJson, expectedState, label);
  assert.equal(view.version, String(expectedVersion), label);
  if (view.kind !== undefined) assert.equal(view.kind, 'accepted', label);
}

function assertNotAccepted(result, label = '') {
  const view = viewAccepted(result);
  assert.equal(view.stateJson ?? null, null, label);
  if (view.kind !== undefined) assert.equal(view.kind, 'none', label);
}

function viewPreview(result) {
  assert.ok(result && typeof result === 'object', 'preview result must be an object');
  const meta = (result.metadata && typeof result.metadata === 'object' ? result.metadata : null)
    ?? (result.remote && typeof result.remote === 'object' ? result.remote : null)
    ?? result;
  const wires = result.wires && typeof result.wires === 'object' ? result.wires : meta;
  const decoded = result.preview && typeof result.preview === 'object'
    ? result.preview
    : (result.decoded && typeof result.decoded === 'object' ? result.decoded : result);
  const pick = (object, keys) => {
    for (const key of keys) {
      if (object && Object.hasOwn(object, key) && object[key] !== undefined) return object[key];
    }
    return undefined;
  };
  const version = pick(meta, ['version']) ?? pick(result, ['version']);
  return {
    userId: pick(meta, ['user_id', 'userId']) ?? pick(result, ['user_id', 'userId', 'subjectUserId']),
    subjectUserId: pick(result, ['subjectUserId']) ?? pick(meta, ['subjectUserId']),
    version: version === undefined ? undefined : String(version),
    listWire: pick(meta, ['list_wire', 'listWire']) ?? pick(wires, ['list_wire', 'listWire']),
    linkWire: pick(meta, ['link_wire', 'linkWire']) ?? pick(wires, ['link_wire', 'linkWire']),
    updatedAt: pick(meta, ['updated_at', 'updatedAt']),
    listJson: pick(decoded, ['list_json', 'listJson']) ?? pick(result, ['list_json', 'listJson']),
    linkJson: pick(decoded, ['link_json', 'linkJson']) ?? pick(result, ['link_json', 'linkJson']),
  };
}

const hasPrivateMaterial = (value) => {
  if (value === null || typeof value !== 'object') return false;
  if (value.type === 'private') return true;
  if (value instanceof Uint8Array) return false;
  for (const [key, item] of Object.entries(value)) {
    if (/^(privateKey|keyPair|seed|refreshToken|refresh_token|access_token|authorization)$/i.test(key)) return true;
    if (hasPrivateMaterial(item)) return true;
  }
  return false;
};

function assertNoPrivateKeyMaterial(ctx) {
  assert.equal(hasPrivateMaterial(ctx.harness.messages), false);
  assert.equal(hasPrivateMaterial(ctx.harness.replies), false);
  assert.equal(hasPrivateMaterial(ctx.api.calls), false);
  const serialized = JSON.stringify({
    messages: ctx.harness.messages,
    replies: ctx.harness.replies,
    apiCalls: ctx.api.calls,
  });
  assert.doesNotMatch(serialized, /privateKey|keyPair|refresh_token|access_token|authorization/i);
}

test('trustPreview GETs and decodes remote wires without changing accepted trust state', async () => {
  const ctx = makeContext();
  ctx.api.setHandler(async () => makeTrustResponse());

  const preview = await ctx.identity.trustPreview(SUBJECT);

  assert.equal(ctx.api.calls.length, 1);
  const call = ctx.api.calls[0];
  assert.equal(call.method, 'GET');
  assert.equal(call.path, `/api/v1/users/${SUBJECT}/device-trust`);
  assert.equal(call.body, undefined);
  assert.ok(Number.isFinite(call.timeoutMs) && call.timeoutMs > 0 && call.timeoutMs <= 5000);

  const view = viewPreview(preview);
  assert.equal(view.userId, SUBJECT);
  assert.equal(view.version, '1');
  assert.equal(view.listWire, LIST_WIRE);
  assert.equal(view.linkWire, LINK_WIRE);
  assert.equal(view.updatedAt, UPDATED_AT);
  assert.equal(view.listJson, LIST_JSON);
  assert.equal(view.linkJson, LINK_JSON);

  assert.deepEqual(ctx.trust.calls, [
    { op: 'decode_device_list_wasm', args: [LIST_WIRE] },
    { op: 'decode_device_link_wasm', args: [LINK_WIRE] },
  ]);
  assert.equal(trustRecordCount(ctx.idb), 0);
  assert.equal(ctx.trust.calls.some((entry) => entry.op.startsWith('trust_')), false);
  assertNoPrivateKeyMaterial(ctx);
});

test('trustPreview defaults to the signed-in account and decodes list-only responses', async () => {
  const ctx = makeContext();
  const response = makeTrustResponse({ user_id: ACCOUNT, version: 2 });
  delete response.link_wire;
  ctx.api.setHandler(async () => response);

  const preview = await ctx.identity.trustPreview();

  assert.equal(ctx.api.calls.length, 1);
  assert.equal(ctx.api.calls[0].method, 'GET');
  assert.equal(ctx.api.calls[0].path, `/api/v1/users/${ACCOUNT}/device-trust`);

  const view = viewPreview(preview);
  assert.equal(view.userId, ACCOUNT);
  assert.equal(view.version, '2');
  assert.equal(view.listWire, LIST_WIRE);
  assert.equal(view.linkWire ?? null, null);
  assert.equal(view.updatedAt, UPDATED_AT);
  assert.equal(view.listJson, LIST_JSON);
  assert.equal(view.linkJson ?? null, null);

  assert.deepEqual(ctx.trust.calls, [
    { op: 'decode_device_list_wasm', args: [LIST_WIRE] },
  ]);
  assert.equal(trustRecordCount(ctx.idb), 0);
  assertNoPrivateKeyMaterial(ctx);
});

test('trustPreview preserves lossless u64 versions from raw JSON and rejects above u64 max', async () => {
  const rawResponses = [
    `{"user_id":"${SUBJECT}","version":9007199254740993,"list_wire":"${LIST_WIRE}","link_wire":"${LINK_WIRE}","updated_at":"${UPDATED_AT}"}`,
    `{"user_id":"${SUBJECT}","version":18446744073709551616,"list_wire":"${LIST_WIRE}","link_wire":"${LINK_WIRE}","updated_at":"${UPDATED_AT}"}`,
  ];
  const fetchCalls = [];
  let tokenCalls = 0;
  const session = {
    generation: 1,
    user: { id: ACCOUNT, username: 'alice' },
    validAccessToken: async () => {
      tokenCalls++;
      return 'test-access-token';
    },
  };
  const api = new Api({
    fetchFn: async (path, init) => {
      fetchCalls.push({ path, init });
      const body = rawResponses.shift();
      assert.notEqual(body, undefined, 'unexpected fetch');
      return new Response(body, {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
    session,
  });
  const ctx = makeContext({ session, api });

  const preview = await ctx.identity.trustPreview(SUBJECT);
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].path, `/api/v1/users/${SUBJECT}/device-trust`);
  assert.equal(fetchCalls[0].init.method, 'GET');
  assert.equal(fetchCalls[0].init.headers.Authorization, 'Bearer test-access-token');
  assert.equal(tokenCalls, 1);
  assert.equal(preview.version, '9007199254740993');

  const view = viewPreview(preview);
  assert.equal(view.userId, SUBJECT);
  assert.equal(view.version, '9007199254740993');
  assert.equal(view.listWire, LIST_WIRE);
  assert.equal(view.linkWire, LINK_WIRE);
  assert.equal(view.updatedAt, UPDATED_AT);
  assert.equal(view.listJson, LIST_JSON);
  assert.equal(view.linkJson, LINK_JSON);
  assert.deepEqual(ctx.trust.calls, [
    { op: 'decode_device_list_wasm', args: [LIST_WIRE] },
    { op: 'decode_device_link_wasm', args: [LINK_WIRE] },
  ]);
  assert.equal(trustRecordCount(ctx.idb), 0);

  ctx.trust.calls.length = 0;
  const snapshot = snapshotTrust(ctx.idb);
  await assert.rejects(
    ctx.identity.trustPreview(SUBJECT),
    (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_response',
  );
  assert.equal(fetchCalls.length, 2);
  assert.equal(fetchCalls[1].path, `/api/v1/users/${SUBJECT}/device-trust`);
  assert.equal(ctx.trust.calls.length, 0, 'above-u64 version must not reach Worker decode or trust write');
  assert.deepEqual(snapshotTrust(ctx.idb), snapshot);
});

test('explicit bootstrap, Add and Revoke use caller wires and lock with exact next versions', async () => {
  const ctx = makeContext();

  const boot = await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  assertAccepted(boot, BOOT_STATE, '1', 'bootstrap');
  assert.equal(trustRecordCount(ctx.idb), 1);
  assert.equal(uniqueTrustRecord(ctx.idb).state_json, BOOT_STATE);
  assert.equal(uniqueTrustRecord(ctx.idb).version, '1');

  const added = await ctx.identity.trustAcceptAdd(SUBJECT, LIST_WIRE, LINK_WIRE, NOW);
  assertAccepted(added, ADD_STATE, '2', 'Add');
  assert.equal(uniqueTrustRecord(ctx.idb).state_json, ADD_STATE);
  assert.equal(uniqueTrustRecord(ctx.idb).version, '2');

  const revoked = await ctx.identity.trustAcceptRevokeOrUpdate(SUBJECT, LIST_WIRE, NOW);
  assertAccepted(revoked, REVOKE_STATE, '3', 'Revoke/Update');
  assert.equal(trustRecordCount(ctx.idb), 1);
  assert.equal(uniqueTrustRecord(ctx.idb).state_json, REVOKE_STATE);
  assert.equal(uniqueTrustRecord(ctx.idb).version, '3');

  const status = await ctx.identity.trustStatus(SUBJECT);
  assertAccepted(status, REVOKE_STATE, '3', 'status');

  assert.equal(ctx.api.calls.length, 0, 'explicit trust operations must not GET remote wires');
  assert.deepEqual(ctx.trust.calls.map((entry) => entry.op), [
    'trust_bootstrap_wasm',
    'trust_accept_add_wasm',
    'trust_accept_revoke_or_update_wasm',
  ]);
  assert.deepEqual(ctx.trust.calls[0].args, [BOOT_INPUT]);
  assert.equal(ctx.trust.calls[1].args[0], BOOT_STATE);
  assert.equal(ctx.trust.calls[1].args[1], LINK_WIRE);
  assert.equal(ctx.trust.calls[1].args[2], LIST_WIRE);
  assert.equal(typeof ctx.trust.calls[1].args[3], 'bigint');
  assert.equal(ctx.trust.calls[1].args[3], BigInt(NOW));
  assert.equal(ctx.trust.calls[2].args[0], ADD_STATE);
  assert.equal(ctx.trust.calls[2].args[1], LIST_WIRE);
  assert.equal(typeof ctx.trust.calls[2].args[2], 'bigint');
  assert.equal(ctx.trust.calls[2].args[2], BigInt(NOW));

  assert.ok(ctx.locks.calls.length >= 3);
  assert.equal(ctx.locks.maxActive, 1);
  for (const call of ctx.locks.calls) {
    assert.deepEqual(call, { name: lockName(SERVER, ACCOUNT), mode: 'exclusive' });
  }
  const trustMessages = ctx.harness.messages.map((message) => message.type).filter((type) => type.startsWith('trust'));
  assert.ok(trustMessages.includes('trustBootstrap'));
  assert.ok(trustMessages.includes('trustAcceptAdd'));
  assert.ok(trustMessages.includes('trustAcceptRevokeOrUpdate'));
  assertNoPrivateKeyMaterial(ctx);
});

test('trustStatus keeps returning accepted state through a GET outage without issuing GET', async () => {
  const ctx = makeContext();
  await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  assert.equal(ctx.api.calls.length, 0);

  ctx.api.setHandler(async () => {
    throw Object.assign(new Error('offline'), { code: 'network', status: 0 });
  });

  const local = await ctx.identity.trustStatus(SUBJECT);
  assertAccepted(local, BOOT_STATE, '1', 'status during outage');
  assert.equal(ctx.api.calls.length, 0, 'status must not GET');

  await assert.rejects(
    ctx.identity.trustPreview(SUBJECT),
    (err) => err?.code === 'network',
  );
  assert.equal(ctx.api.calls.length, 1);
  assert.equal(ctx.api.calls[0].method, 'GET');
  assert.equal(ctx.api.calls[0].path, `/api/v1/users/${SUBJECT}/device-trust`);

  const afterOutage = await ctx.identity.trustStatus(SUBJECT);
  assertAccepted(afterOutage, BOOT_STATE, '1', 'status after outage');
  assert.equal(ctx.api.calls.length, 1, 'status must not issue a second GET');

  const defaultStatus = await ctx.identity.trustStatus();
  assertNotAccepted(defaultStatus, 'default signed-in subject has no accepted state');
  assert.equal(ctx.api.calls.length, 1);
  assertNoPrivateKeyMaterial(ctx);
});

test('malformed, oversized, wrong-user and wrong-version preview responses are rejected before trust writes', async () => {
  const ctx = makeContext();
  await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  const snapshot = snapshotTrust(ctx.idb);
  ctx.trust.calls.length = 0;

  const base = makeTrustResponse();
  const cases = [
    ['null response', null],
    ['array response', []],
    ['missing user_id', withoutProperty(base, 'user_id')],
    ['missing version', withoutProperty(base, 'version')],
    ['missing list_wire', withoutProperty(base, 'list_wire')],
    ['missing updated_at', withoutProperty(base, 'updated_at')],
    ['unknown field', { ...base, extra: true }],
    ['malformed list hex', { ...base, list_wire: 'zz' }],
    ['uppercase list hex', { ...base, list_wire: LIST_WIRE.toUpperCase() }],
    ['odd list hex', { ...base, list_wire: 'abc' }],
    ['empty list wire', { ...base, list_wire: '' }],
    ['malformed link hex', { ...base, link_wire: 'zz' }],
    ['uppercase link hex', { ...base, link_wire: LINK_WIRE.toUpperCase() }],
    ['empty link wire', { ...base, link_wire: '' }],
    ['oversized list wire', { ...base, list_wire: 'ab'.repeat(65536 + 1) }],
    ['oversized link wire', { ...base, link_wire: 'ab'.repeat(65536 + 1) }],
    ['wrong user', { ...base, user_id: OTHER_ACCOUNT }],
    ['noncanonical user', { ...base, user_id: ACCOUNT.toUpperCase() }],
    ['zero version', { ...base, version: 0 }],
    ['negative version', { ...base, version: -1 }],
    ['fractional version', { ...base, version: 1.5 }],
    ['string version', { ...base, version: '1' }],
    ['missing updated_at format', { ...base, updated_at: 'not-a-timestamp' }],
  ];

  for (const [label, response] of cases) {
    const callsBefore = ctx.api.calls.length;
    ctx.api.setHandler(async () => response);
    await assert.rejects(
      ctx.identity.trustPreview(SUBJECT),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_response',
      label,
    );
    assert.equal(ctx.trust.calls.length, 0, `${label}: no Worker decode or trust write`);
    assert.equal(ctx.api.calls.length, callsBefore + 1, label);
    assert.deepEqual(snapshotTrust(ctx.idb), snapshot, `${label}: accepted state changed`);
  }

  // A valid newer remote preview is still only a preview; it does not advance
  // or replace locally accepted trust state.
  ctx.api.setHandler(async () => makeTrustResponse({ version: 2 }));
  const preview = await ctx.identity.trustPreview(SUBJECT);
  assert.equal(viewPreview(preview).version, '2');
  assert.deepEqual(ctx.trust.calls.map((entry) => entry.op), [
    'decode_device_list_wasm',
    'decode_device_link_wasm',
  ]);
  assert.deepEqual(snapshotTrust(ctx.idb), snapshot);
  assertAccepted(await ctx.identity.trustStatus(SUBJECT), BOOT_STATE, '1', 'accepted state after preview');
  assertNoPrivateKeyMaterial(ctx);
});

test('same-origin exclusive lock serializes trust updates and preview uses a bounded timeout', async () => {
  let releaseBootstrap;
  const bootstrapGate = new Promise((resolve) => { releaseBootstrap = resolve; });
  const trust = makeTrustEngine({
    trustBootstrap: async (stateJson) => {
      await bootstrapGate;
      return stateJson;
    },
  });
  const ctx = makeContext({
    trust,
    identityOptions: { requestTimeoutMs: 4321 },
  });
  const second = ctx.newIdentity();

  const first = ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  await until(
    () => ctx.trust.calls.some((entry) => entry.op === 'trust_bootstrap_wasm'),
    'bootstrap engine call',
  );
  const secondOp = second.trustAcceptAdd(SUBJECT, LIST_WIRE, LINK_WIRE, NOW);
  await until(() => ctx.locks.calls.length === 2, 'second tab lock request');
  await wait();

  assert.equal(ctx.locks.maxActive, 1);
  assert.deepEqual(ctx.locks.calls[0], { name: lockName(SERVER, ACCOUNT), mode: 'exclusive' });
  assert.deepEqual(ctx.locks.calls[1], { name: lockName(SERVER, ACCOUNT), mode: 'exclusive' });
  assert.equal(
    ctx.trust.calls.some((entry) => entry.op === 'trust_accept_add_wasm'),
    false,
    'Add must wait for the origin/account Web Lock',
  );

  releaseBootstrap();
  const [boot, added] = await Promise.all([first, secondOp]);
  assertAccepted(boot, BOOT_STATE, '1', 'serialized bootstrap');
  assertAccepted(added, ADD_STATE, '2', 'serialized Add');
  const addCall = ctx.trust.calls.find((entry) => entry.op === 'trust_accept_add_wasm');
  assert.equal(addCall.args[0], BOOT_STATE);
  assert.equal(addCall.args[1], LINK_WIRE);
  assert.equal(addCall.args[2], LIST_WIRE);
  assert.equal(addCall.args[3], BigInt(NOW));
  assert.equal(uniqueTrustRecord(ctx.idb).state_json, ADD_STATE);
  assert.equal(ctx.api.calls.length, 0);

  ctx.api.setHandler(async () => makeTrustResponse());
  const preview = await second.trustPreview(SUBJECT);
  assert.equal(viewPreview(preview).version, '1');
  assert.equal(ctx.api.calls.length, 1);
  assert.equal(ctx.api.calls[0].method, 'GET');
  assert.equal(ctx.api.calls[0].path, `/api/v1/users/${SUBJECT}/device-trust`);
  assert.equal(ctx.api.calls[0].timeoutMs, 4321);
  assert.equal(uniqueTrustRecord(ctx.idb).state_json, ADD_STATE);

  ctx.api.setHandler(async () => {
    throw Object.assign(new Error('request timed out'), { code: 'timeout', status: 0 });
  });
  await assert.rejects(
    second.trustPreview(SUBJECT),
    (err) => err?.code === 'timeout',
  );
  assert.equal(ctx.api.calls.length, 2);
  assert.equal(ctx.api.calls[1].timeoutMs, 4321);
  assertAccepted(await second.trustStatus(SUBJECT), ADD_STATE, '2', 'state after preview timeout');
  assertNoPrivateKeyMaterial(ctx);
});

test('session generation and account changes reject trust operations before Worker calls or writes', async () => {
  // A queued trust write must re-check the captured session after acquiring
  // the Web Lock, and must not invoke the Worker/trust engine after a logout or
  // sign-in generation change.
  {
    const ctx = makeContext();
    let releaseHolder;
    const holderGate = new Promise((resolve) => { releaseHolder = resolve; });
    const holder = ctx.locks.request(lockName(SERVER, ACCOUNT), { mode: 'exclusive' }, async () => {
      await holderGate;
    });
    const pending = ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    await until(() => ctx.locks.calls.length === 2, 'trust operation lock wait');
    assert.equal(ctx.locks.maxActive, 1);
    assert.deepEqual(ctx.locks.calls[1], { name: lockName(SERVER, ACCOUNT), mode: 'exclusive' });
    assert.equal(ctx.trust.calls.length, 0);

    ctx.session.generation = 2;
    releaseHolder();
    await holder;
    await assert.rejects(
      pending,
      (err) => err?.code === 'unauthenticated',
    );
    assert.equal(ctx.trust.calls.length, 0);
    assert.equal(trustRecordCount(ctx.idb), 0);
    assertNoPrivateKeyMaterial(ctx);
  }

  // If the signed-in account changes while the preview GET is in flight, the
  // response belongs to the old session and must be rejected before decode.
  {
    const ctx = makeContext();
    let releaseApi;
    const apiGate = new Promise((resolve) => { releaseApi = resolve; });
    ctx.api.setHandler(async () => {
      await apiGate;
      return makeTrustResponse();
    });
    const pending = ctx.identity.trustPreview(SUBJECT);
    await until(() => ctx.api.calls.length === 1, 'preview GET');
    assert.equal(ctx.api.calls[0].method, 'GET');
    assert.equal(ctx.api.calls[0].path, `/api/v1/users/${SUBJECT}/device-trust`);
    assert.ok(Number.isFinite(ctx.api.calls[0].timeoutMs) && ctx.api.calls[0].timeoutMs > 0);

    ctx.session.user.id = OTHER_ACCOUNT;
    releaseApi();
    await assert.rejects(
      pending,
      (err) => err?.code === 'unauthenticated',
    );
    assert.equal(ctx.trust.calls.length, 0);
    assert.equal(trustRecordCount(ctx.idb), 0);
    assertNoPrivateKeyMaterial(ctx);
  }
});

test('trust locks and accepted state are isolated per signed-in account', async () => {
  const idb = new FakeIndexedDB();
  const locks = new FakeLocks();
  const stateWithEntry = (entry) =>
    `{"user_id":"${SUBJECT}","version":1,"entries":["${entry}"],"challenge_tombstones":[]}`;
  const inputA = stateWithEntry('a');
  const stateA = inputA;
  const inputB = stateWithEntry('b');
  const stateB = inputB;
  const trust = makeTrustEngine({
    trustBootstrap: (stateJson) => (stateJson === inputB ? stateB : stateA),
  });
  const accountA = makeContext({
    idb,
    locks,
    trust,
    session: testSession(ACCOUNT),
  });
  const accountB = makeContext({
    idb,
    locks,
    trust,
    session: testSession(OTHER_ACCOUNT),
  });

  const bootA = await accountA.identity.trustBootstrap(SUBJECT, inputA, NOW);
  const bootB = await accountB.identity.trustBootstrap(SUBJECT, inputB, NOW);
  assertAccepted(bootA, stateA, '1', 'account A bootstrap');
  assertAccepted(bootB, stateB, '1', 'account B bootstrap');

  assert.equal(locks.calls.length, 2);
  assert.deepEqual(locks.calls[0], { name: lockName(SERVER, ACCOUNT), mode: 'exclusive' });
  assert.deepEqual(locks.calls[1], { name: lockName(SERVER, OTHER_ACCOUNT), mode: 'exclusive' });
  assert.notEqual(locks.calls[0].name, locks.calls[1].name);
  assert.equal(trustRecordCount(idb), 2);

  const statusA = await accountA.identity.trustStatus(SUBJECT);
  const statusB = await accountB.identity.trustStatus(SUBJECT);
  assertAccepted(statusA, stateA, '1', 'account A status');
  assertAccepted(statusB, stateB, '1', 'account B status');
  assert.equal(accountA.api.calls.length, 0);
  assert.equal(accountB.api.calls.length, 0);
  assertNoPrivateKeyMaterial(accountA);
  assertNoPrivateKeyMaterial(accountB);
});

test('trustKeyPackageMetadata passes exact scoped fields and five engine args without writes or network', async () => {
  const ctx = makeContext();
  await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  ctx.trust.calls.length = 0;
  const snapshot = snapshotTrust(ctx.idb);

  const result = await ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE);

  assert.deepEqual(result, { metadata_json: METADATA_JSON });
  assert.deepEqual(ctx.trust.calls, [{
    op: 'key_package_metadata_wasm',
    args: [BOOT_STATE, SUBJECT, DEVICE, KEY_PACKAGE_WIRE, BigInt(TEST_NOW / 1000)],
  }]);
  assert.equal(ctx.trust.calls[0].args.length, 5);
  assert.equal(ctx.api.calls.length, 0);
  assert.deepEqual(snapshotTrust(ctx.idb), snapshot);
  const message = ctx.harness.messages.find((entry) => entry.type === 'trustKeyPackageMetadata');
  assert.ok(message, 'trustKeyPackageMetadata must be dispatched to the Worker');
  assert.deepEqual(
    Object.keys(message).sort(),
    ['accountId', 'deviceId', 'id', 'server', 'subjectUserId', 'type', 'wire_hex'],
  );
  assert.equal(message.server, SERVER);
  assert.equal(message.accountId, ACCOUNT);
  assert.equal(message.subjectUserId, SUBJECT);
  assert.equal(message.deviceId, DEVICE);
  assert.equal(message.wire_hex, KEY_PACKAGE_WIRE);
  assertNoPrivateKeyMaterial(ctx);
});

test('trustKeyPackageMetadata rejects missing accepted state and any pending publication', async () => {
  {
    const ctx = makeContext();
    await assert.rejects(
      ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_trust_operation',
    );
    assert.equal(ctx.trust.calls.length, 0);
    assert.equal(ctx.api.calls.length, 0);
    assert.equal(trustRecordCount(ctx.idb), 0);
  }

  {
    const ctx = makeContext();
    await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    ctx.trust.calls.length = 0;
    const key = trustRecordKey(SERVER, ACCOUNT, SUBJECT);
    const pendingStore = ctx.idb.records(TRUST_DB, PENDING_STORE);
    assert.ok(pendingStore, 'pending store must exist');
    pendingStore.set(key, {
      storageKey: key,
      server: SERVER,
      accountId: ACCOUNT,
      subjectUserId: SUBJECT,
      operation: 'add',
      base_version: '1',
      version: '2',
      state_json: ADD_STATE,
      list_wire: LIST_WIRE,
      link_wire: LINK_WIRE,
    });
    const snapshot = snapshotTrust(ctx.idb);
    await assert.rejects(
      ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_trust_operation',
    );
    assert.equal(ctx.trust.calls.length, 0);
    assert.equal(ctx.api.calls.length, 0);
    assert.deepEqual(snapshotTrust(ctx.idb), snapshot);
    assertNoPrivateKeyMaterial(ctx);
  }
});

test('trustKeyPackageMetadata validates wire and device before Worker dispatch', async () => {
  const ctx = makeContext();
  await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  ctx.trust.calls.length = 0;
  const snapshot = snapshotTrust(ctx.idb);
  const badWires = [
    ['empty', ''],
    ['odd', 'abc'],
    ['uppercase', 'AB'],
    ['non-hex', '0g'],
    ['oversized', 'ab'.repeat(16385)],
    ['null', null],
    ['undefined', undefined],
    ['number', 123],
  ];
  for (const [label, wire] of badWires) {
    await assert.rejects(
      ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, wire),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_trust_operation',
      label,
    );
    assert.equal(ctx.trust.calls.length, 0, label);
    assert.equal(ctx.api.calls.length, 0, label);
    assert.deepEqual(snapshotTrust(ctx.idb), snapshot, label);
  }
  await assert.rejects(
    ctx.identity.trustKeyPackageMetadata(SUBJECT, 'not-a-uuid', KEY_PACKAGE_WIRE),
    (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_input',
  );
  assert.equal(ctx.trust.calls.length, 0);
  assert.equal(
    ctx.harness.messages.some((entry) => entry.type === 'trustKeyPackageMetadata'),
    false,
  );
  assertNoPrivateKeyMaterial(ctx);
});

test('trustKeyPackageMetadata rejects malformed, duplicate, noncanonical or out-of-scope metadata', async () => {
  const cases = [
    ['not json', '{'],
    ['null', 'null'],
    ['array', '[]'],
    ['missing field', METADATA_JSON.replace(',"last_resort":false', '')],
    ['extra field', METADATA_JSON.replace(/\}$/, ',"extra":1}')],
    ['duplicate field', METADATA_JSON.replace('"last_resort":false', '"last_resort":false,"last_resort":false')],
    ['whitespace', METADATA_JSON.replace('{', '{ ')],
    ['alternate timestamp name', METADATA_JSON.replace('"not_before"', '"notBefore"')],
    ['noncanonical field order', METADATA_JSON.replace(
      `"ref":"${KEY_PACKAGE_REF}","user_id":"${SUBJECT}"`,
      `"user_id":"${SUBJECT}","ref":"${KEY_PACKAGE_REF}"`,
    )],
    ['uppercase ref', metadataJson({ ref: KEY_PACKAGE_REF.toUpperCase() })],
    ['noncanonical subject uuid', metadataJson({ user_id: SUBJECT.toUpperCase() })],
    ['nil device uuid', metadataJson({ device_id: '00000000-0000-0000-0000-000000000000' })],
    ['wrong user scope', metadataJson({ user_id: OTHER_ACCOUNT })],
    ['wrong device scope', metadataJson({ device_id: OTHER_ACCOUNT })],
    ['wrong trust version', metadataJson({ trust_version: '2' })],
    ['zero trust version', metadataJson({ trust_version: '0' })],
    ['wrong ciphersuite', metadataJson({ ciphersuite: 2 })],
    ['negative timestamp', metadataJson({ not_before: '-1' })],
    ['leading-zero timestamp', metadataJson({ not_after: '01766059300' })],
    ['oversized timestamp', metadataJson({ not_after: '18446744073709551616' })],
    ['wrong last_resort type', METADATA_JSON.replace('"last_resort":false', '"last_resort":"false"')],
  ];
  for (const [label, value] of cases) {
    const trust = makeTrustEngine({ keyPackageMetadata: () => value });
    const ctx = makeContext({ trust });
    await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    const snapshot = snapshotTrust(ctx.idb);
    await assert.rejects(
      ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_trust_operation',
      label,
    );
    assert.equal(ctx.api.calls.length, 0, label);
    assert.deepEqual(snapshotTrust(ctx.idb), snapshot, label);
  }
});

test('trustKeyPackageMetadata rejects invalid injected Worker clocks before engine calls', async () => {
  const invalidClocks = [
    ['negative', () => -1],
    ['NaN', () => Number.NaN],
    ['infinite', () => Number.POSITIVE_INFINITY],
    ['non-number', () => '1766059200000'],
    ['throwing', () => { throw new Error('clock failure'); }],
  ];
  for (const [label, clock] of invalidClocks) {
    const ctx = makeContext({ workerOptions: { now: clock } });
    await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    ctx.trust.calls.length = 0;
    await assert.rejects(
      ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_trust_operation',
      label,
    );
    assert.equal(ctx.trust.calls.length, 0, label);
    assert.equal(ctx.api.calls.length, 0, label);
  }
});

test('main validates malformed or wrong-scope Worker metadata replies', async () => {
  const replies = [
    ['malformed reply metadata', '{'],
    ['noncanonical reply metadata', METADATA_JSON.replace('{', '{ ')],
    ['wrong reply scope', metadataJson({ device_id: OTHER_ACCOUNT })],
  ];
  for (const [label, metadata] of replies) {
    const ctx = makeContext({
      workerOptions: {
        tamper: async (message, handler) => {
          const reply = await handler(message);
          if (message.type === 'trustKeyPackageMetadata' && reply?.ok === true) {
            return { id: reply.id, ok: true, result: { metadata_json: metadata } };
          }
          return reply;
        },
      },
    });
    await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    ctx.trust.calls.length = 0;
    await assert.rejects(
      ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE),
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'worker_protocol',
      label,
    );
    assert.equal(ctx.api.calls.length, 0, label);
    assert.equal(trustRecordCount(ctx.idb), 1, label);
  }
});

test('trustKeyPackageMetadata rejects accepted, pending or missing snapshot changes during the engine call', async () => {
  for (const change of ['accepted', 'pending', 'removed']) {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const trust = makeTrustEngine({
      keyPackageMetadata: async () => {
        await gate;
        return METADATA_JSON;
      },
    });
    const ctx = makeContext({ trust });
    await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    ctx.trust.calls.length = 0;
    const key = trustRecordKey(SERVER, ACCOUNT, SUBJECT);
    const pending = ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE);
    await until(
      () => ctx.trust.calls.some((entry) => entry.op === 'key_package_metadata_wasm'),
      'metadata engine call',
    );
    const acceptedStore = ctx.idb.records(TRUST_DB, TRUST_STORE);
    if (change === 'accepted') {
      acceptedStore.set(key, {
        ...acceptedStore.get(key),
        version: '2',
        state_json: ADD_STATE,
      });
    } else if (change === 'pending') {
      ctx.idb.records(TRUST_DB, PENDING_STORE).set(key, {
        storageKey: key,
        server: SERVER,
        accountId: ACCOUNT,
        subjectUserId: SUBJECT,
        operation: 'add',
        base_version: '1',
        version: '2',
        state_json: ADD_STATE,
        list_wire: LIST_WIRE,
        link_wire: LINK_WIRE,
      });
    } else {
      acceptedStore.delete(key);
    }
    release();
    await assert.rejects(
      pending,
      (err) => err?.name === 'DeviceIdentityError' && err.code === 'invalid_trust_operation',
      change,
    );
    assert.equal(ctx.api.calls.length, 0, change);
  }
});

test('trustKeyPackageMetadata rejects queued or in-flight operations after session generation changes', async () => {
  {
    const ctx = makeContext();
    let releaseHolder;
    const holderGate = new Promise((resolve) => { releaseHolder = resolve; });
    const holder = ctx.locks.request(lockName(SERVER, ACCOUNT), { mode: 'exclusive' }, async () => {
      await holderGate;
    });
    const pending = ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE);
    await until(() => ctx.locks.calls.length === 2, 'metadata lock wait');
    ctx.session.generation = 2;
    releaseHolder();
    await holder;
    await assert.rejects(pending, (err) => err?.code === 'unauthenticated');
    assert.equal(ctx.trust.calls.length, 0);
    assert.equal(ctx.api.calls.length, 0);
    assert.equal(trustRecordCount(ctx.idb), 0);
    assertNoPrivateKeyMaterial(ctx);
  }

  {
    let releaseEngine;
    const engineGate = new Promise((resolve) => { releaseEngine = resolve; });
    const trust = makeTrustEngine({
      keyPackageMetadata: async () => {
        await engineGate;
        return METADATA_JSON;
      },
    });
    const ctx = makeContext({ trust });
    await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
    ctx.trust.calls.length = 0;
    const pending = ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE);
    await until(
      () => ctx.trust.calls.some((entry) => entry.op === 'key_package_metadata_wasm'),
      'metadata engine in flight',
    );
    ctx.session.generation = 2;
    releaseEngine();
    await assert.rejects(pending, (err) => err?.code === 'unauthenticated');
    assert.equal(ctx.api.calls.length, 0);
    assert.equal(uniqueTrustRecord(ctx.idb).state_json, BOOT_STATE);
    assertNoPrivateKeyMaterial(ctx);
  }
});

test('missing key_package_metadata_wasm export fails only trustKeyPackageMetadata', async () => {
  const trust = makeTrustEngine();
  delete trust.trustEngine.key_package_metadata_wasm;
  const ctx = makeContext({ trust });
  const boot = await ctx.identity.trustBootstrap(SUBJECT, BOOT_INPUT, NOW);
  assertAccepted(boot, BOOT_STATE, '1', 'bootstrap without new export');
  const snapshot = snapshotTrust(ctx.idb);
  await assert.rejects(
    ctx.identity.trustKeyPackageMetadata(SUBJECT, DEVICE, KEY_PACKAGE_WIRE),
    (err) => err?.name === 'DeviceIdentityError' && err.code === 'trust_unavailable',
  );
  assert.equal(ctx.api.calls.length, 0);
  assert.deepEqual(snapshotTrust(ctx.idb), snapshot);
  const added = await ctx.identity.trustAcceptAdd(SUBJECT, LIST_WIRE, LINK_WIRE, NOW);
  assertAccepted(added, ADD_STATE, '2', 'existing operation after missing export');
  assert.equal(ctx.api.calls.length, 0);
  assertNoPrivateKeyMaterial(ctx);
});
