import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createDeviceIdentityWorkerHandler } from '../static/app/device-identity-worker.mjs';
import { FakeIndexedDB, makeTestCrypto } from './device-fakes.mjs';

const SERVER = 'https://vault.example';
const OTHER_SERVER = 'https://other.example';
const ACCOUNT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const OTHER_ACCOUNT = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const SUBJECT = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const OTHER_SUBJECT = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const TEST_NOW = Date.parse('2026-12-18T12:00:00Z');
const NOW = '1766059200';
const LIST_WIRE = 'deadbeef';
const LINK_WIRE = 'c0ffee';

const TRUST_DB = 'vault-device-trust';
const TRUST_STORE = 'accepted';

const LIST_JSON = '{"decoded":"device-list"}';
const LINK_JSON = '{"decoded":"device-link"}';

const canonicalState = (subjectUserId, version) =>
  `{"user_id":"${subjectUserId}","version":${version},"entries":[],"challenge_tombstones":[]}`;

// Canonical synthetic text above Number.MAX_SAFE_INTEGER proves the Worker
// treats u64 versions as text and never parses/re-serializes opaque state.
const BOOT_INPUT = canonicalState(SUBJECT, '1');
const BOOT_STATE = canonicalState(SUBJECT, '9007199254740993');
const ADD_STATE = canonicalState(SUBJECT, '9007199254740994');
const UPDATE_STATE = canonicalState(SUBJECT, '9007199254740995');

const DEVICE_DB = 'vault-device-identity';
const DEVICE_STORE = 'identities';
const DEVICE_DB_VERSION = 1;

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
        : UPDATE_STATE;
    },
  };
  return { calls, trustEngine };
}

function makeHandler({ idb = new FakeIndexedDB(), fake = makeTrustEngine() } = {}) {
  const cryptoBundle = makeTestCrypto();
  const handler = createDeviceIdentityWorkerHandler({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    now: () => TEST_NOW,
    trustEngine: fake.trustEngine,
  });
  return { idb, handler, calls: fake.calls, trustEngine: fake.trustEngine };
}

const trustRecords = (idb) => idb.records(TRUST_DB, TRUST_STORE);
const trustRecordCount = (idb) => trustRecords(idb)?.size ?? 0;

function containsExactString(value, expected) {
  if (typeof value === 'string') return value === expected;
  if (value === null || typeof value !== 'object') return false;
  return Object.values(value).some((item) => containsExactString(item, expected));
}

function storedStates(idb) {
  const records = trustRecords(idb);
  return records ? [...records.values()] : [];
}

test('trustPreview decodes list wire without a link and leaves no accepted state', async () => {
  const { idb, handler, calls } = makeHandler();
  const reply = await handler({
    id: 'preview-list',
    type: 'trustPreview',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    list_wire: LIST_WIRE,
  });
  assert.deepEqual(reply, {
    id: 'preview-list',
    ok: true,
    result: { list_json: LIST_JSON, link_json: null },
  });
  assert.deepEqual(calls, [{ op: 'decode_device_list_wasm', args: [LIST_WIRE] }]);
  assert.equal(trustRecordCount(idb), 0);
});

test('trustPreview decodes both wires but never creates accepted trust state', async () => {
  const { idb, handler, calls } = makeHandler();
  const reply = await handler({
    id: 'preview-link',
    type: 'trustPreview',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    list_wire: LIST_WIRE,
    link_wire: LINK_WIRE,
  });
  assert.deepEqual(reply, {
    id: 'preview-link',
    ok: true,
    result: { list_json: LIST_JSON, link_json: LINK_JSON },
  });
  assert.equal(calls.length, 2);
  assert.deepEqual(calls.find((call) => call.op === 'decode_device_list_wasm'), {
    op: 'decode_device_list_wasm',
    args: [LIST_WIRE],
  });
  assert.deepEqual(calls.find((call) => call.op === 'decode_device_link_wasm'), {
    op: 'decode_device_link_wasm',
    args: [LINK_WIRE],
  });
  assert.equal(trustRecordCount(idb), 0);
  const inspect = await handler({
    id: 'preview-inspect',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspect, { id: 'preview-inspect', ok: true, result: { kind: 'none' } });
});

test('trustBootstrap persists exact opaque bootstrap text and trustInspect returns it unchanged', async () => {
  const { idb, handler, calls } = makeHandler();
  const bootstrap = await handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.deepEqual(bootstrap, {
    id: 'bootstrap',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: BOOT_STATE,
      version: '9007199254740993',
    },
  });
  assert.deepEqual(calls, [{ op: 'trust_bootstrap_wasm', args: [BOOT_INPUT] }]);
  assert.equal(trustRecordCount(idb), 1);
  assert.equal(storedStates(idb).some((record) => containsExactString(record, BOOT_STATE)), true);
  assert.equal(storedStates(idb).some((record) => containsExactString(record, BOOT_INPUT)), false);

  const inspect = await handler({
    id: 'inspect',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspect, {
    id: 'inspect',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: BOOT_STATE,
      version: '9007199254740993',
    },
  });
});

test('trustAcceptAdd loads accepted state, passes BigInt now and persists exact returned text', async () => {
  const { idb, handler, calls } = makeHandler();
  await handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  calls.length = 0;

  const reply = await handler({
    id: 'accept',
    type: 'trustAcceptAdd',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    link_wire: LINK_WIRE,
    list_wire: LIST_WIRE,
    now: NOW,
  });
  assert.deepEqual(reply, {
    id: 'accept',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: ADD_STATE,
      version: '9007199254740994',
    },
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].op, 'trust_accept_add_wasm');
  assert.deepEqual(calls[0].args.slice(0, 3), [BOOT_STATE, LINK_WIRE, LIST_WIRE]);
  assert.equal(typeof calls[0].args[3], 'bigint');
  assert.equal(calls[0].args[3], BigInt(NOW));

  assert.equal(trustRecordCount(idb), 1);
  assert.equal(storedStates(idb).some((record) => containsExactString(record, ADD_STATE)), true);
  assert.equal(storedStates(idb).some((record) => containsExactString(record, BOOT_STATE)), false);

  const inspect = await handler({
    id: 'inspect',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspect, {
    id: 'inspect',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: ADD_STATE,
      version: '9007199254740994',
    },
  });
});

test('trust state is isolated by server, account and subject user id', async () => {
  const stateA = canonicalState(SUBJECT, '9007199254740993');
  const stateB = canonicalState(OTHER_SUBJECT, '14');
  const inputA = canonicalState(SUBJECT, '1');
  const inputB = canonicalState(OTHER_SUBJECT, '1');
  const fake = makeTrustEngine({
    trustBootstrap: (input) => (input === inputB ? stateB : stateA),
  });
  const { idb, handler } = makeHandler({ fake });

  const bootstrapA = await handler({
    id: 'boot-a',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: inputA,
    now: NOW,
  });
  assert.deepEqual(bootstrapA.result, {
    kind: 'accepted',
    state_json: stateA,
    version: '9007199254740993',
  });

  for (const [label, fields] of [
    ['other-subject', { server: SERVER, accountId: ACCOUNT, subjectUserId: OTHER_SUBJECT }],
    ['other-account', { server: SERVER, accountId: OTHER_ACCOUNT, subjectUserId: SUBJECT }],
    ['other-server', { server: OTHER_SERVER, accountId: ACCOUNT, subjectUserId: SUBJECT }],
  ]) {
    const inspect = await handler({
      id: `inspect-${label}`,
      type: 'trustInspect',
      ...fields,
    });
    assert.deepEqual(inspect, { id: `inspect-${label}`, ok: true, result: { kind: 'none' } }, label);
  }

  const bootstrapB = await handler({
    id: 'boot-b',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: OTHER_SUBJECT,
    state_json: inputB,
    now: NOW,
  });
  assert.deepEqual(bootstrapB.result, {
    kind: 'accepted',
    state_json: stateB,
    version: '14',
  });

  const inspectA = await handler({
    id: 'inspect-a',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspectA.result, {
    kind: 'accepted',
    state_json: stateA,
    version: '9007199254740993',
  });
  const inspectB = await handler({
    id: 'inspect-b',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: OTHER_SUBJECT,
  });
  assert.deepEqual(inspectB.result, {
    kind: 'accepted',
    state_json: stateB,
    version: '14',
  });
  assert.equal(trustRecordCount(idb), 2);
});

test('failed trustAcceptAdd write returns storage_error and does not advance accepted state', async () => {
  const { idb, handler, calls, trustEngine } = makeHandler();
  const bootstrap = await handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.equal(bootstrap.ok, true);
  assert.equal(trustRecordCount(idb), 1);

  idb.failWrites = true;
  const failed = await handler({
    id: 'accept-fails',
    type: 'trustAcceptAdd',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    link_wire: LINK_WIRE,
    list_wire: LIST_WIRE,
    now: NOW,
  });
  assert.deepEqual(failed, {
    id: 'accept-fails',
    ok: false,
    error: { code: 'storage_error' },
  });
  assert.equal(trustRecordCount(idb), 1);
  assert.equal(storedStates(idb).some((record) => containsExactString(record, BOOT_STATE)), true);
  assert.equal(storedStates(idb).some((record) => containsExactString(record, ADD_STATE)), false);

  idb.failWrites = false;
  const inspect = await handler({
    id: 'inspect-after-failure',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspect, {
    id: 'inspect-after-failure',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: BOOT_STATE,
      version: '9007199254740993',
    },
  });

  const fresh = makeHandler({ idb, fake: { calls, trustEngine } });
  const freshInspect = await fresh.handler({
    id: 'fresh-inspect',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(freshInspect, {
    id: 'fresh-inspect',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: BOOT_STATE,
      version: '9007199254740993',
    },
  });
});

test('trustAcceptRevokeOrUpdate loads accepted state, passes BigInt now and persists exact returned text', async () => {
  const { idb, handler, calls } = makeHandler();
  const bootstrap = await handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.equal(bootstrap.ok, true);
  const add = await handler({
    id: 'add-before-revoke',
    type: 'trustAcceptAdd',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    link_wire: LINK_WIRE,
    list_wire: LIST_WIRE,
    now: NOW,
  });
  assert.equal(add.ok, true);
  calls.length = 0;

  const reply = await handler({
    id: 'accept-revoke',
    type: 'trustAcceptRevokeOrUpdate',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    list_wire: LIST_WIRE,
    now: NOW,
  });
  assert.deepEqual(reply, {
    id: 'accept-revoke',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: UPDATE_STATE,
      version: '9007199254740995',
    },
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].op, 'trust_accept_revoke_or_update_wasm');
  assert.deepEqual(calls[0].args.slice(0, 2), [ADD_STATE, LIST_WIRE]);
  assert.equal(typeof calls[0].args[2], 'bigint');
  assert.equal(calls[0].args[2], BigInt(NOW));
  assert.deepEqual(
    storedStates(idb).map((record) => record.state_json),
    [UPDATE_STATE],
  );

  const inspect = await handler({
    id: 'inspect-revoke',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspect, {
    id: 'inspect-revoke',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: UPDATE_STATE,
      version: '9007199254740995',
    },
  });
});

test('trustAcceptAdd rejects malformed, uppercase, oversized wires and invalid now before engine calls or writes', async () => {
  const { idb, handler, calls } = makeHandler();
  const bootstrap = await handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.equal(bootstrap.ok, true);
  calls.length = 0;
  const recordBefore = storedStates(idb)[0];

  const oversizedWire = '00'.repeat(65536 + 1);
  const invalidCases = [
    ['malformed-list', { list_wire: 'zz' }],
    ['odd-length-list', { list_wire: 'abc' }],
    ['malformed-link', { link_wire: 'zz' }],
    ['uppercase-list', { list_wire: LIST_WIRE.toUpperCase() }],
    ['uppercase-link', { link_wire: LINK_WIRE.toUpperCase() }],
    ['oversized-list', { list_wire: oversizedWire }],
    ['oversized-link', { link_wire: oversizedWire }],
    ['empty-now', { now: '' }],
    ['leading-zero-now', { now: '01' }],
    ['negative-now', { now: '-1' }],
    ['overflow-now', { now: '18446744073709551616' }],
    ['malformed-now', { now: '12x' }],
  ];

  for (const [label, overrides] of invalidCases) {
    const id = `reject-add-${label}`;
    const reply = await handler({
      id,
      type: 'trustAcceptAdd',
      server: SERVER,
      accountId: ACCOUNT,
      subjectUserId: SUBJECT,
      link_wire: LINK_WIRE,
      list_wire: LIST_WIRE,
      now: NOW,
      ...overrides,
    });
    assert.deepEqual(reply, {
      id,
      ok: false,
      error: { code: 'invalid_trust_operation' },
    }, label);
    assert.equal(calls.length, 0, label);
    assert.equal(storedStates(idb).length, 1, label);
    assert.equal(storedStates(idb)[0], recordBefore, label);
    assert.equal(storedStates(idb)[0].state_json, BOOT_STATE, label);
  }
});

test('trustAcceptRevokeOrUpdate rejects malformed, uppercase, oversized wire and invalid now before engine calls or writes', async () => {
  const { idb, handler, calls } = makeHandler();
  const bootstrap = await handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.equal(bootstrap.ok, true);
  calls.length = 0;
  const recordBefore = storedStates(idb)[0];

  const oversizedWire = '00'.repeat(65536 + 1);
  const invalidCases = [
    ['malformed-wire', { list_wire: 'zz' }],
    ['odd-length-wire', { list_wire: 'abc' }],
    ['uppercase-wire', { list_wire: LIST_WIRE.toUpperCase() }],
    ['oversized-wire', { list_wire: oversizedWire }],
    ['empty-now', { now: '' }],
    ['leading-zero-now', { now: '01' }],
    ['negative-now', { now: '-1' }],
    ['overflow-now', { now: '18446744073709551616' }],
    ['malformed-now', { now: '12x' }],
  ];

  for (const [label, overrides] of invalidCases) {
    const id = `reject-revoke-${label}`;
    const reply = await handler({
      id,
      type: 'trustAcceptRevokeOrUpdate',
      server: SERVER,
      accountId: ACCOUNT,
      subjectUserId: SUBJECT,
      list_wire: LIST_WIRE,
      now: NOW,
      ...overrides,
    });
    assert.deepEqual(reply, {
      id,
      ok: false,
      error: { code: 'invalid_trust_operation' },
    }, label);
    assert.equal(calls.length, 0, label);
    assert.equal(storedStates(idb).length, 1, label);
    assert.equal(storedStates(idb)[0], recordBefore, label);
    assert.equal(storedStates(idb)[0].state_json, BOOT_STATE, label);
  }
});

test('concurrent trustAcceptAdd from two handlers lets one base-version transition win and rejects the loser', async () => {
  const idb = new FakeIndexedDB();
  const first = makeHandler({ idb });
  const second = makeHandler({ idb });
  const bootstrap = await first.handler({
    id: 'bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.equal(bootstrap.ok, true);

  const [replyA, replyB] = await Promise.all([
    first.handler({
      id: 'accept-a',
      type: 'trustAcceptAdd',
      server: SERVER,
      accountId: ACCOUNT,
      subjectUserId: SUBJECT,
      link_wire: LINK_WIRE,
      list_wire: LIST_WIRE,
      now: NOW,
    }),
    second.handler({
      id: 'accept-b',
      type: 'trustAcceptAdd',
      server: SERVER,
      accountId: ACCOUNT,
      subjectUserId: SUBJECT,
      link_wire: LINK_WIRE,
      list_wire: LIST_WIRE,
      now: NOW,
    }),
  ]);
  const accepted = [replyA, replyB].filter((reply) => reply.ok);
  const rejected = [replyA, replyB].filter((reply) => !reply.ok);
  assert.equal(accepted.length, 1);
  assert.equal(rejected.length, 1);
  assert.deepEqual(accepted[0].result, {
    kind: 'accepted',
    state_json: ADD_STATE,
    version: '9007199254740994',
  });
  assert.deepEqual(rejected[0].error, { code: 'invalid_trust_operation' });
  assert.deepEqual(
    storedStates(idb).map((record) => record.state_json),
    [ADD_STATE],
  );

  const inspect = await second.handler({
    id: 'inspect-concurrent',
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  });
  assert.deepEqual(inspect, {
    id: 'inspect-concurrent',
    ok: true,
    result: {
      kind: 'accepted',
      state_json: ADD_STATE,
      version: '9007199254740994',
    },
  });
});

test('trust operations leave vault-device-identity DB version and identity record untouched', async () => {
  const idb = new FakeIndexedDB();
  const { handler } = makeHandler({ idb });
  const created = await handler({
    id: 'ensure',
    type: 'ensureIdentity',
    server: SERVER,
    accountId: ACCOUNT,
  });
  assert.equal(created.ok, true);
  assert.equal(created.result.kind, 'identity');

  const deviceDb = idb.databases.get(DEVICE_DB);
  assert.ok(deviceDb);
  assert.equal(deviceDb.version, DEVICE_DB_VERSION);
  assert.deepEqual([...deviceDb.stores.keys()], [DEVICE_STORE]);
  const identityRecords = idb.records(DEVICE_DB, DEVICE_STORE);
  assert.equal(identityRecords.size, 1);
  const identityKey = [...identityRecords.keys()][0];
  const identityRecord = identityRecords.get(identityKey);
  const identityPrivateKey = identityRecord.keyPair.privateKey;
  const identityPublicKey = identityRecord.keyPair.publicKey;
  const snapshotIdentity = (record) => ({
    storageKey: record.storageKey,
    version: record.version,
    server: record.server,
    accountId: record.accountId,
    deviceId: record.deviceId,
    publicKey: record.publicKey,
    fingerprint: record.fingerprint,
    state: record.state,
    createdAt: record.createdAt,
  });
  const identityBefore = snapshotIdentity(identityRecord);

  const assertIdentityUntouched = (label) => {
    const currentDb = idb.databases.get(DEVICE_DB);
    assert.equal(currentDb?.version, DEVICE_DB_VERSION, label);
    assert.deepEqual([...currentDb.stores.keys()], [DEVICE_STORE], label);
    const records = idb.records(DEVICE_DB, DEVICE_STORE);
    assert.equal(records?.size, 1, label);
    const record = records.get(identityKey);
    assert.equal(record, identityRecord, label);
    assert.deepEqual(snapshotIdentity(record), identityBefore, label);
    assert.equal(record.keyPair.privateKey, identityPrivateKey, label);
    assert.equal(record.keyPair.publicKey, identityPublicKey, label);
    assert.equal(record.keyPair.privateKey.extractable, false, label);
  };
  assertIdentityUntouched('after identity creation');

  const preview = await handler({
    id: 'trust-preview',
    type: 'trustPreview',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    list_wire: LIST_WIRE,
    link_wire: LINK_WIRE,
  });
  assert.equal(preview.ok, true);
  assertIdentityUntouched('after trustPreview');

  const bootstrap = await handler({
    id: 'trust-bootstrap',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: BOOT_INPUT,
    now: NOW,
  });
  assert.equal(bootstrap.ok, true);
  assertIdentityUntouched('after trustBootstrap');

  const add = await handler({
    id: 'trust-add',
    type: 'trustAcceptAdd',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    link_wire: LINK_WIRE,
    list_wire: LIST_WIRE,
    now: NOW,
  });
  assert.equal(add.ok, true);
  assertIdentityUntouched('after trustAcceptAdd');

  await handler({
    id: 'trust-revoke',
    type: 'trustAcceptRevokeOrUpdate',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    list_wire: LIST_WIRE,
    now: NOW,
  });
  assertIdentityUntouched('after trustAcceptRevokeOrUpdate');

  const identityInspect = await handler({
    id: 'inspect-identity',
    type: 'inspectIdentity',
    server: SERVER,
    accountId: ACCOUNT,
  });
  assert.deepEqual(identityInspect, {
    id: 'inspect-identity',
    ok: true,
    result: {
      kind: 'identity',
      state: 'local',
      deviceId: created.result.deviceId,
      publicKey: created.result.publicKey,
      fingerprint: created.result.fingerprint,
    },
  });
});
