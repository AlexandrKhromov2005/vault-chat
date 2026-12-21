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
const ADD_STATE = canonicalState(SUBJECT, '9007199254740995');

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
      version: '9007199254740995',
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
      version: '9007199254740995',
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
