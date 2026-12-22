import { test } from 'node:test';
import assert from 'node:assert/strict';

import { DeviceIdentity } from '../static/app/device-identity.mjs';
import { ApiError } from '../static/app/http.mjs';
import {
  FakeIndexedDB,
  FakeLocks,
  fakeDeviceApi,
  makeTestCrypto,
  makeWorkerHarness,
} from './device-fakes.mjs';

const SERVER = 'https://vault.example';
const ACCOUNT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const LIST_WIRE = 'deadbeef';
const LINK_WIRE = 'c0ffee';
const UPDATED_AT = '2026-12-18T12:00:00Z';
const V1 = `{"user_id":"${ACCOUNT}","version":1,"entries":[],"challenge_tombstones":[]}`;
const V2 = `{"user_id":"${ACCOUNT}","version":2,"entries":[],"challenge_tombstones":[]}`;
const PENDING = {
  kind: 'pending',
  operation: 'add',
  base_version: '1',
  version: '2',
  state_json: V2,
  list_wire: LIST_WIRE,
  link_wire: LINK_WIRE,
};
const PUBLICATION = {
  operation: 'add',
  unsignedListJson: '{"user_id":"unsigned"}',
  peerListSignatures: [],
  unsignedLinkJson: '{"user_id":"unsigned"}',
  peerLinkSignatures: { new_signature: '00'.repeat(64) },
  localLinkRole: 'old',
  now: '1800000100',
};

function remote(body) {
  return {
    user_id: ACCOUNT,
    version: body.version,
    list_wire: body.list_wire,
    link_wire: body.link_wire,
    updated_at: UPDATED_AT,
  };
}

function makeContext(apiHandler) {
  const idb = new FakeIndexedDB();
  const locks = new FakeLocks();
  const cryptoBundle = makeTestCrypto();
  const api = fakeDeviceApi(apiHandler);
  const session = { generation: 1, user: { id: ACCOUNT, username: 'alice' } };
  let pending = null;
  let accepted = { kind: 'accepted', state_json: V1, version: '1' };
  let prepareCount = 0;
  let commitCount = 0;
  let failCommit = false;
  const harness = makeWorkerHarness({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    tamper: async (message, handler) => {
      if (message.type === 'trustInspectPending') {
        return { id: message.id, ok: true, result: pending ?? { kind: 'none' } };
      }
      if (message.type === 'trustPreparePublication') {
        prepareCount++;
        pending = { ...PENDING };
        return { id: message.id, ok: true, result: pending };
      }
      if (message.type === 'trustCommitPublication') {
        commitCount++;
        if (failCommit) {
          failCommit = false;
          return { id: message.id, ok: false, error: { code: 'storage_error' } };
        }
        assert.equal(message.base_version, pending?.base_version);
        assert.equal(message.version, pending?.version);
        assert.equal(message.list_wire, pending?.list_wire);
        assert.equal(message.link_wire, pending?.link_wire);
        accepted = { kind: 'accepted', state_json: pending.state_json, version: pending.version };
        pending = null;
        return { id: message.id, ok: true, result: accepted };
      }
      if (message.type === 'trustInspect') {
        return { id: message.id, ok: true, result: accepted };
      }
      return handler(message);
    },
  });
  const identity = new DeviceIdentity({
    api,
    session,
    server: SERVER,
    WorkerCtor: harness.Worker,
    locks,
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    requestTimeoutMs: 5000,
  });
  return {
    identity,
    api,
    locks,
    harness,
    get pending() { return pending; },
    get accepted() { return accepted; },
    get prepareCount() { return prepareCount; },
    get commitCount() { return commitCount; },
    failNextCommit() { failCommit = true; },
  };
}

test('trustPublish prepares exact pending bytes, PUTs them and commits the returned state', async () => {
  const bodies = [];
  const ctx = makeContext(async (call) => {
    assert.equal(call.method, 'PUT');
    assert.equal(call.path, '/api/v1/devices/trust');
    bodies.push(call.body);
    return remote(call.body);
  });
  const result = await ctx.identity.trustPublish(ACCOUNT, PUBLICATION);
  assert.deepEqual(result, { kind: 'accepted', state_json: V2, version: '2' });
  assert.deepEqual(bodies, [{ version: 2, list_wire: LIST_WIRE, link_wire: LINK_WIRE }]);
  assert.equal(ctx.prepareCount, 1);
  assert.equal(ctx.commitCount, 1);
  assert.equal(ctx.pending, null);
  assert.equal(ctx.locks.maxActive, 1);
});

test('lost PUT response reconciles only the exact pending publication through GET', async () => {
  let stored;
  let gets = 0;
  const bodies = [];
  const ctx = makeContext(async (call) => {
    if (call.method === 'PUT') {
      bodies.push(call.body);
      stored = remote(call.body);
      throw new ApiError(0, 'network', 'lost response');
    }
    gets++;
    assert.equal(call.method, 'GET');
    return stored;
  });
  const result = await ctx.identity.trustPublish(ACCOUNT, PUBLICATION);
  assert.equal(result.version, '2');
  assert.equal(gets, 1);
  assert.equal(ctx.commitCount, 1);
  assert.equal(ctx.pending, null);
  assert.equal(bodies.length, 1);
});

test('a different remote state after a lost response and a server conflict never advance accepted state', async () => {
  for (const mode of ['different', 'conflict']) {
    let gets = 0;
    const ctx = makeContext(async (call) => {
      if (call.method === 'PUT') {
        if (mode === 'conflict') throw new ApiError(409, 'already_exists', 'conflict');
        throw new ApiError(0, 'timeout', 'lost response');
      }
      gets++;
      return { ...remote({ version: 3, list_wire: '00', link_wire: LINK_WIRE }) };
    });
    await assert.rejects(ctx.identity.trustPublish(ACCOUNT, PUBLICATION));
    assert.equal(ctx.accepted.version, '1');
    assert.deepEqual(ctx.pending, PENDING);
    assert.equal(ctx.commitCount, 0);
    assert.equal(gets, mode === 'different' ? 1 : 0);
    const pending = await ctx.identity.trustPendingStatus(ACCOUNT);
    assert.deepEqual(pending, PENDING);
  }
});

test('commit failure after a successful PUT keeps pending and explicit retry sends identical bytes', async () => {
  const bodies = [];
  const ctx = makeContext(async (call) => {
    assert.equal(call.method, 'PUT');
    bodies.push(call.body);
    return remote(call.body);
  });
  ctx.failNextCommit();
  await assert.rejects(
    ctx.identity.trustPublish(ACCOUNT, PUBLICATION),
    (error) => error?.code === 'storage_error',
  );
  assert.equal(ctx.accepted.version, '1');
  assert.deepEqual(ctx.pending, PENDING);
  const result = await ctx.identity.trustRetryPublication(ACCOUNT);
  assert.equal(result.version, '2');
  assert.equal(ctx.prepareCount, 1);
  assert.equal(ctx.commitCount, 2);
  assert.equal(bodies.length, 2);
  assert.deepEqual(bodies[0], bodies[1]);
  assert.equal(ctx.pending, null);
});
