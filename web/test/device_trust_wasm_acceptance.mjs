import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { createDeviceIdentityWorkerHandler } from '../static/app/device-identity-worker.mjs';
import { FakeIndexedDB, makeTestCrypto } from './device-fakes.mjs';

const SERVER = 'https://vault.example';
const ACCOUNT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const TRUST_DB = 'vault-device-trust';
const TRUST_STORE = 'accepted';

const deviceVector = JSON.parse(readFileSync(
  new URL('../../interop/e2ee/test-vectors/device-identity.json', import.meta.url),
  'utf8',
));
const withoutWireHex = ({ wire_hex: _wireHex, ...value }) => value;
const flipHex = (value) => `${value.slice(0, -2)}${value.slice(-2) === '00' ? '01' : '00'}`;

test('real WASM trust engine drives exact bootstrap, Add and Revoke/Update states through the Worker', async () => {
  const imported = await import('../../interop/e2ee/pkg/vault_e2ee.js');
  const pkg = imported.default ?? imported;

  const idb = new FakeIndexedDB();
  const cryptoBundle = makeTestCrypto();
  const handler = createDeviceIdentityWorkerHandler({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    now: () => Date.parse('2026-12-18T12:00:00Z'),
    trustEngine: pkg,
  });

  const subjectUserId = deviceVector.user_id;
  const now = String(deviceVector.now);
  const bootstrapV1 = JSON.stringify({
    user_id: subjectUserId,
    version: 1,
    entries: [{
      device_id: deviceVector.old_device_id,
      public_key: deviceVector.old_public_key,
      revoked: false,
    }],
    challenge_tombstones: [],
  });
  const activeTombstone = {
    challenge: deviceVector.challenge,
    expires_at: deviceVector.expires_at,
  };
  const expectedV1 = bootstrapV1;
  const expectedV2 = JSON.stringify({
    user_id: subjectUserId,
    version: 2,
    entries: deviceVector.add_list.entries,
    challenge_tombstones: [activeTombstone],
  });
  const expectedV3 = JSON.stringify({
    user_id: subjectUserId,
    version: 3,
    entries: deviceVector.revoke_list.entries,
    challenge_tombstones: [activeTombstone],
  });

  const trustRecords = () => idb.records(TRUST_DB, TRUST_STORE);
  const acceptedState = () => {
    const records = trustRecords();
    assert.equal(records?.size, 1);
    return [...records.values()][0];
  };
  const inspect = async (id) => handler({
    id,
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId,
  });

  const bootstrap = await handler({
    id: 'bootstrap-v1',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId,
    state_json: bootstrapV1,
    now,
  });
  assert.deepEqual(bootstrap, {
    id: 'bootstrap-v1',
    ok: true,
    result: { kind: 'accepted', state_json: expectedV1, version: '1' },
  });
  assert.equal(acceptedState().state_json, expectedV1);
  assert.equal(acceptedState().version, '1');
  const recordAfterBootstrap = acceptedState();

  const preview = await handler({
    id: 'preview-add',
    type: 'trustPreview',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId,
    list_wire: deviceVector.add_list.wire_hex,
    link_wire: deviceVector.link.wire_hex,
  });
  assert.deepEqual(preview, {
    id: 'preview-add',
    ok: true,
    result: {
      list_json: JSON.stringify(withoutWireHex(deviceVector.add_list)),
      link_json: JSON.stringify(withoutWireHex(deviceVector.link)),
    },
  });
  assert.equal(acceptedState(), recordAfterBootstrap);
  assert.equal(acceptedState().state_json, expectedV1);
  assert.equal(acceptedState().version, '1');

  const add = await handler({
    id: 'accept-add',
    type: 'trustAcceptAdd',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId,
    link_wire: deviceVector.link.wire_hex,
    list_wire: deviceVector.add_list.wire_hex,
    now,
  });
  assert.deepEqual(add, {
    id: 'accept-add',
    ok: true,
    result: { kind: 'accepted', state_json: expectedV2, version: '2' },
  });
  assert.equal(acceptedState().state_json, expectedV2);
  assert.equal(acceptedState().version, '2');
  assert.deepEqual(await inspect('inspect-v2'), {
    id: 'inspect-v2',
    ok: true,
    result: { kind: 'accepted', state_json: expectedV2, version: '2' },
  });

  const revoke = await handler({
    id: 'accept-revoke-update',
    type: 'trustAcceptRevokeOrUpdate',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId,
    list_wire: deviceVector.revoke_list.wire_hex,
    now,
  });
  assert.deepEqual(revoke, {
    id: 'accept-revoke-update',
    ok: true,
    result: { kind: 'accepted', state_json: expectedV3, version: '3' },
  });
  assert.equal(acceptedState().state_json, expectedV3);
  assert.equal(acceptedState().version, '3');
  assert.deepEqual(await inspect('inspect-v3'), {
    id: 'inspect-v3',
    ok: true,
    result: { kind: 'accepted', state_json: expectedV3, version: '3' },
  });
  const recordAfterRevoke = acceptedState();

  const malformedWire = 'zz';
  const oversizedWire = '00'.repeat(65536 + 1);
  const rejectedOperations = [
    ['rollback-to-add-list', {
      type: 'trustAcceptRevokeOrUpdate',
      list_wire: deviceVector.add_list.wire_hex,
    }],
    ['replay-add', {
      type: 'trustAcceptAdd',
      link_wire: deviceVector.link.wire_hex,
      list_wire: deviceVector.add_list.wire_hex,
    }],
    ['replay-revoke-update', {
      type: 'trustAcceptRevokeOrUpdate',
      list_wire: deviceVector.revoke_list.wire_hex,
    }],
    ['wrong-link-wire', {
      type: 'trustAcceptAdd',
      link_wire: flipHex(deviceVector.link.wire_hex),
      list_wire: deviceVector.add_list.wire_hex,
    }],
    ['wrong-add-list-wire', {
      type: 'trustAcceptAdd',
      link_wire: deviceVector.link.wire_hex,
      list_wire: flipHex(deviceVector.add_list.wire_hex),
    }],
    ['wrong-revoke-wire', {
      type: 'trustAcceptRevokeOrUpdate',
      list_wire: flipHex(deviceVector.revoke_list.wire_hex),
    }],
    ['malformed-link-wire', {
      type: 'trustAcceptAdd',
      link_wire: malformedWire,
      list_wire: deviceVector.add_list.wire_hex,
    }],
    ['malformed-add-list-wire', {
      type: 'trustAcceptAdd',
      link_wire: deviceVector.link.wire_hex,
      list_wire: malformedWire,
    }],
    ['malformed-revoke-wire', {
      type: 'trustAcceptRevokeOrUpdate',
      list_wire: malformedWire,
    }],
    ['oversized-link-wire', {
      type: 'trustAcceptAdd',
      link_wire: oversizedWire,
      list_wire: deviceVector.add_list.wire_hex,
    }],
    ['oversized-add-list-wire', {
      type: 'trustAcceptAdd',
      link_wire: deviceVector.link.wire_hex,
      list_wire: oversizedWire,
    }],
    ['oversized-revoke-wire', {
      type: 'trustAcceptRevokeOrUpdate',
      list_wire: oversizedWire,
    }],
  ];

  for (const [label, fields] of rejectedOperations) {
    const id = `reject-${label}`;
    const reply = await handler({
      id,
      server: SERVER,
      accountId: ACCOUNT,
      subjectUserId,
      now,
      ...fields,
    });
    assert.deepEqual(reply, {
      id,
      ok: false,
      error: { code: 'invalid_trust_operation' },
    }, label);
    assert.equal(acceptedState(), recordAfterRevoke, label);
    assert.equal(acceptedState().state_json, expectedV3, label);
    assert.equal(acceptedState().version, '3', label);
  }

  assert.deepEqual(await inspect('inspect-after-rejections'), {
    id: 'inspect-after-rejections',
    ok: true,
    result: { kind: 'accepted', state_json: expectedV3, version: '3' },
  });
});


test('real WASM validates a fresh MLS package using only accepted Worker trust', async () => {
  const imported = await import('../../interop/e2ee/pkg/vault_e2ee.js');
  const fixture = JSON.parse(readFileSync(new URL(
    '../../interop/e2ee/pkg/key_package_fixture.json', import.meta.url,
  ), 'utf8'));
  const idb = new FakeIndexedDB();
  const handler = createDeviceIdentityWorkerHandler({
    indexedDB: idb,
    crypto: makeTestCrypto().crypto,
    now: () => Number(fixture.now) * 1000,
    trustEngine: imported.default ?? imported,
  });
  const scope = { server: SERVER, accountId: ACCOUNT, subjectUserId: fixture.expected_user_id };
  const bootstrap = await handler({ id: 'key-package-trust', type: 'trustBootstrap', ...scope,
    state_json: fixture.state_json, now: fixture.now });
  assert.equal(bootstrap.ok, true);
  const before = [...idb.records(TRUST_DB, TRUST_STORE).values()][0];
  const request = { id: 'key-package', type: 'trustKeyPackageMetadata', ...scope,
    deviceId: fixture.expected_device_id, wire_hex: fixture.key_package_hex };
  assert.deepEqual(await handler(request), { id: 'key-package', ok: true,
    result: { metadata_json: fixture.expected_metadata_json } });
  assert.deepEqual(await handler({ ...request, id: 'wrong-package', wire_hex: flipHex(request.wire_hex) }),
    { id: 'wrong-package', ok: false, error: { code: 'invalid_trust_operation' } });
  assert.deepEqual([...idb.records(TRUST_DB, TRUST_STORE).values()][0], before);
});
