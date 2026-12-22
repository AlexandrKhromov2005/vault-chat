import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { createDeviceIdentityWorkerHandler } from '../static/app/device-identity-worker.mjs';
import { storageKey } from '../static/app/device-identity-core.mjs';
import { trustRecordKey } from '../static/app/device-trust-core.mjs';
import { FakeIndexedDB, makeTestCrypto } from './device-fakes.mjs';

const wasmModule = await import('../../interop/e2ee/pkg/vault_e2ee.js');
const trustEngine = wasmModule.default ?? wasmModule;

const deviceVector = JSON.parse(readFileSync(
  new URL('../../interop/e2ee/test-vectors/device-identity.json', import.meta.url),
  'utf8',
));

const SERVER = 'https://vault.example';
const SUBJECT = deviceVector.user_id;
// trustPreparePublication requires subjectUserId to equal accountId.
const ACCOUNT = SUBJECT;
const NOW = String(deviceVector.now);
const TEST_NOW = Date.parse('2026-12-18T12:00:00Z');

const DEVICE_DB = 'vault-device-identity';
const DEVICE_STORE = 'identities';
const DEVICE_RECORD_VERSION = 1;

const TRUST_DB = 'vault-device-trust';
const TRUST_ACCEPTED = 'accepted';
const TRUST_PENDING = 'pending';

// Standard Ed25519 PKCS#8 DER prefix followed by the 32-byte seed.
const ED25519_PKCS8_PREFIX = '302e020100300506032b657004220420';

const unsignedList = {
  user_id: deviceVector.add_list.user_id,
  version: deviceVector.add_list.version,
  entries: deviceVector.add_list.entries,
};

const unsignedLink = {
  user_id: deviceVector.link.user_id,
  old_device_id: deviceVector.link.old_device_id,
  new_device_id: deviceVector.link.new_device_id,
  old_public_key: deviceVector.link.old_public_key,
  new_public_key: deviceVector.link.new_public_key,
  list_version: deviceVector.link.list_version,
  challenge: deviceVector.link.challenge,
  issued_at: deviceVector.link.issued_at,
  expires_at: deviceVector.link.expires_at,
};

const peerListSignature = deviceVector.add_list.signatures.find(
  (entry) => entry.device_id === deviceVector.new_device_id,
);
assert.ok(peerListSignature, 'committed vector must contain the new-device list signature');

const EXPECTED_V1 = JSON.stringify({
  user_id: deviceVector.user_id,
  version: 1,
  entries: [{
    device_id: deviceVector.old_device_id,
    public_key: deviceVector.old_public_key,
    revoked: false,
  }],
  challenge_tombstones: [],
});

const EXPECTED_V2 = JSON.stringify({
  user_id: deviceVector.user_id,
  version: 2,
  entries: deviceVector.add_list.entries,
  challenge_tombstones: [{
    challenge: deviceVector.challenge,
    expires_at: deviceVector.expires_at,
  }],
});

const EXPECTED_PENDING = {
  kind: 'pending',
  operation: 'add',
  base_version: '1',
  version: '2',
  state_json: EXPECTED_V2,
  list_wire: deviceVector.add_list.wire_hex,
  link_wire: deviceVector.link.wire_hex,
};

const flipHex = (value) => `${value.slice(0, -2)}${value.slice(-2) === '00' ? '01' : '00'}`;

function pkcs8FromSeed(seedHex) {
  return Buffer.concat([
    Buffer.from(ED25519_PKCS8_PREFIX, 'hex'),
    Buffer.from(seedHex, 'hex'),
  ]);
}

async function webCryptoSign(seedHex, payloadHex) {
  const key = await webcrypto.subtle.importKey(
    'pkcs8',
    pkcs8FromSeed(seedHex),
    'Ed25519',
    false,
    ['sign'],
  );
  assert.equal(key.extractable, false);
  const signature = await webcrypto.subtle.sign(
    'Ed25519',
    key,
    Buffer.from(payloadHex, 'hex'),
  );
  return Buffer.from(signature).toString('hex');
}

function assertNoPrivateMaterial(value, label) {
  const seen = new WeakSet();
  const visit = (item) => {
    if (item === null || typeof item !== 'object') return;
    if (seen.has(item)) return;
    seen.add(item);
    if (item.type === 'private') assert.fail(`${label} leaked a private CryptoKey`);
    if (item instanceof Uint8Array) return;
    if (Array.isArray(item)) {
      for (const entry of item) visit(entry);
      return;
    }
    for (const [key, nested] of Object.entries(item)) {
      assert.doesNotMatch(key, /^(?:privateKey|keyPair|seed)$/i, `${label} leaked field ${key}`);
      visit(nested);
    }
  };
  visit(value);
  const serialized = JSON.stringify(value);
  assert.doesNotMatch(serialized, /privateKey|keyPair|seed/i, label);
  for (const [name, seed] of Object.entries({
    old: deviceVector.old_signing_key,
    new: deviceVector.new_signing_key,
    third: deviceVector.third_signing_key,
  })) {
    assert.equal(serialized.includes(seed), false, `${label} leaked the ${name} signing seed`);
  }
}

function makeRecorder(handler) {
  const messages = [];
  const replies = [];
  const call = async (message) => {
    messages.push(JSON.parse(JSON.stringify(message)));
    const reply = await handler(message);
    replies.push(reply);
    assertNoPrivateMaterial(messages, 'worker messages');
    assertNoPrivateMaterial(replies, 'worker replies');
    return reply;
  };
  return { messages, replies, call };
}

async function seedRegisteredIdentity(idb, cryptoBundle, {
  seedHex = deviceVector.old_signing_key,
  publicKeyHex = deviceVector.old_public_key,
  deviceId = deviceVector.old_device_id,
} = {}) {
  const privateKey = await cryptoBundle.crypto.subtle.importKey(
    'pkcs8',
    pkcs8FromSeed(seedHex),
    'Ed25519',
    false,
    ['sign'],
  );
  assert.equal(privateKey.extractable, false);
  assert.equal(privateKey.type, 'private');
  const publicKey = await cryptoBundle.crypto.subtle.importKey(
    'raw',
    Buffer.from(publicKeyHex, 'hex'),
    'Ed25519',
    true,
    ['verify'],
  );
  assert.equal(publicKey.type, 'public');
  const rawPublic = Buffer.from(publicKeyHex, 'hex');
  const fingerprint = createHash('sha256').update(rawPublic).digest('hex');
  const key = storageKey(SERVER, ACCOUNT);
  const record = {
    storageKey: key,
    version: DEVICE_RECORD_VERSION,
    server: SERVER,
    accountId: ACCOUNT,
    deviceId,
    publicKey: rawPublic.toString('base64'),
    fingerprint,
    state: 'registered',
    createdAt: '2026-12-18T12:00:00.000Z',
    enrolledAt: '2026-12-18T12:00:00.000Z',
    keyPair: { privateKey, publicKey },
  };
  await new Promise((resolve, reject) => {
    const request = idb.open(DEVICE_DB, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(DEVICE_STORE, { keyPath: 'storageKey' });
    };
    request.onerror = () => reject(request.error ?? new Error('identity seed open failed'));
    request.onsuccess = () => {
      const tx = request.result.transaction([DEVICE_STORE], 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('identity seed transaction failed'));
      tx.onabort = () => reject(tx.error ?? new Error('identity seed transaction aborted'));
      tx.objectStore(DEVICE_STORE).put(record);
    };
  });
  return record;
}

function pendingRecords(idb) {
  const records = idb.records(TRUST_DB, TRUST_PENDING);
  return records ? [...records.values()] : [];
}

function acceptedRecords(idb) {
  const records = idb.records(TRUST_DB, TRUST_ACCEPTED);
  assert.ok(records, 'accepted trust store must exist');
  return [...records.values()];
}

function acceptedRecord(idb) {
  const records = acceptedRecords(idb);
  assert.equal(records.length, 1);
  return records[0];
}

function snapshotRecords(records) {
  return JSON.stringify(
    [...records.entries()].sort(([left], [right]) => left.localeCompare(right)),
  );
}

function acceptedSnapshot(idb) {
  const records = idb.records(TRUST_DB, TRUST_ACCEPTED);
  return records ? snapshotRecords(records) : '[]';
}

function prepareMessage(id, overrides = {}) {
  return {
    id,
    type: 'trustPreparePublication',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    operation: 'add',
    unsigned_list_json: JSON.stringify(unsignedList),
    peer_list_signatures: [{
      device_id: deviceVector.new_device_id,
      signature: peerListSignature.signature,
    }],
    unsigned_link_json: JSON.stringify(unsignedLink),
    peer_link_signatures: { new_signature: deviceVector.link.new_signature },
    local_link_role: 'old',
    now: NOW,
    ...overrides,
  };
}

function inspectPendingMessage(id) {
  return {
    id,
    type: 'trustInspectPending',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  };
}

function inspectAcceptedMessage(id) {
  return {
    id,
    type: 'trustInspect',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
  };
}

function commitMessage(id, overrides = {}) {
  return {
    id,
    type: 'trustCommitPublication',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    base_version: '1',
    version: '2',
    list_wire: deviceVector.add_list.wire_hex,
    link_wire: deviceVector.link.wire_hex,
    ...overrides,
  };
}

function assertTrustRejected(reply, label) {
  assert.equal(reply?.ok, false, `${label}: expected a rejected trust operation`);
  assert.equal(typeof reply?.error?.code, 'string', `${label}: missing error code`);
  assert.notEqual(
    reply.error.code,
    'invalid_request',
    `${label}: the operation must be recognized, not rejected as invalid_request`,
  );
}

async function createFixture(identityOptions = {}) {
  const idb = new FakeIndexedDB();
  const cryptoBundle = makeTestCrypto();
  const identity = await seedRegisteredIdentity(idb, cryptoBundle, identityOptions);
  const handler = createDeviceIdentityWorkerHandler({
    indexedDB: idb,
    crypto: cryptoBundle.crypto,
    now: () => TEST_NOW,
    trustEngine,
  });
  const recorder = makeRecorder(handler);

  const inspected = await recorder.call({
    id: 'inspect-initial-identity',
    type: 'inspectIdentity',
    server: SERVER,
    accountId: ACCOUNT,
  });
  assert.deepEqual(inspected, {
    id: 'inspect-initial-identity',
    ok: true,
    result: {
      kind: 'identity',
      state: 'registered',
      deviceId: identity.deviceId,
      publicKey: identity.publicKey,
      fingerprint: identity.fingerprint,
    },
  });

  const bootstrap = await recorder.call({
    id: 'bootstrap-v1',
    type: 'trustBootstrap',
    server: SERVER,
    accountId: ACCOUNT,
    subjectUserId: SUBJECT,
    state_json: EXPECTED_V1,
    now: NOW,
  });
  assert.deepEqual(bootstrap, {
    id: 'bootstrap-v1',
    ok: true,
    result: { kind: 'accepted', state_json: EXPECTED_V1, version: '1' },
  });

  return {
    idb,
    cryptoBundle,
    handler,
    identity,
    acceptedBefore: acceptedSnapshot(idb),
    ...recorder,
  };
}

async function makeThirdCandidate() {
  const thirdUnsignedList = {
    user_id: deviceVector.user_id,
    version: 2,
    entries: [
      {
        device_id: deviceVector.old_device_id,
        public_key: deviceVector.old_public_key,
        revoked: false,
      },
      {
        device_id: deviceVector.third_device_id,
        public_key: deviceVector.third_public_key,
        revoked: false,
      },
    ],
  };
  const thirdUnsignedLink = {
    user_id: deviceVector.user_id,
    old_device_id: deviceVector.old_device_id,
    new_device_id: deviceVector.third_device_id,
    old_public_key: deviceVector.old_public_key,
    new_public_key: deviceVector.third_public_key,
    list_version: 2,
    challenge: deviceVector.challenge,
    issued_at: deviceVector.issued_at,
    expires_at: deviceVector.expires_at,
  };
  const listPayload = trustEngine.device_list_signing_payload_wasm(
    JSON.stringify(thirdUnsignedList),
  );
  const linkPayload = trustEngine.device_link_signing_payload_wasm(
    JSON.stringify(thirdUnsignedLink),
  );
  const thirdListSignature = await webCryptoSign(deviceVector.third_signing_key, listPayload);
  const thirdLinkSignature = await webCryptoSign(deviceVector.third_signing_key, linkPayload);
  const oldListSignature = await webCryptoSign(deviceVector.old_signing_key, listPayload);
  const oldLinkSignature = await webCryptoSign(deviceVector.old_signing_key, linkPayload);

  // Prove the alternative candidate is valid for base v1 but distinct from the vector candidate.
  const thirdListWire = trustEngine.encode_device_list_wasm(JSON.stringify({
    ...thirdUnsignedList,
    signatures: [
      { device_id: deviceVector.old_device_id, signature: oldListSignature },
      { device_id: deviceVector.third_device_id, signature: thirdListSignature },
    ],
  }));
  const thirdLinkWire = trustEngine.encode_device_link_wasm(JSON.stringify({
    ...thirdUnsignedLink,
    old_signature: oldLinkSignature,
    new_signature: thirdLinkSignature,
  }));
  const thirdState = trustEngine.trust_accept_add_wasm(
    EXPECTED_V1,
    thirdLinkWire,
    thirdListWire,
    BigInt(NOW),
  );
  assert.notEqual(thirdState, EXPECTED_V2);

  return {
    unsignedList: thirdUnsignedList,
    unsignedLink: thirdUnsignedLink,
    peerListSignature: thirdListSignature,
    peerLinkSignature: thirdLinkSignature,
  };
}

test('publication prepare produces exact vector v2 wires/state with internal WebCrypto signatures and commit advances only matching pending', async () => {
  const fixture = await createFixture();
  const { idb, cryptoBundle, call } = fixture;

  assert.deepEqual(await call(inspectPendingMessage('inspect-pending-none')), {
    id: 'inspect-pending-none',
    ok: true,
    result: { kind: 'none' },
  });

  const prepared = await call(prepareMessage('prepare-vector'));
  assert.deepEqual(prepared, {
    id: 'prepare-vector',
    ok: true,
    result: EXPECTED_PENDING,
  });

  const privateSignCalls = cryptoBundle.calls.filter(
    (entry) => entry.op === 'sign' && entry.type === 'private',
  );
  assert.ok(
    privateSignCalls.length >= 2,
    'the Worker must sign both old-device payloads with the stored private key',
  );
  assert.equal(
    cryptoBundle.calls.some((entry) => entry.op === 'exportKey' && entry.type === 'private'),
    false,
  );

  assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
  assert.deepEqual(await call(inspectAcceptedMessage('inspect-accepted-v1')), {
    id: 'inspect-accepted-v1',
    ok: true,
    result: { kind: 'accepted', state_json: EXPECTED_V1, version: '1' },
  });

  const pending = pendingRecords(idb);
  assert.equal(pending.length, 1);
  const pendingRecord = pending[0];
  assert.equal(pendingRecord.storageKey, trustRecordKey(SERVER, ACCOUNT, SUBJECT));
  assert.equal(pendingRecord.operation, 'add');
  assert.equal(pendingRecord.base_version, '1');
  assert.equal(pendingRecord.version, '2');
  assert.equal(pendingRecord.state_json, EXPECTED_V2);
  assert.equal(pendingRecord.list_wire, deviceVector.add_list.wire_hex);
  assert.equal(pendingRecord.link_wire, deviceVector.link.wire_hex);

  assert.deepEqual(await call(inspectPendingMessage('inspect-pending-exact')), {
    id: 'inspect-pending-exact',
    ok: true,
    result: EXPECTED_PENDING,
  });

  const wrongCommits = [
    ['base-version', { base_version: '0' }],
    ['version', { version: '3' }],
    ['list-wire', { list_wire: flipHex(deviceVector.add_list.wire_hex) }],
    ['link-wire', { link_wire: flipHex(deviceVector.link.wire_hex) }],
  ];
  for (const [label, overrides] of wrongCommits) {
    const reply = await call(commitMessage(`commit-wrong-${label}`, overrides));
    assertTrustRejected(reply, `mismatched commit ${label}`);
    assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore, label);
    assert.equal(pendingRecords(idb).length, 1, label);
    assert.deepEqual(await call(inspectPendingMessage(`inspect-after-wrong-${label}`)), {
      id: `inspect-after-wrong-${label}`,
      ok: true,
      result: EXPECTED_PENDING,
    }, label);
  }

  const committed = await call(commitMessage('commit-vector'));
  assert.equal(committed.ok, true);
  const acceptedAfter = acceptedRecord(idb);
  assert.equal(acceptedAfter.version, '2');
  assert.equal(acceptedAfter.state_json, EXPECTED_V2);
  assert.equal(acceptedAfter.storageKey, trustRecordKey(SERVER, ACCOUNT, SUBJECT));
  assert.equal(pendingRecords(idb).length, 0);
  assert.deepEqual(await call(inspectAcceptedMessage('inspect-accepted-v2')), {
    id: 'inspect-accepted-v2',
    ok: true,
    result: { kind: 'accepted', state_json: EXPECTED_V2, version: '2' },
  });
  assert.deepEqual(await call(inspectPendingMessage('inspect-pending-cleared')), {
    id: 'inspect-pending-cleared',
    ok: true,
    result: { kind: 'none' },
  });

  const replay = await call(commitMessage('commit-replay'));
  assertTrustRejected(replay, 'commit without pending');
  assert.equal(acceptedRecord(idb).state_json, EXPECTED_V2);
  assert.equal(acceptedRecord(idb).version, '2');
  assert.equal(pendingRecords(idb).length, 0);
});

test('publication prepare rejects forged peer signatures and a wrong local signer without creating pending state', async () => {
  {
    const fixture = await createFixture();
    const { idb, call } = fixture;

    const forgedList = await call(prepareMessage('prepare-forged-list', {
      peer_list_signatures: [{
        device_id: deviceVector.new_device_id,
        signature: flipHex(peerListSignature.signature),
      }],
    }));
    assertTrustRejected(forgedList, 'forged peer list signature');
    assert.equal(pendingRecords(idb).length, 0);
    assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
    assert.deepEqual(await call(inspectPendingMessage('inspect-after-forged-list')), {
      id: 'inspect-after-forged-list',
      ok: true,
      result: { kind: 'none' },
    });

    const forgedLink = await call(prepareMessage('prepare-forged-link', {
      peer_link_signatures: {
        new_signature: flipHex(deviceVector.link.new_signature),
      },
    }));
    assertTrustRejected(forgedLink, 'forged peer link signature');
    assert.equal(pendingRecords(idb).length, 0);
    assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
    assert.deepEqual(await call(inspectPendingMessage('inspect-after-forged-link')), {
      id: 'inspect-after-forged-link',
      ok: true,
      result: { kind: 'none' },
    });

    const mismatchedSubject = await call(prepareMessage('prepare-mismatched-subject', {
      subjectUserId: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
    }));
    assertTrustRejected(mismatchedSubject, 'subjectUserId must equal accountId');
    assert.equal(pendingRecords(idb).length, 0);
    assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
  }

  {
    const fixture = await createFixture({
      seedHex: deviceVector.new_signing_key,
      publicKeyHex: deviceVector.new_public_key,
      deviceId: deviceVector.new_device_id,
    });
    const { idb, call } = fixture;

    const wrongSigner = await call(prepareMessage('prepare-wrong-local-signer'));
    assertTrustRejected(wrongSigner, 'stored identity key does not match the old-device role');
    assert.equal(pendingRecords(idb).length, 0);
    assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
    assert.deepEqual(await call(inspectPendingMessage('inspect-after-wrong-local-signer')), {
      id: 'inspect-after-wrong-local-signer',
      ok: true,
      result: { kind: 'none' },
    });
  }
});

test('failed pending publication write leaves accepted v1 state untouched', async () => {
  const fixture = await createFixture();
  const { idb, call } = fixture;

  idb.failWrites = true;
  const failed = await call(prepareMessage('prepare-failed-write'));
  assert.equal(failed.ok, false);
  assert.equal(failed.error.code, 'storage_error');
  assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
  assert.equal(acceptedRecord(idb).state_json, EXPECTED_V1);
  assert.equal(acceptedRecord(idb).version, '1');
  assert.equal(pendingRecords(idb).length, 0);

  idb.failWrites = false;
  assert.deepEqual(await call(inspectPendingMessage('inspect-after-failed-write')), {
    id: 'inspect-after-failed-write',
    ok: true,
    result: { kind: 'none' },
  });
  assert.deepEqual(await call(inspectAcceptedMessage('inspect-accepted-after-failed-write')), {
    id: 'inspect-accepted-after-failed-write',
    ok: true,
    result: { kind: 'accepted', state_json: EXPECTED_V1, version: '1' },
  });
});

test('duplicate identical prepare returns the same pending publication and a conflicting prepare rejects', async () => {
  const fixture = await createFixture();
  const { idb, call } = fixture;

  const first = await call(prepareMessage('prepare-first'));
  assert.deepEqual(first, {
    id: 'prepare-first',
    ok: true,
    result: EXPECTED_PENDING,
  });
  const pendingBefore = snapshotRecords(idb.records(TRUST_DB, TRUST_PENDING));

  const duplicate = await call(prepareMessage('prepare-duplicate'));
  assert.deepEqual(duplicate, {
    id: 'prepare-duplicate',
    ok: true,
    result: EXPECTED_PENDING,
  });
  assert.equal(
    snapshotRecords(idb.records(TRUST_DB, TRUST_PENDING)),
    pendingBefore,
    'duplicate prepare must not alter the stored pending publication',
  );
  assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
  assert.deepEqual(await call(inspectPendingMessage('inspect-after-duplicate')), {
    id: 'inspect-after-duplicate',
    ok: true,
    result: EXPECTED_PENDING,
  });

  const alternative = await makeThirdCandidate();
  const conflict = await call(prepareMessage('prepare-conflict', {
    unsigned_list_json: JSON.stringify(alternative.unsignedList),
    peer_list_signatures: [{
      device_id: deviceVector.third_device_id,
      signature: alternative.peerListSignature,
    }],
    unsigned_link_json: JSON.stringify(alternative.unsignedLink),
    peer_link_signatures: { new_signature: alternative.peerLinkSignature },
  }));
  assertTrustRejected(conflict, 'conflicting pending prepare');
  assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
  assert.equal(
    snapshotRecords(idb.records(TRUST_DB, TRUST_PENDING)),
    pendingBefore,
    'conflicting prepare must not replace the stored pending publication',
  );
  assert.deepEqual(await call(inspectPendingMessage('inspect-after-conflict')), {
    id: 'inspect-after-conflict',
    ok: true,
    result: EXPECTED_PENDING,
  });
});

test('publication prepare preserves exact u64 link timestamps and tombstone beyond Number.MAX_SAFE_INTEGER', async () => {
  const issuedAt = '9007199254740993';
  const expiresAt = '9007199254741593';
  const now = '9007199254740994';

  const rawUnsignedLinkText = [
    '{',
    `"user_id":"${deviceVector.link.user_id}",`,
    `"old_device_id":"${deviceVector.link.old_device_id}",`,
    `"new_device_id":"${deviceVector.link.new_device_id}",`,
    `"old_public_key":"${deviceVector.link.old_public_key}",`,
    `"new_public_key":"${deviceVector.link.new_public_key}",`,
    `"list_version":${deviceVector.add_list.version},`,
    `"challenge":"${deviceVector.link.challenge}",`,
    `"issued_at":${issuedAt},`,
    `"expires_at":${expiresAt}`,
    '}',
  ].join('');

  const u64BigEndian = (decimal) => {
    const bytes = Buffer.alloc(8);
    bytes.writeBigUInt64BE(BigInt(decimal));
    return bytes;
  };
  const uuidBytes = (uuid) => Buffer.from(uuid.replaceAll('-', ''), 'hex');
  const expectedLinkPayloadHex = Buffer.concat([
    Buffer.from('vault-device-link-v1', 'utf8'),
    uuidBytes(deviceVector.link.user_id),
    uuidBytes(deviceVector.link.old_device_id),
    uuidBytes(deviceVector.link.new_device_id),
    Buffer.from(deviceVector.link.old_public_key, 'hex'),
    Buffer.from(deviceVector.link.new_public_key, 'hex'),
    u64BigEndian(String(deviceVector.link.list_version)),
    Buffer.from(deviceVector.link.challenge, 'hex'),
    u64BigEndian(issuedAt),
    u64BigEndian(expiresAt),
  ]).toString('hex');
  assert.equal(
    trustEngine.device_link_signing_payload_wasm(rawUnsignedLinkText),
    expectedLinkPayloadHex,
  );

  const oldLinkSignature = await webCryptoSign(deviceVector.old_signing_key, expectedLinkPayloadHex);
  const newLinkSignature = await webCryptoSign(deviceVector.new_signing_key, expectedLinkPayloadHex);

  // Insert signatures as text so the exact u64 numeric tokens are never parsed or re-serialized by JS.
  const rawSignedLinkText = `${rawUnsignedLinkText.slice(0, -1)},"old_signature":"${oldLinkSignature}","new_signature":"${newLinkSignature}"}`;
  const assembledLinkJson = trustEngine.device_link_assemble_wasm(rawSignedLinkText);
  const expectedLinkWire = trustEngine.encode_device_link_wasm(assembledLinkJson);
  assert.notEqual(expectedLinkWire, deviceVector.link.wire_hex);

  const expectedState = trustEngine.trust_accept_add_wasm(
    EXPECTED_V1,
    expectedLinkWire,
    deviceVector.add_list.wire_hex,
    BigInt(now),
  );
  assert.ok(
    expectedState.includes(`"expires_at":${expiresAt}`),
    'expected candidate state must preserve the exact u64 tombstone expiry',
  );
  const expectedPending = {
    kind: 'pending',
    operation: 'add',
    base_version: '1',
    version: '2',
    state_json: expectedState,
    list_wire: deviceVector.add_list.wire_hex,
    link_wire: expectedLinkWire,
  };

  const fixture = await createFixture();
  const { idb, call } = fixture;
  const prepared = await call(prepareMessage('prepare-u64-link', {
    unsigned_link_json: rawUnsignedLinkText,
    peer_link_signatures: { new_signature: newLinkSignature },
    now,
  }));
  assert.deepEqual(prepared, {
    id: 'prepare-u64-link',
    ok: true,
    result: expectedPending,
  });
  assert.equal(prepared.result.link_wire, expectedLinkWire);
  assert.equal(prepared.result.state_json, expectedState);
  assert.ok(
    prepared.result.state_json.includes(
      `"challenge":"${deviceVector.challenge}","expires_at":${expiresAt}`,
    ),
    'prepared candidate state must preserve the exact u64 tombstone',
  );

  assert.equal(acceptedSnapshot(idb), fixture.acceptedBefore);
  assert.equal(acceptedRecord(idb).version, '1');
  assert.equal(acceptedRecord(idb).state_json, EXPECTED_V1);
  assert.deepEqual(await call(inspectAcceptedMessage('inspect-accepted-v1-u64')), {
    id: 'inspect-accepted-v1-u64',
    ok: true,
    result: { kind: 'accepted', state_json: EXPECTED_V1, version: '1' },
  });

  const pending = pendingRecords(idb);
  assert.equal(pending.length, 1);
  assert.equal(pending[0].storageKey, trustRecordKey(SERVER, ACCOUNT, SUBJECT));
  assert.equal(pending[0].operation, 'add');
  assert.equal(pending[0].base_version, '1');
  assert.equal(pending[0].version, '2');
  assert.equal(pending[0].state_json, expectedState);
  assert.equal(pending[0].list_wire, deviceVector.add_list.wire_hex);
  assert.equal(pending[0].link_wire, expectedLinkWire);
  assert.deepEqual(await call(inspectPendingMessage('inspect-pending-u64')), {
    id: 'inspect-pending-u64',
    ok: true,
    result: expectedPending,
  });
});
