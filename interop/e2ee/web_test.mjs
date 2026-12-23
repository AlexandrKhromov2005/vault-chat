import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import pkg from './pkg/vault_e2ee.js';
const { verify_crypto_basics_wasm, verify_message_protection_wasm, verify_secret_tree_wasm } = pkg;

const deviceVector = JSON.parse(readFileSync(new URL('./test-vectors/device-identity.json', import.meta.url), 'utf8'));
const withoutWireHex = ({ wire_hex: _wireHex, ...value }) => value;
const withoutSignatures = ({ old_signature: _old, new_signature: _new, ...value }) => withoutWireHex(value);
const flipHex = (value) => `${value.slice(0, -2)}${value.slice(-2) === '00' ? '01' : '00'}`;
const pkcs8FromSeed = (seed) => Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'),
  Buffer.from(seed, 'hex'),
]);
const webCryptoSign = async (seed, payloadHex) => {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pkcs8FromSeed(seed),
    'Ed25519',
    false,
    ['sign'],
  );
  assert.equal(key.extractable, false);
  return Buffer.from(await crypto.subtle.sign('Ed25519', key, Buffer.from(payloadHex, 'hex'))).toString('hex');
};

for (const name of [
  'device_link_signing_payload_wasm',
  'device_link_assemble_wasm',
  'device_list_signing_payload_wasm',
  'device_list_assemble_wasm',
  'encode_device_link_wasm',
  'encode_device_list_wasm',
]) {
  assert.equal(typeof pkg[name], 'function', `external-signature API must export ${name}`);
}

const unsignedLink = withoutSignatures(deviceVector.link);
const linkPayload = pkg.device_link_signing_payload_wasm(JSON.stringify(unsignedLink));
assert.equal(linkPayload, deviceVector.link.wire_hex.slice(0, 188 * 2));
const externallySignedLink = {
  ...unsignedLink,
  old_signature: await webCryptoSign(deviceVector.old_signing_key, linkPayload),
  new_signature: await webCryptoSign(deviceVector.new_signing_key, linkPayload),
};
assert.deepEqual(externallySignedLink, withoutWireHex(deviceVector.link));
assert.deepEqual(
  JSON.parse(pkg.device_link_assemble_wasm(JSON.stringify(externallySignedLink))),
  withoutWireHex(deviceVector.link),
);
assert.equal(
  pkg.encode_device_link_wasm(JSON.stringify(externallySignedLink)),
  deviceVector.link.wire_hex,
);
assert.throws(() => pkg.device_link_assemble_wasm(JSON.stringify({
  ...externallySignedLink,
  old_signature: flipHex(externallySignedLink.old_signature),
})));
assert.throws(() => pkg.device_link_assemble_wasm(JSON.stringify({
  ...externallySignedLink,
  list_version: 3,
})));
assert.throws(() => pkg.device_link_signing_payload_wasm(JSON.stringify({
  ...unsignedLink,
  unexpected: true,
})));

const unsignedList = {
  user_id: deviceVector.add_list.user_id,
  version: deviceVector.add_list.version,
  entries: deviceVector.add_list.entries,
};
const listPayload = pkg.device_list_signing_payload_wasm(JSON.stringify(unsignedList));
assert.equal(listPayload, deviceVector.add_list.wire_hex.slice(0, 144 * 2));
const externallySignedList = {
  ...unsignedList,
  signatures: [
    {
      device_id: deviceVector.old_device_id,
      signature: await webCryptoSign(deviceVector.old_signing_key, listPayload),
    },
    {
      device_id: deviceVector.new_device_id,
      signature: await webCryptoSign(deviceVector.new_signing_key, listPayload),
    },
  ],
};
assert.deepEqual(externallySignedList, withoutWireHex(deviceVector.add_list));
assert.deepEqual(
  JSON.parse(pkg.device_list_assemble_wasm(JSON.stringify(externallySignedList))),
  withoutWireHex(deviceVector.add_list),
);
assert.equal(
  pkg.encode_device_list_wasm(JSON.stringify(externallySignedList)),
  deviceVector.add_list.wire_hex,
);
assert.throws(() => pkg.device_list_assemble_wasm(JSON.stringify({
  ...externallySignedList,
  signatures: [
    externallySignedList.signatures[0],
    { ...externallySignedList.signatures[1], signature: flipHex(externallySignedList.signatures[1].signature) },
  ],
})));
assert.throws(() => pkg.device_list_signing_payload_wasm(JSON.stringify({
  ...unsignedList,
  entries: [...unsignedList.entries].reverse(),
})));
assert.throws(() => pkg.device_link_signing_payload_wasm(' '.repeat(65536 * 4 + 1)));
console.log('WASM DeviceLink/List external WebCrypto signatures passed');

for (const name of [
  'decode_device_link_wasm',
  'decode_device_list_wasm',
  'trust_bootstrap_wasm',
  'trust_accept_add_wasm',
  'trust_accept_revoke_or_update_wasm',
]) {
  assert.equal(typeof pkg[name], 'function', `device trust API must export ${name}`);
}

assert.equal(pkg.decode_device_link_wasm(deviceVector.link.wire_hex), JSON.stringify(withoutWireHex(deviceVector.link)));
assert.equal(pkg.decode_device_list_wasm(deviceVector.add_list.wire_hex), JSON.stringify(withoutWireHex(deviceVector.add_list)));
assert.equal(pkg.decode_device_list_wasm(deviceVector.revoke_list.wire_hex), JSON.stringify(withoutWireHex(deviceVector.revoke_list)));
for (const [decode, wire] of [
  [pkg.decode_device_link_wasm, deviceVector.link.wire_hex],
  [pkg.decode_device_list_wasm, deviceVector.add_list.wire_hex],
]) {
  assert.throws(() => decode(wire.toUpperCase()));
  assert.throws(() => decode(wire.slice(0, -2)));
  assert.throws(() => decode(flipHex(wire)));
  assert.throws(() => decode('zz'));
  assert.throws(() => decode('00'.repeat(65536 + 1)));
  assert.throws(() => decode(' '.repeat(65536 * 4 + 1)));
}

// Trust state crosses the binding as opaque canonical JSON text: each result
// is passed directly to the next call, never parsed and re-serialized.
const assertGenericTrustError = (operation) => {
  assert.throws(operation, (error) => {
    assert.equal(error.message, 'invalid trust operation');
    return true;
  });
};
const bootstrapState = (userId) => JSON.stringify({
  user_id: userId,
  version: 1,
  entries: [{
    device_id: deviceVector.old_device_id,
    public_key: deviceVector.old_public_key,
    revoked: false,
  }],
  challenge_tombstones: [],
});
const bootstrapV1 = bootstrapState(deviceVector.user_id);
const stateV1 = pkg.trust_bootstrap_wasm(bootstrapV1);
assert.equal(stateV1, bootstrapV1);

const now = BigInt(deviceVector.now);
const stateV2 = pkg.trust_accept_add_wasm(
  stateV1,
  deviceVector.link.wire_hex,
  deviceVector.add_list.wire_hex,
  now,
);
const activeTombstone = { challenge: deviceVector.challenge, expires_at: deviceVector.expires_at };
assert.equal(stateV2, JSON.stringify({
  user_id: deviceVector.user_id,
  version: 2,
  entries: deviceVector.add_list.entries,
  challenge_tombstones: [activeTombstone],
}));
const stateV3 = pkg.trust_accept_revoke_or_update_wasm(
  stateV2,
  deviceVector.revoke_list.wire_hex,
  now,
);
assert.equal(stateV3, JSON.stringify({
  user_id: deviceVector.user_id,
  version: 3,
  entries: deviceVector.revoke_list.entries,
  challenge_tombstones: [activeTombstone],
}));
console.log('WASM DeviceTrust canonical bootstrap/Add/Revoke states passed');

// Rollback, replay, wrong signature, wrong user, malformed and oversized
// inputs all fail with the fixed generic trust error and never echo inputs.
assertGenericTrustError(() => pkg.trust_accept_revoke_or_update_wasm(stateV2, deviceVector.add_list.wire_hex, now));
assertGenericTrustError(() => pkg.trust_accept_revoke_or_update_wasm(stateV3, deviceVector.add_list.wire_hex, now));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV2, deviceVector.link.wire_hex, deviceVector.add_list.wire_hex, now));

// A fresh v3 Add reusing the v2 challenge is validly signed yet rejected by
// the durable tombstone in stateV2.
const replayLinkUnsigned = {
  ...unsignedLink,
  new_device_id: deviceVector.third_device_id,
  new_public_key: deviceVector.third_public_key,
  list_version: 3,
};
const replayLinkPayload = pkg.device_link_signing_payload_wasm(JSON.stringify(replayLinkUnsigned));
const replayLink = pkg.encode_device_link_wasm(JSON.stringify({
  ...replayLinkUnsigned,
  old_signature: await webCryptoSign(deviceVector.old_signing_key, replayLinkPayload),
  new_signature: await webCryptoSign(deviceVector.third_signing_key, replayLinkPayload),
}));
const replayListUnsigned = {
  user_id: deviceVector.user_id,
  version: 3,
  entries: [
    ...deviceVector.add_list.entries,
    { device_id: deviceVector.third_device_id, public_key: deviceVector.third_public_key, revoked: false },
  ],
};
const replayListPayload = pkg.device_list_signing_payload_wasm(JSON.stringify(replayListUnsigned));
const replayList = pkg.encode_device_list_wasm(JSON.stringify({
  ...replayListUnsigned,
  signatures: [
    { device_id: deviceVector.old_device_id, signature: await webCryptoSign(deviceVector.old_signing_key, replayListPayload) },
    { device_id: deviceVector.third_device_id, signature: await webCryptoSign(deviceVector.third_signing_key, replayListPayload) },
  ],
}));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV2, replayLink, replayList, now));

const wrongUserState = pkg.trust_bootstrap_wasm(bootstrapState('00000000-0000-4000-8000-0000000000ff'));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(wrongUserState, deviceVector.link.wire_hex, deviceVector.add_list.wire_hex, now));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV1, flipHex(deviceVector.link.wire_hex), deviceVector.add_list.wire_hex, now));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV1, deviceVector.link.wire_hex, flipHex(deviceVector.add_list.wire_hex), now));
assertGenericTrustError(() => pkg.trust_accept_revoke_or_update_wasm(stateV2, flipHex(deviceVector.revoke_list.wire_hex), now));
assertGenericTrustError(() => pkg.trust_bootstrap_wasm('synthetic-trust-secret'));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV1, 'zz', deviceVector.add_list.wire_hex, now));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV1, deviceVector.link.wire_hex, 'zz', now));
assertGenericTrustError(() => pkg.trust_accept_revoke_or_update_wasm(stateV1, 'zz', now));
const oversizeTrust = ' '.repeat(65536 * 4 + 1);
const oversizeWire = '00'.repeat(65536 + 1);
assertGenericTrustError(() => pkg.trust_bootstrap_wasm(oversizeTrust));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(oversizeTrust, deviceVector.link.wire_hex, deviceVector.add_list.wire_hex, now));
assertGenericTrustError(() => pkg.trust_accept_add_wasm(stateV1, deviceVector.link.wire_hex, oversizeWire, now));
assertGenericTrustError(() => pkg.trust_accept_revoke_or_update_wasm(stateV2, oversizeWire, now));
console.log('WASM DeviceTrust rejection and generic error checks passed');

// --- Issue #199: validated public KeyPackage metadata binding ---
const keyPackageFixture = JSON.parse(
  readFileSync(new URL('./pkg/key_package_fixture.json', import.meta.url), 'utf8'),
);
assert.deepEqual(
  Object.keys(keyPackageFixture).sort(),
  [
    'expected_device_id',
    'expected_metadata_json',
    'expected_user_id',
    'key_package_hex',
    'now',
    'state_json',
  ],
);
assert.deepEqual(
  Object.keys(JSON.parse(keyPackageFixture.state_json)).sort(),
  ['challenge_tombstones', 'entries', 'user_id', 'version'],
);
assert.equal(
  typeof pkg.key_package_metadata_wasm,
  'function',
  'validated KeyPackage metadata API must be exported',
);
const keyPackageNow = BigInt(keyPackageFixture.now);
const keyPackageMetadata = pkg.key_package_metadata_wasm(
  keyPackageFixture.state_json,
  keyPackageFixture.expected_user_id,
  keyPackageFixture.expected_device_id,
  keyPackageFixture.key_package_hex,
  keyPackageNow,
);
assert.equal(keyPackageMetadata, keyPackageFixture.expected_metadata_json);
const parsedKeyPackageMetadata = JSON.parse(keyPackageMetadata);
assert.deepEqual(Object.keys(parsedKeyPackageMetadata), [
  'ref',
  'user_id',
  'device_id',
  'trust_version',
  'ciphersuite',
  'not_before',
  'not_after',
  'last_resort',
]);
assert.match(parsedKeyPackageMetadata.ref, /^[0-9a-f]{64}$/);
assert.equal(parsedKeyPackageMetadata.user_id, keyPackageFixture.expected_user_id);
assert.equal(parsedKeyPackageMetadata.device_id, keyPackageFixture.expected_device_id);
assert.equal(parsedKeyPackageMetadata.trust_version, '7');
assert.equal(parsedKeyPackageMetadata.ciphersuite, 1);
assert.match(parsedKeyPackageMetadata.not_before, /^[0-9]+$/);
assert.match(parsedKeyPackageMetadata.not_after, /^[0-9]+$/);
assert.equal(parsedKeyPackageMetadata.last_resort, false);
assert.equal(keyPackageMetadata.includes('private'), false);
assert.equal(keyPackageMetadata.includes('signature'), false);

const assertKeyPackageError = (operation) => {
  assert.throws(operation, (error) => {
    assert.equal(error.message, 'invalid key package');
    return true;
  });
};
const flipLastByteHex = (value) => {
  const last = (parseInt(value.slice(-2), 16) ^ 1).toString(16).padStart(2, '0');
  return `${value.slice(0, -2)}${last}`;
};
const wrongKeyPackageUser = keyPackageFixture.expected_user_id.replace(/1ab$/, '1ac');
const wrongKeyPackageDevice = keyPackageFixture.expected_device_id.replace(/2cd$/, '2ce');
assert.notEqual(wrongKeyPackageUser, keyPackageFixture.expected_user_id);
assert.notEqual(wrongKeyPackageDevice, keyPackageFixture.expected_device_id);

assertKeyPackageError(() => pkg.key_package_metadata_wasm(
  keyPackageFixture.state_json,
  wrongKeyPackageUser,
  keyPackageFixture.expected_device_id,
  keyPackageFixture.key_package_hex,
  keyPackageNow,
));
assertKeyPackageError(() => pkg.key_package_metadata_wasm(
  keyPackageFixture.state_json,
  keyPackageFixture.expected_user_id,
  wrongKeyPackageDevice,
  keyPackageFixture.key_package_hex,
  keyPackageNow,
));
for (const invalidUser of [
  '00000000-0000-0000-0000-000000000000',
  keyPackageFixture.expected_user_id.toUpperCase(),
  keyPackageFixture.expected_user_id.replaceAll('-', ''),
]) {
  assertKeyPackageError(() => pkg.key_package_metadata_wasm(
    keyPackageFixture.state_json,
    invalidUser,
    keyPackageFixture.expected_device_id,
    keyPackageFixture.key_package_hex,
    keyPackageNow,
  ));
}
const revokedKeyPackageState = keyPackageFixture.state_json.replace(
  '"revoked":false',
  '"revoked":true',
);
assert.notEqual(revokedKeyPackageState, keyPackageFixture.state_json);
assertKeyPackageError(() => pkg.key_package_metadata_wasm(
  revokedKeyPackageState,
  keyPackageFixture.expected_user_id,
  keyPackageFixture.expected_device_id,
  keyPackageFixture.key_package_hex,
  keyPackageNow,
));
const wrongTrustUserState = keyPackageFixture.state_json.replace(
  keyPackageFixture.expected_user_id,
  wrongKeyPackageUser,
);
const unknownDeviceState = keyPackageFixture.state_json.replace(
  keyPackageFixture.expected_device_id,
  wrongKeyPackageDevice,
);
assert.notEqual(wrongTrustUserState, keyPackageFixture.state_json);
assert.notEqual(unknownDeviceState, keyPackageFixture.state_json);
assertKeyPackageError(() => pkg.key_package_metadata_wasm(
  wrongTrustUserState,
  keyPackageFixture.expected_user_id,
  keyPackageFixture.expected_device_id,
  keyPackageFixture.key_package_hex,
  keyPackageNow,
));
assertKeyPackageError(() => pkg.key_package_metadata_wasm(
  unknownDeviceState,
  keyPackageFixture.expected_user_id,
  keyPackageFixture.expected_device_id,
  keyPackageFixture.key_package_hex,
  keyPackageNow,
));
for (const invalidPackageHex of [
  '',
  'zz',
  keyPackageFixture.key_package_hex.slice(0, -1),
  `${keyPackageFixture.key_package_hex.slice(0, -1)}A`,
  flipLastByteHex(keyPackageFixture.key_package_hex),
  '00'.repeat(16 * 1024 + 1),
]) {
  assertKeyPackageError(() => pkg.key_package_metadata_wasm(
    keyPackageFixture.state_json,
    keyPackageFixture.expected_user_id,
    keyPackageFixture.expected_device_id,
    invalidPackageHex,
    keyPackageNow,
  ));
}
for (const invalidState of ['', '{}', 'not json', ' '.repeat(256 * 1024 + 1)]) {
  assertKeyPackageError(() => pkg.key_package_metadata_wasm(
    invalidState,
    keyPackageFixture.expected_user_id,
    keyPackageFixture.expected_device_id,
    keyPackageFixture.key_package_hex,
    keyPackageNow,
  ));
}
assertKeyPackageError(() => pkg.key_package_metadata_wasm(
  keyPackageFixture.state_json,
  keyPackageFixture.expected_user_id,
  keyPackageFixture.expected_device_id,
  keyPackageFixture.key_package_hex,
  keyPackageNow + BigInt(28 * 24 * 60 * 60),
));
console.log('WASM KeyPackage metadata binding and rejection checks passed');

const input = readFileSync(new URL('./test-vectors/crypto-basics.json', import.meta.url), 'utf8');
assert.ok(verify_crypto_basics_wasm(input) > 0);
console.log('WASM crypto-basics vectors passed');

const envelopeVector = JSON.parse(
  readFileSync(new URL('./test-vectors/envelope-v1.json', import.meta.url), 'utf8'),
);
const metadata = envelopeVector.metadata;
const encoded = envelopeVector.envelope_hex;
assert.equal(pkg.envelope_encode_wasm(JSON.stringify(metadata)), encoded);
assert.equal(pkg.envelope_decode_wasm(encoded, metadata.room_id), JSON.stringify(metadata));
const decoded = JSON.parse(pkg.envelope_decode_wasm(encoded, metadata.room_id));
assert.deepEqual(decoded, metadata);
assert.equal(pkg.envelope_aad_wasm(encoded), envelopeVector.aad_hex);
const previousVariableLength = `${envelopeVector.aad_hex}04${metadata.private_message}`;
assert.throws(() => pkg.envelope_decode_wasm(previousVariableLength));
assert.throws(() => pkg.envelope_aad_wasm(previousVariableLength));
assert.throws(() => pkg.envelope_decode_wasm(`${encoded}00`));
assert.throws(() => pkg.envelope_decode_wasm(`01${'00'.repeat(16)}${encoded.slice(34)}`));
assert.throws(() => pkg.envelope_decode_wasm(`02${encoded.slice(2)}`));
assert.throws(() => pkg.envelope_decode_wasm(encoded, '00000000-0000-4000-8000-000000000004'));
console.log('WASM envelope and AAD checks passed');

const secretTree = readFileSync(new URL('./test-vectors/secret-tree.json', import.meta.url), 'utf8');
assert.ok(verify_secret_tree_wasm(secretTree) > 0);
console.log('WASM secret-tree vectors passed');

const messageProtection = readFileSync(new URL('./test-vectors/message-protection.json', import.meta.url), 'utf8');
assert.equal(verify_message_protection_wasm(messageProtection), 1);
console.log('WASM message-protection application vector passed');

// --- Issue #199: opaque MlsSession client sessions (tests only) ---
//
// WASM API, mirroring the private Rust Participant in src/group.rs:
//   new pkg.MlsSession(deviceIdentityHex)   // 16-byte non-nil device identity, hex
//   session.create_group(groupIdHex)        // 16-byte non-nil group identity, hex
//   session.key_package() -> keyPackageHex
//   session.add_recipient(keyPackageHex) -> { commit, welcome, ratchet_tree } (hex)
//   session.join_group(expectedGroupIdHex, welcomeHex, ratchetTreeHex)
//   session.create_message(aadHex, plaintextBytes) -> ciphertextHex
//   session.decrypt_message(expectedAadHex, ciphertextHex) -> plaintextBytes
// The session stays opaque: no Participant/signer/provider/group/key/MLS
// state exports and no global mutable handle map; each instance owns its own
// in-memory state. This is an in-memory interop spike, not durable storage.
// The checks below assert the implemented behavior of the current pkg build.

const ALICE_DEVICE = '11'.repeat(16);
const BOB_DEVICE = '22'.repeat(16);
const GROUP_ID = '77'.repeat(16);

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));
const text = (value) => new TextEncoder().encode(value);
const aadHex = (label) => toHex(text(label));

function containsBytes(haystack, needle) {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  outer: for (let i = 0; i + needle.length <= haystack.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function connectedSessions() {
  const alice = new pkg.MlsSession(ALICE_DEVICE);
  alice.create_group(GROUP_ID);
  const bob = new pkg.MlsSession(BOB_DEVICE);
  const addition = alice.add_recipient(bob.key_package());
  bob.join_group(GROUP_ID, addition.welcome, addition.ratchet_tree);
  return { alice, bob, addition };
}

// Opaque surface: only the intended operations plus wasm-bindgen lifecycle
// infrastructure may appear on the class; nothing else is exported.
assert.equal(typeof pkg.MlsSession, 'function', 'pkg.MlsSession constructor must be exported');
const allowedPrototypeMembers = new Set([
  'constructor',
  'free',
  '__destroy_into_raw',
  'create_group',
  'key_package',
  'add_recipient',
  'join_group',
  'create_message',
  'decrypt_message',
]);
for (const name of Object.getOwnPropertyNames(pkg.MlsSession.prototype)) {
  assert.ok(allowedPrototypeMembers.has(name), `unexpected MlsSession prototype member: ${name}`);
}
for (const name of ['create_group', 'key_package', 'add_recipient', 'join_group', 'create_message', 'decrypt_message']) {
  assert.equal(typeof pkg.MlsSession.prototype[name], 'function', `MlsSession must expose ${name}`);
}
console.log('WASM MlsSession opaque surface passed');

// Two real sessions exchange messages in both directions; ciphertexts differ
// for identical plaintext and never embed the plaintext bytes.
{
  const { alice, bob, addition } = connectedSessions();
  try {
    for (const field of [addition.commit, addition.welcome, addition.ratchet_tree]) {
      assert.match(field, /^[0-9a-f]+$/);
    }
    for (const name of Object.getOwnPropertyNames(alice)) {
      assert.equal(name, '__wbg_ptr', `unexpected MlsSession instance property: ${name}`);
    }
    const plaintext = text('hello bob from wasm alice');
    const first = alice.create_message(aadHex('first-aad'), plaintext);
    const second = alice.create_message(aadHex('second-aad'), plaintext);
    assert.match(first, /^[0-9a-f]+$/);
    assert.match(second, /^[0-9a-f]+$/);
    assert.notEqual(first, second);
    assert.ok(!containsBytes(fromHex(first), plaintext));
    assert.ok(!containsBytes(fromHex(second), plaintext));
    assert.ok(!first.includes(toHex(plaintext)));
    assert.equal(toHex(bob.decrypt_message(aadHex('first-aad'), first)), toHex(plaintext));
    assert.equal(toHex(bob.decrypt_message(aadHex('second-aad'), second)), toHex(plaintext));
    const reply = text('hello alice from wasm bob');
    const replyCiphertext = bob.create_message(aadHex('reply-aad'), reply);
    assert.notEqual(replyCiphertext, first);
    assert.ok(!containsBytes(fromHex(replyCiphertext), reply));
    assert.equal(toHex(alice.decrypt_message(aadHex('reply-aad'), replyCiphertext)), toHex(reply));
  } finally {
    alice.free();
    bob.free();
  }
}
console.log('WASM MlsSession two-way exchange passed');

// Wrong AAD, tampered ciphertext and replay are rejected with normal errors,
// and each case starts with fresh state. Wrong AAD is rejected before MLS
// processing consumes the ciphertext: retrying the same ciphertext with the
// corrected AAD must decrypt successfully, and subsequent messages must keep
// working on the same session.
{
  const { alice, bob } = connectedSessions();
  try {
    const actualAad = aadHex('actual-aad');
    const ciphertext = alice.create_message(actualAad, text('content'));
    assert.throws(
      () => bob.decrypt_message(aadHex('wrong-aad'), ciphertext),
      /unexpected message aad/,
    );
    assert.equal(
      toHex(bob.decrypt_message(actualAad, ciphertext)),
      toHex(text('content')),
    );
    const next = alice.create_message(aadHex('after-wrong-aad'), text('after wrong aad'));
    assert.equal(
      toHex(bob.decrypt_message(aadHex('after-wrong-aad'), next)),
      toHex(text('after wrong aad')),
    );
  } finally {
    alice.free();
    bob.free();
  }
}
{
  const { alice, bob } = connectedSessions();
  try {
    const plaintext = text('authentic');
    const ciphertext = alice.create_message(aadHex('aad'), plaintext);
    const tampered = fromHex(ciphertext);
    tampered[tampered.length - 1] ^= 1;
    assert.throws(
      () => bob.decrypt_message(aadHex('aad'), toHex(tampered)),
      /message rejected/,
    );
    assert.equal(toHex(bob.decrypt_message(aadHex('aad'), ciphertext)), toHex(plaintext));
  } finally {
    alice.free();
    bob.free();
  }
}
{
  const { alice, bob } = connectedSessions();
  try {
    const plaintext = text('once');
    const ciphertext = alice.create_message(aadHex('aad'), plaintext);
    assert.equal(toHex(bob.decrypt_message(aadHex('aad'), ciphertext)), toHex(plaintext));
    assert.throws(() => bob.decrypt_message(aadHex('aad'), ciphertext));
  } finally {
    alice.free();
    bob.free();
  }
}
console.log('WASM MlsSession wrong AAD recovery, tamper and replay rejection passed');

// Per-instance state: independent groups cannot read each other's messages,
// a second session with the same identity hex gets fresh keys (no global
// handle map), and existing sessions keep working while new ones are created.
{
  const { alice, bob } = connectedSessions();
  const carol = new pkg.MlsSession('33'.repeat(16));
  const dave = new pkg.MlsSession('44'.repeat(16));
  const twin = new pkg.MlsSession(ALICE_DEVICE);
  try {
    carol.create_group('88'.repeat(16));
    const secondAddition = carol.add_recipient(dave.key_package());
    dave.join_group('88'.repeat(16), secondAddition.welcome, secondAddition.ratchet_tree);
    twin.create_group('99'.repeat(16));
    assert.notEqual(twin.key_package(), alice.key_package());
    const ciphertext = alice.create_message(aadHex('group-one'), text('group one secret'));
    assert.throws(() => carol.decrypt_message(aadHex('group-one'), ciphertext));
    assert.throws(() => dave.decrypt_message(aadHex('group-one'), ciphertext));
    const later = alice.create_message(aadHex('group-one-later'), text('still works'));
    assert.equal(toHex(bob.decrypt_message(aadHex('group-one-later'), later)), toHex(text('still works')));
    const secondGroupMessage = dave.create_message(aadHex('group-two'), text('group two secret'));
    assert.equal(toHex(carol.decrypt_message(aadHex('group-two'), secondGroupMessage)), toHex(text('group two secret')));
  } finally {
    alice.free();
    bob.free();
    carol.free();
    dave.free();
    twin.free();
  }
}
console.log('WASM MlsSession per-instance isolation passed');

// join_group binds the expected group identity and refuses re-initialization.
// Each join attempt uses its own fresh owner/Add: a Welcome is never retried
// after a failed join, because a rejected Welcome, wrong expected group ID, or
// well-formed foreign tree consumes the used KeyPackage.
{
  const alice = new pkg.MlsSession(ALICE_DEVICE);
  const wrongGroup = new pkg.MlsSession('66'.repeat(16));
  const lateOwner = new pkg.MlsSession('69'.repeat(16));
  const late = new pkg.MlsSession('67'.repeat(16));
  try {
    alice.create_group(GROUP_ID);
    const firstAddition = alice.add_recipient(wrongGroup.key_package());
    assert.throws(() => wrongGroup.join_group('99'.repeat(16), firstAddition.welcome, firstAddition.ratchet_tree));
    lateOwner.create_group(GROUP_ID);
    const secondAddition = lateOwner.add_recipient(late.key_package());
    late.join_group(GROUP_ID, secondAddition.welcome, secondAddition.ratchet_tree);
    assert.throws(() => late.join_group(GROUP_ID, secondAddition.welcome, secondAddition.ratchet_tree));
    const plaintext = text('welcome late');
    const ciphertext = lateOwner.create_message(aadHex('welcome-aad'), plaintext);
    assert.equal(toHex(late.decrypt_message(aadHex('welcome-aad'), ciphertext)), toHex(plaintext));
    const reply = text('hello late owner from late');
    const replyCiphertext = late.create_message(aadHex('late-reply'), reply);
    assert.equal(toHex(lateOwner.decrypt_message(aadHex('late-reply'), replyCiphertext)), toHex(reply));
  } finally {
    alice.free();
    wrongGroup.free();
    lateOwner.free();
    late.free();
  }
}
console.log('WASM MlsSession join checks passed');

// Oversized (>64KiB Welcome, >128KiB ratchet tree) and malformed join inputs
// are rejected without initializing state. A Welcome that reaches processing
// is not reused: a tampered Welcome or a well-formed foreign ratchet tree is
// rejected after consuming the joiner's KeyPackage. Recovery uses a NEW owner
// session with a different device identity and a NEW group ID: the probe Add
// already merged the joiner's identity into the original owner's group, and
// MLS forbids re-adding an identity that is already a leaf. One fresh
// Add/Welcome joins the new group and exchanges messages in both directions;
// a same-Welcome retry with the same participant is not supported recovery.
{
  const owner = new pkg.MlsSession(ALICE_DEVICE);
  const joiner = new pkg.MlsSession(BOB_DEVICE);
  let recoveryOwner;
  try {
    owner.create_group(GROUP_ID);
    const oversizedWelcome = '00'.repeat(64 * 1024 + 1);
    assert.throws(() => joiner.join_group(GROUP_ID, oversizedWelcome, '00'));
    const oversizedTree = '00'.repeat(128 * 1024 + 1);
    assert.throws(() => joiner.join_group(GROUP_ID, '00', oversizedTree));
    assert.throws(() => joiner.join_group(GROUP_ID, '00', '00'));
    // A real Welcome with a malformed ratchet tree that fails TLS decoding is
    // rejected before the Welcome is processed, so this malformed input does
    // not consume the joiner's KeyPackage. A well-formed tree from another
    // group or a tampered Welcome is rejected after consuming it and cannot
    // be retried.
    const probeAddition = owner.add_recipient(joiner.key_package());
    assert.throws(() => joiner.join_group(GROUP_ID, probeAddition.welcome, '00'));
    // The probe Add already placed the joiner's device identity in the
    // original owner's group, so a second Add there would fail. Recovery uses
    // fresh sessions and a fresh group, not a same-Welcome retry: create a
    // new owner identity and group, then one fresh Add/Welcome.
    recoveryOwner = new pkg.MlsSession('68'.repeat(16));
    const recoveryGroupId = 'aa'.repeat(16);
    recoveryOwner.create_group(recoveryGroupId);
    const addition = recoveryOwner.add_recipient(joiner.key_package());
    joiner.join_group(recoveryGroupId, addition.welcome, addition.ratchet_tree);
    const plaintext = text('after rejected joins');
    const ciphertext = recoveryOwner.create_message(aadHex('fresh-aad'), plaintext);
    assert.equal(toHex(joiner.decrypt_message(aadHex('fresh-aad'), ciphertext)), toHex(plaintext));
    const reply = text('joiner reply');
    const replyCiphertext = joiner.create_message(aadHex('fresh-reply'), reply);
    assert.equal(toHex(recoveryOwner.decrypt_message(aadHex('fresh-reply'), replyCiphertext)), toHex(reply));
  } finally {
    owner.free();
    joiner.free();
    recoveryOwner?.free();
  }
}
console.log('WASM MlsSession oversized/garbage join rejection and recovery passed');

// Malformed, nil, out-of-order and oversized inputs throw instead of
// initializing state or panicking. Budgets follow src/group.rs.
{
  assert.throws(() => new pkg.MlsSession('00'.repeat(16)));
  assert.throws(() => new pkg.MlsSession(''));
  assert.throws(() => new pkg.MlsSession('11'.repeat(15)));
  assert.throws(() => new pkg.MlsSession('11'.repeat(17)));
  assert.throws(() => new pkg.MlsSession('zz'.repeat(16)));
  const session = new pkg.MlsSession('55'.repeat(16));
  try {
    assert.match(session.key_package(), /^[0-9a-f]+$/);
    assert.throws(() => session.create_message(aadHex('aad'), text('no group')));
    assert.throws(() => session.decrypt_message(aadHex('aad'), '00'));
    assert.throws(() => session.add_recipient('00'));
    assert.throws(() => session.create_group('00'.repeat(16)));
    assert.throws(() => session.create_group('7'));
    session.create_group(GROUP_ID);
    assert.throws(() => session.create_group(GROUP_ID));
    assert.throws(() => session.create_message('', text('empty aad')));
    assert.throws(() => session.create_message(aadHex('aad'), new Uint8Array(0)));
    assert.throws(() => session.create_message(aadHex('aad'), new Uint8Array(16 * 1024 + 1)));
    assert.throws(() => session.create_message(toHex(new Uint8Array(1025)), text('oversized aad')));
    assert.throws(() => session.add_recipient(''));
    assert.throws(() => session.add_recipient('zz'));
    assert.throws(() => session.add_recipient(toHex(new Uint8Array(16 * 1024 + 1))));
    assert.throws(() => session.decrypt_message(aadHex('aad'), 'zz'));
    assert.throws(() => session.decrypt_message(aadHex('aad'), '00'));
    assert.throws(() => session.decrypt_message(aadHex('aad'), toHex(new Uint8Array(64 * 1024 + 1))));
    assert.throws(() => session.join_group(GROUP_ID, '', '00'));
  } finally {
    session.free();
  }
}
console.log('WASM MlsSession input validation passed');

// The maximum plaintext budget is accepted end to end.
{
  const { alice, bob } = connectedSessions();
  try {
    const maxPlaintext = new Uint8Array(16 * 1024).fill(0x61);
    const ciphertext = alice.create_message(aadHex('max-aad'), maxPlaintext);
    assert.equal(toHex(bob.decrypt_message(aadHex('max-aad'), ciphertext)), toHex(maxPlaintext));
  } finally {
    alice.free();
    bob.free();
  }
}
console.log('WASM MlsSession plaintext budget boundary passed');
const attachmentRoom = '11'.repeat(16);
const attachmentGroup = '22'.repeat(16);
const attachmentDevice = '33'.repeat(16);
const attachmentContent = '44'.repeat(16);
const attachmentIds = [attachmentRoom, attachmentGroup, attachmentDevice, attachmentContent];
const attachmentText = (value) => new TextEncoder().encode(value);
const maxAttachmentPlaintext = 10 * 1024 * 1024 - 29;

assert.equal(typeof pkg.seal_attachment_wasm, 'function');
assert.equal(typeof pkg.open_attachment_wasm, 'function');
const sealAttachment = (plaintext, ids = attachmentIds) => pkg.seal_attachment_wasm(...ids, plaintext);
const openAttachment = (key, ciphertext, ids = attachmentIds) => pkg.open_attachment_wasm(...ids, key, ciphertext);

const attachmentPlaintext = attachmentText('synthetic attachment plaintext');
const sealed = sealAttachment(attachmentPlaintext);
assert.ok(sealed.ciphertext instanceof Uint8Array);
assert.ok(sealed.key instanceof Uint8Array);
assert.equal(sealed.key.length, 16);
assert.equal(sealed.ciphertext.length, attachmentPlaintext.length + 29);
assert.equal(sealed.ciphertext[0], 1);
assert.ok(!Buffer.from(sealed.ciphertext).includes(Buffer.from(attachmentPlaintext)));
assert.deepEqual(openAttachment(sealed.key, sealed.ciphertext), attachmentPlaintext);
assert.deepEqual(openAttachment(sealed.key, sealed.ciphertext), attachmentPlaintext);

const sealedAgain = sealAttachment(attachmentPlaintext);
assert.notDeepEqual(sealedAgain.key, sealed.key);
assert.notDeepEqual(sealedAgain.ciphertext.slice(1, 13), sealed.ciphertext.slice(1, 13));
assert.notDeepEqual(sealedAgain.ciphertext, sealed.ciphertext);
console.log('WASM attachment round trip and random generation passed');

for (let index = 0; index < attachmentIds.length; index += 1) {
  const wrongIds = [...attachmentIds];
  wrongIds[index] = '55'.repeat(16);
  assert.throws(() => openAttachment(sealed.key, sealed.ciphertext, wrongIds));
}
const wrongKey = sealed.key.slice();
wrongKey[0] ^= 1;
assert.throws(() => openAttachment(wrongKey, sealed.ciphertext));
for (const index of [1, 13, sealed.ciphertext.length - 1]) {
  const tampered = sealed.ciphertext.slice();
  tampered[index] ^= 1;
  assert.throws(() => openAttachment(sealed.key, tampered));
}
const wrongVersion = sealed.ciphertext.slice();
wrongVersion[0] = 2;
assert.throws(() => openAttachment(sealed.key, wrongVersion));
assert.throws(() => openAttachment(sealed.key, sealed.ciphertext.slice(0, -1)));
const trailing = new Uint8Array(sealed.ciphertext.length + 1);
trailing.set(sealed.ciphertext);
assert.throws(() => openAttachment(sealed.key, trailing));
console.log('WASM attachment binding and tamper rejection passed');

for (let index = 0; index < attachmentIds.length; index += 1) {
  for (const invalid of ['', '00'.repeat(16), 'zz'.repeat(16), '11'.repeat(15)]) {
    const invalidIds = [...attachmentIds];
    invalidIds[index] = invalid;
    assert.throws(() => sealAttachment(attachmentPlaintext, invalidIds));
  }
}
for (const length of [0, 15, 17]) {
  assert.throws(() => openAttachment(new Uint8Array(length), sealed.ciphertext));
}
assert.throws(() => openAttachment(sealed.key, new Uint8Array(0)), /invalid ciphertext size/);
for (const length of [1, 28]) {
  assert.throws(() => openAttachment(sealed.key, sealed.ciphertext.slice(0, length)), /invalid ciphertext size/);
}
assert.throws(() => sealAttachment(new Uint8Array(0)));
assert.throws(() => sealAttachment(new Uint8Array(maxAttachmentPlaintext + 1)));
const oversizedCiphertext = new Uint8Array(10 * 1024 * 1024 + 1);
oversizedCiphertext.set(sealed.ciphertext);
assert.throws(() => openAttachment(sealed.key, oversizedCiphertext), /invalid ciphertext size/);
const maxPlaintext = new Uint8Array(maxAttachmentPlaintext).fill(0x61);
const maxSealed = sealAttachment(maxPlaintext);
assert.equal(maxSealed.ciphertext.length, 10 * 1024 * 1024);
const maxOpened = openAttachment(maxSealed.key, maxSealed.ciphertext);
assert.equal(maxOpened.length, maxPlaintext.length);
assert.equal(maxOpened[0], 0x61);
assert.equal(maxOpened[maxOpened.length - 1], 0x61);
console.log('WASM attachment malformed input and budget checks passed');

assert.throws(
  () => openAttachment(wrongKey, sealed.ciphertext),
  (error) => {
    const message = String(error);
    assert.ok(!message.includes('synthetic attachment plaintext'));
    assert.ok(!message.includes(Buffer.from(sealed.key).toString('hex')));
    assert.ok(!message.includes(attachmentRoom));
    return true;
  },
);
console.log('WASM attachment errors do not echo secrets');
