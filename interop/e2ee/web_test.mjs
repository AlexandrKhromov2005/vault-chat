import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import pkg from './pkg/vault_e2ee.js';
const { verify_crypto_basics_wasm, verify_message_protection_wasm, verify_secret_tree_wasm } = pkg;

const input = readFileSync(new URL('./test-vectors/crypto-basics.json', import.meta.url), 'utf8');
assert.ok(verify_crypto_basics_wasm(input) > 0);
console.log('WASM crypto-basics vectors passed');

const metadata = {
  version: 1,
  room_id: '00000000-0000-4000-8000-000000000001',
  group_id: '00000000000000000000000000000001',
  epoch: 7,
  sender_device_id: '00000000-0000-4000-8000-000000000002',
  client_message_id: '00000000-0000-4000-8000-000000000003',
  content_type: 1,
  private_message: '01020304',
};
const encoded = pkg.envelope_encode_wasm(JSON.stringify(metadata));
const decoded = JSON.parse(pkg.envelope_decode_wasm(encoded));
assert.deepEqual(decoded, metadata);
const aad = pkg.envelope_aad_wasm(encoded);
assert.equal(aad, '0100000000000040008000000000000001000000000000000000000000000000010000000000000007000000000000400080000000000000020000000000004000800000000000000301');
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
