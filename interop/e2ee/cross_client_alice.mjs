// Issue #199 cross-client acceptance scenario: Node/WASM side (tests only).
//
// Keeps ONE live Alice MlsSession in the WASM build and speaks a deterministic
// line protocol on stdin/stdout. The Kotlin driver is
// kotlin/src/test/kotlin/vault/e2ee/CrossClientAcceptanceTest.kt, which creates
// Bob through the UniFFI MlsSession object. Build the WASM package first, per
// ADR 0012: `wasm-pack build --dev --target nodejs --out-dir pkg`.
//
// The same process can also host a second WASM session (the "joiner") that
// joins a Kotlin-owned group, so the acceptance covers both directions of
// Add/Welcome generation: WASM adds Kotlin, and Kotlin adds WASM.
//
// Protocol: one command per line, single-space delimited, all payloads
// lowercase hex (plaintext bytes are hex-encoded UTF-8). No JSON.
//   (startup)               -> READY
//   ADD <key_package>       -> ADDITION <commit> <welcome> <ratchet_tree>
//   SEND <aad> <plaintext>  -> CIPHERTEXT <ciphertext>
//   RECV <aad> <ciphertext> -> PLAINTEXT <plaintext>
//   JOINER_NEW <device>     -> JOINER_READY
//   JOINER_KP               -> JOINER_KEY_PACKAGE <key_package>
//   JOINER_JOIN <group> <welcome> <ratchet_tree> -> JOINER_JOINED
//   JOINER_SEND <aad> <plaintext>  -> JOINER_CIPHERTEXT <ciphertext>
//   JOINER_RECV <aad> <ciphertext> -> JOINER_PLAINTEXT <plaintext>
//   QUIT                    -> exit 0
//   malformed input or any operation failure -> ERROR <reason>, exit 1
// ADD/SEND/RECV act on Alice; JOINER_* act on the joiner. Only public MLS
// objects and synthetic test plaintext cross the wire; no private state is exported.
// stdin EOF (driver died) exits cleanly; the Kotlin side enforces bounded
// waits and destroys this child on failure.
//
// WASM API used (implemented in src/session.rs):
//   new pkg.MlsSession(deviceIdentityHex), create_group(groupIdHex),
//   key_package(), add_recipient(keyPackageHex) -> {commit, welcome, ratchet_tree},
//   join_group(expectedGroupIdHex, welcomeHex, ratchetTreeHex),
//   create_message(aadHex, plaintextBytes) -> ciphertextHex,
//   decrypt_message(expectedAadHex, ciphertextHex) -> plaintextBytes.
// Fixed synthetic identities below are shared with the Kotlin driver.

import { createInterface } from 'node:readline';
import pkg from './pkg/vault_e2ee.js';

const ALICE_DEVICE = '11'.repeat(16);
const GROUP_ID = '77'.repeat(16);

const isHex = (value) => value.length > 0 && value.length % 2 === 0 && /^[0-9a-f]+$/.test(value);
const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (value) => new Uint8Array(Buffer.from(value, 'hex'));

function fail(reason) {
  console.log(`ERROR ${reason}`);
  process.exit(1);
}

let alice;
try {
  alice = new pkg.MlsSession(ALICE_DEVICE);
  alice.create_group(GROUP_ID);
} catch (err) {
  fail(`alice session unavailable: ${err && err.message ? err.message : err}`);
}

// Second WASM session, created on demand to join a Kotlin-owned group.
let joiner = null;
function requireJoiner() {
  if (!joiner) fail('joiner session not created');
  return joiner;
}
function freeAll() {
  alice.free();
  if (joiner) joiner.free();
}

const lines = createInterface({ input: process.stdin, terminal: false });
console.log('READY');

lines.on('line', (line) => {
  const [command, ...args] = line.split(' ');
  try {
    if (command === 'ADD' && args.length === 1 && isHex(args[0])) {
      const { commit, welcome, ratchet_tree } = alice.add_recipient(args[0]);
      console.log(`ADDITION ${commit} ${welcome} ${ratchet_tree}`);
    } else if (command === 'SEND' && args.length === 2 && isHex(args[0]) && isHex(args[1])) {
      console.log(`CIPHERTEXT ${alice.create_message(args[0], fromHex(args[1]))}`);
    } else if (command === 'RECV' && args.length === 2 && isHex(args[0]) && isHex(args[1])) {
      console.log(`PLAINTEXT ${toHex(alice.decrypt_message(args[0], args[1]))}`);
    } else if (command === 'JOINER_NEW' && args.length === 1 && isHex(args[0])) {
      if (joiner) fail('joiner session already created');
      joiner = new pkg.MlsSession(args[0]);
      console.log('JOINER_READY');
    } else if (command === 'JOINER_KP' && args.length === 0) {
      console.log(`JOINER_KEY_PACKAGE ${requireJoiner().key_package()}`);
    } else if (command === 'JOINER_JOIN' && args.length === 3 && args.every(isHex)) {
      requireJoiner().join_group(args[0], args[1], args[2]);
      console.log('JOINER_JOINED');
    } else if (command === 'JOINER_SEND' && args.length === 2 && isHex(args[0]) && isHex(args[1])) {
      console.log(`JOINER_CIPHERTEXT ${requireJoiner().create_message(args[0], fromHex(args[1]))}`);
    } else if (command === 'JOINER_RECV' && args.length === 2 && isHex(args[0]) && isHex(args[1])) {
      console.log(`JOINER_PLAINTEXT ${toHex(requireJoiner().decrypt_message(args[0], args[1]))}`);
    } else if (command === 'QUIT' && args.length === 0) {
      freeAll();
      process.exit(0);
    } else {
      fail(`malformed command: ${line}`);
    }
  } catch (err) {
    fail(`operation failed: ${err && err.message ? err.message : err}`);
  }
});

lines.on('close', () => {
  freeAll();
  process.exit(0);
});