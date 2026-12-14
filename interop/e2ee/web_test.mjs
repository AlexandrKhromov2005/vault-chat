import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import pkg from './pkg/vault_e2ee.js';
const { verify_crypto_basics_wasm } = pkg;

const input = readFileSync(new URL('./test-vectors/crypto-basics.json', import.meta.url), 'utf8');
assert.ok(verify_crypto_basics_wasm(input) > 0);
console.log('WASM crypto-basics vectors passed');
