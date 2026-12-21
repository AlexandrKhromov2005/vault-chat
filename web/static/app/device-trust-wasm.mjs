// Lazy loader for the same-origin WASM device-trust engine. The generated
// wasm-bindgen JavaScript and binary are not imported statically, so Workers
// that only perform device-identity operations never fetch them and a missing
// or mismatched deployment only disables trust operations.

import { DeviceIdentityError } from './device-identity-core.mjs';

const MODULE_PATH = './e2ee/vault_e2ee.js';
const WASM_FILE = 'vault_e2ee_bg.wasm';
const REQUIRED_EXPORTS = Object.freeze([
  'decode_device_link_wasm',
  'decode_device_list_wasm',
  'trust_bootstrap_wasm',
  'trust_accept_add_wasm',
  'trust_accept_revoke_or_update_wasm',
  'device_link_signing_payload_wasm',
  'device_list_signing_payload_wasm',
  'device_link_assemble_wasm',
  'device_list_assemble_wasm',
  'encode_device_link_wasm',
  'encode_device_list_wasm',
]);

let enginePromise = null;

const trustUnavailable = () => new DeviceIdentityError('trust_unavailable');

function resolveSameOrigin(base, relative) {
  let baseUrl;
  let resolved;
  try {
    baseUrl = new URL(base);
    resolved = new URL(relative, baseUrl);
  } catch {
    throw trustUnavailable();
  }
  if (resolved.origin !== baseUrl.origin) throw trustUnavailable();
  if (typeof globalThis.location === 'object' && typeof globalThis.location?.origin === 'string' &&
    globalThis.location.origin !== 'null' && resolved.origin !== globalThis.location.origin) {
    throw trustUnavailable();
  }
  return resolved;
}

async function initializeTrustEngine() {
  let moduleUrl;
  try {
    moduleUrl = resolveSameOrigin(import.meta.url, MODULE_PATH);
  } catch (error) {
    throw error instanceof DeviceIdentityError ? error : trustUnavailable();
  }

  let generated;
  try {
    generated = await import(moduleUrl.href);
  } catch {
    throw trustUnavailable();
  }
  if (typeof generated?.default !== 'function') throw trustUnavailable();

  const wasmUrl = new URL(WASM_FILE, moduleUrl);
  if (wasmUrl.origin !== moduleUrl.origin ||
    (typeof globalThis.location === 'object' && typeof globalThis.location?.origin === 'string' &&
      globalThis.location.origin !== 'null' && wasmUrl.origin !== globalThis.location.origin)) {
    throw trustUnavailable();
  }

  try {
    await generated.default({ module_or_path: wasmUrl });
  } catch {
    throw trustUnavailable();
  }

  for (const name of REQUIRED_EXPORTS) {
    if (typeof generated[name] !== 'function') throw trustUnavailable();
  }
  return generated;
}

export function loadDeviceTrustEngine() {
  if (enginePromise === null) {
    enginePromise = initializeTrustEngine().catch((error) => {
      enginePromise = null;
      throw error instanceof DeviceIdentityError ? error : trustUnavailable();
    });
  }
  return enginePromise;
}

export const loadDeviceTrustWasm = loadDeviceTrustEngine;
export const loadTrustEngine = loadDeviceTrustEngine;
