#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT/interop/e2ee"

test "$(wasm-pack --version)" = "wasm-pack 0.15.1"
cargo test --lib --bins --locked --jobs 2
wasm-pack build --dev --target nodejs --out-dir pkg
wasm-pack build --dev --target web --out-dir pkg-web
cargo run --locked --example key_package_fixture -- pkg/key_package_fixture.json
node web_test.mjs

mkdir -p "$ROOT/web/static/app/e2ee"
cp pkg-web/vault_e2ee.js pkg-web/vault_e2ee_bg.wasm "$ROOT/web/static/app/e2ee/"

cd "$ROOT"
node --test \
  web/test/device_trust_wasm_acceptance.mjs \
  web/test/device_trust_publication_acceptance.mjs
PYTHONDONTWRITEBYTECODE=1 python3 web/test/device_identity_browser_acceptance.py
