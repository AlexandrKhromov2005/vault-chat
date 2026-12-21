import { DeviceIdentity } from '/app/device-identity.mjs';
import { ApiError } from '/app/http.mjs';
import {
  DEVICE_ENROLLMENT_AUDIENCE,
  base64ToBytes,
  bytesToBase64,
  encodeCanonicalDeviceEnrollmentStatement,
} from '/app/device-identity-core.mjs';

const accountId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const session = { generation: 1, user: { id: accountId, username: 'alice' } };
let enrolled = null;
let challengeCount = 0;
let completeCount = 0;
let verifiedCount = 0;
let revokeCount = 0;

const assert = (condition, message) => {
  if (!condition) throw new Error(message);
};

const api = {
  async call(method, path, { body, timeoutMs } = {}) {
    assert(Number.isFinite(timeoutMs) && timeoutMs > 0, 'request timeout missing');
    if (method === 'POST' && path === '/api/v1/devices/enrollment/challenge') {
      challengeCount++;
      const challenge = new Uint8Array(32).fill(challengeCount);
      return {
        challenge: bytesToBase64(challenge),
        expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
        audience: DEVICE_ENROLLMENT_AUDIENCE,
      };
    }
    if (method === 'POST' && path === '/api/v1/devices/enrollment/complete') {
      completeCount++;
      const publicKey = base64ToBytes(body.public_key, 32);
      const challenge = base64ToBytes(body.challenge, 32);
      const signature = base64ToBytes(body.signature, 64);
      const statement = encodeCanonicalDeviceEnrollmentStatement({
        audience: DEVICE_ENROLLMENT_AUDIENCE,
        userId: accountId,
        deviceId: body.device_id,
        challenge,
        publicKey,
      });
      const key = await crypto.subtle.importKey('raw', publicKey, 'Ed25519', false, ['verify']);
      const valid = await crypto.subtle.verify('Ed25519', key, signature, statement);
      assert(valid, 'browser rejected the Worker signature');
      verifiedCount++;
      enrolled = {
        device_id: body.device_id,
        public_key: body.public_key,
        algorithm: 'ed25519',
        enrolled_at: new Date().toISOString(),
      };
      if (completeCount === 1) throw new ApiError(0, 'network', 'synthetic lost response');
      return { ...enrolled };
    }
    if (method === 'GET' && path.startsWith('/api/v1/devices/')) {
      const deviceId = decodeURIComponent(path.slice('/api/v1/devices/'.length));
      if (!enrolled || enrolled.device_id !== deviceId) {
        throw new ApiError(404, 'not_found', 'device not found');
      }
      return { ...enrolled };
    }
    if (method === 'DELETE' && path.startsWith('/api/v1/devices/')) {
      const deviceId = decodeURIComponent(path.slice('/api/v1/devices/'.length));
      assert(enrolled?.device_id === deviceId, 'revoked wrong device');
      enrolled = null;
      revokeCount++;
      return null;
    }
    throw new Error(`unexpected API ${method} ${path}`);
  },
};

window.deviceIdentityAcceptance = (async () => {
  const first = new DeviceIdentity({ api, session });
  const second = new DeviceIdentity({ api, session });
  try {
    const [left, right] = await Promise.all([first.setup(), second.setup()]);
    assert(left.state === 'registered' && right.state === 'registered', 'setup did not register');
    assert(left.deviceId === right.deviceId && left.publicKey === right.publicKey,
      'two tabs created different identities');
    assert(challengeCount === 1 && completeCount === 1 && verifiedCount === 1,
      'response-loss reconciliation created a second enrollment');

    const retried = await first.retry();
    assert(retried.deviceId === left.deviceId && retried.publicKey === left.publicKey,
      'retry changed the local identity');
    assert(challengeCount === 1 && completeCount === 1, 'registered retry enrolled again');

    const forgotten = await first.forget();
    assert(forgotten.state === 'none' && forgotten.forgotten === true, 'forget failed');
    assert(revokeCount === 1 && enrolled === null, 'server revocation missing');
    const status = await first.status();
    assert(status.state === 'none', 'local identity survived forget');
    return {
      deviceId: left.deviceId,
      fingerprint: left.fingerprint,
      challengeCount,
      completeCount,
      verifiedCount,
      revokeCount,
    };
  } finally {
    first.destroy();
    second.destroy();
  }
})();

window.deviceIdentityAcceptance.then(
  (value) => {
    document.getElementById('result').textContent = `PASS ${JSON.stringify(value)}`;
  },
  (error) => {
    document.getElementById('result').textContent = `FAIL ${error}\n${error?.stack ?? ''}`;
  },
);
