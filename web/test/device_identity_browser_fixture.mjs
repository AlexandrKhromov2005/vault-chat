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
const trustUpdatedAt = '2026-12-18T12:00:00Z';
let deviceVector = null;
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
    if (method === 'GET' && path.startsWith('/api/v1/users/') && path.endsWith('/device-trust')) {
      assert(deviceVector, 'device identity trust vector was not loaded');
      const userId = decodeURIComponent(
        path.slice('/api/v1/users/'.length, -'/device-trust'.length),
      );
      assert(userId === deviceVector.user_id, 'trust requested for wrong user');
      assert(deviceVector.add_list.version === 2, 'trust vector did not contain version 2');
      return {
        user_id: deviceVector.user_id,
        version: 2,
        list_wire: deviceVector.add_list.wire_hex,
        link_wire: deviceVector.link.wire_hex,
        updated_at: trustUpdatedAt,
      };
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

    const vectorResponse = await fetch('/app/e2ee/test-vectors/device-identity.json');
    assert(vectorResponse.ok, 'device identity vector fetch failed');
    deviceVector = await vectorResponse.json();
    const withoutWireHex = ({ wire_hex: _wireHex, ...value }) => value;
    const bootstrapV1 = JSON.stringify({
      user_id: deviceVector.user_id,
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
    const expectedV2 = JSON.stringify({
      user_id: deviceVector.user_id,
      version: 2,
      entries: deviceVector.add_list.entries,
      challenge_tombstones: [activeTombstone],
    });
    const expectedV3 = JSON.stringify({
      user_id: deviceVector.user_id,
      version: 3,
      entries: deviceVector.revoke_list.entries,
      challenge_tombstones: [activeTombstone],
    });
    const trustNow = String(deviceVector.now);

    const preview = await first.trustPreview(deviceVector.user_id);
    assert(preview.userId === deviceVector.user_id &&
      preview.subjectUserId === deviceVector.user_id, 'trust preview returned wrong user');
    assert(preview.version === '2', 'trust preview returned wrong version');
    assert(preview.listWire === deviceVector.add_list.wire_hex &&
      preview.linkWire === deviceVector.link.wire_hex, 'trust preview returned wrong wires');
    assert(preview.updatedAt === trustUpdatedAt, 'trust preview returned wrong timestamp');
    assert(preview.listJson === JSON.stringify(withoutWireHex(deviceVector.add_list)),
      'trust preview list decode mismatch');
    assert(preview.linkJson === JSON.stringify(withoutWireHex(deviceVector.link)),
      'trust preview link decode mismatch');

    const bootstrapped = await first.trustBootstrap(deviceVector.user_id, bootstrapV1, trustNow);
    assert(bootstrapped.kind === 'accepted' && bootstrapped.version === '1' &&
      bootstrapped.state_json === bootstrapV1, 'trust bootstrap state mismatch');

    const added = await first.trustAcceptAdd(
      deviceVector.user_id,
      deviceVector.add_list.wire_hex,
      deviceVector.link.wire_hex,
      trustNow,
    );
    assert(added.kind === 'accepted' && added.version === '2' &&
      added.state_json === expectedV2, 'trust accept-add state mismatch');

    const revoked = await first.trustAcceptRevokeOrUpdate(
      deviceVector.user_id,
      deviceVector.revoke_list.wire_hex,
      trustNow,
    );
    assert(revoked.kind === 'accepted' && revoked.version === '3' &&
      revoked.state_json === expectedV3, 'trust accept-revoke state mismatch');

    const trustStatus = await first.trustStatus(deviceVector.user_id);
    assert(trustStatus.kind === 'accepted' && trustStatus.version === '3' &&
      trustStatus.state_json === expectedV3, 'trust status state mismatch');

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
      trustVersion: 3,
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
