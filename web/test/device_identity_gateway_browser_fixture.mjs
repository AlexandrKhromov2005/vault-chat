async function runDeviceIdentityGatewayAcceptance(config) {
  const { Session } = await import('/app/session.mjs');
  const { Api } = await import('/app/api.mjs');
  const { ApiError } = await import('/app/http.mjs');
  const { DeviceIdentity } = await import('/app/device-identity.mjs');

  const assert = (condition, message) => {
    if (!condition) throw new Error(message);
  };

  const session = new Session({
    fetchFn: (path, init) => fetch(path, init),
    storage: sessionStorage,
  });
  await session.register(config.email, config.username, config.password, config.invitationToken);
  const api = new Api({ fetchFn: (path, init) => fetch(path, init), session });
  let challengeCount = 0;
  let completeCount = 0;
  let revokeCount = 0;
  const countingApi = {
    async call(method, path, options = {}) {
      if (method === 'POST' && path === '/api/v1/devices/enrollment/challenge') challengeCount++;
      if (method === 'POST' && path === '/api/v1/devices/enrollment/complete') {
        const result = await api.call(method, path, options);
        completeCount++;
        if (completeCount === 1) throw new ApiError(0, 'network', 'synthetic lost response');
        return result;
      }
      const result = await api.call(method, path, options);
      if (method === 'DELETE' && path.startsWith('/api/v1/devices/')) revokeCount++;
      return result;
    },
  };

  const first = new DeviceIdentity({ api: countingApi, session });
  const second = new DeviceIdentity({ api: countingApi, session });
  try {
    const [left, right] = await Promise.all([first.setup(), second.setup()]);
    assert(left.state === 'registered' && right.state === 'registered', 'setup did not register');
    assert(left.deviceId === right.deviceId && left.publicKey === right.publicKey,
      'two clients created different identities');
    assert(challengeCount === 1 && completeCount === 1,
      'response-loss reconciliation created a second enrollment');

    const remote = await api.call('GET', `/api/v1/devices/${encodeURIComponent(left.deviceId)}`);
    assert(remote.device_id === left.deviceId && remote.public_key === left.publicKey,
      'Gateway stored different device metadata');
    assert(remote.algorithm === 'ed25519' && !remote.revoked_at, 'Gateway did not accept the identity proof');

    const retried = await first.retry();
    assert(retried.deviceId === left.deviceId && retried.publicKey === left.publicKey,
      'retry changed the local identity');
    assert(challengeCount === 1 && completeCount === 1, 'registered retry enrolled again');

    const published = await api.call('PUT', '/api/v1/devices/trust', {
      body: { version: 1, list_wire: 'deadbeef' },
    });
    assert(published.user_id === session.user.id && published.version === 1,
      'Gateway published trust for the wrong owner');
    assert(published.list_wire === 'deadbeef' && !published.link_wire,
      'Gateway changed opaque version-1 wire');
    const retriedTrust = await api.call('PUT', '/api/v1/devices/trust', {
      body: { version: 1, list_wire: 'deadbeef' },
    });
    assert(retriedTrust.updated_at === published.updated_at, 'identical trust retry rewrote state');
    try {
      await api.call('PUT', '/api/v1/devices/trust', {
        body: { version: 1, list_wire: 'cafe' },
      });
      throw new Error('changed trust retry was accepted');
    } catch (error) {
      assert(error?.status === 409 && error?.code === 'already_exists',
        'changed trust retry did not return conflict');
    }
    const updatedTrust = await api.call('PUT', '/api/v1/devices/trust', {
      body: { version: 2, list_wire: 'cafe', link_wire: '0203' },
    });
    assert(updatedTrust.version === 2 && updatedTrust.list_wire === 'cafe' && updatedTrust.link_wire === '0203',
      'Gateway did not store version-2 Link/List');
    const fetchedTrust = await api.call('GET', `/api/v1/users/${encodeURIComponent(session.user.id)}/device-trust`);
    assert(fetchedTrust.version === 2 && fetchedTrust.list_wire === 'cafe' && fetchedTrust.link_wire === '0203',
      'Gateway trust roundtrip returned different wire');
    try {
      await api.call('PUT', '/api/v1/devices/trust', {
        body: { version: 4, list_wire: '00' },
      });
      throw new Error('skipped trust version was accepted');
    } catch (error) {
      assert(error?.status === 409 && error?.code === 'already_exists',
        'skipped trust version did not return conflict');
    }

    const forgotten = await first.forget();
    assert(forgotten.state === 'none' && forgotten.forgotten === true, 'forget failed');
    assert(revokeCount === 1, 'Gateway revocation was not called exactly once');
    const revoked = await api.call('GET', `/api/v1/devices/${encodeURIComponent(left.deviceId)}`);
    assert(typeof revoked.revoked_at === 'string', 'Gateway did not persist revocation');
    const trustAfterRevoke = await api.call('GET', `/api/v1/users/${encodeURIComponent(session.user.id)}/device-trust`);
    assert(trustAfterRevoke.version === 2 && trustAfterRevoke.list_wire === 'cafe',
      'device revocation unexpectedly rewrote trust state');
    const status = await first.status();
    assert(status.state === 'none', 'local identity survived forget');

    return {
      deviceId: left.deviceId,
      fingerprint: left.fingerprint,
      challengeCount,
      completeCount,
      verifiedCount: 1,
      revokeCount,
      remoteRevoked: true,
      trustVersion: 2,
    };
  } finally {
    first.destroy();
    second.destroy();
    await session.logout();
  }
}
