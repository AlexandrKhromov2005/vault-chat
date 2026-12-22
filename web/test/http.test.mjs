import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ApiError, parseRetryAfter, requestBlob, requestJSON } from '../static/app/http.mjs';
import { apiError, fakeFetch } from './fakes.mjs';

test('sends JSON with a bearer token and returns the parsed body', async () => {
  const fetchFn = fakeFetch([{ status: 200, body: { user_id: 'u-1' } }]);

  const body = await requestJSON(fetchFn, 'POST', '/api/v1/auth/login', {
    body: { email: 'a@b.co' },
    token: 'tok',
  });

  assert.deepEqual(body, { user_id: 'u-1' });
  assert.deepEqual(fetchFn.calls, [{
    url: '/api/v1/auth/login',
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok' },
    body: { email: 'a@b.co' },
  }]);
});

test('omits the body and token when there are none', async () => {
  const fetchFn = fakeFetch([{ status: 200, body: {} }]);

  await requestJSON(fetchFn, 'GET', '/api/v1/rooms');

  assert.deepEqual(fetchFn.calls[0].headers, {});
  assert.equal(fetchFn.calls[0].body, undefined);
});

test('returns null for 204 No Content', async () => {
  const fetchFn = fakeFetch([{ status: 204 }]);

  assert.equal(await requestJSON(fetchFn, 'POST', '/api/v1/auth/logout', { body: {} }), null);
});

test('turns the Gateway error envelope into ApiError', async () => {
  const fetchFn = fakeFetch([apiError(409, 'already_exists', 'email already registered')]);

  await assert.rejects(requestJSON(fetchFn, 'POST', '/api/v1/auth/register', { body: {} }), (err) => {
    assert.ok(err instanceof ApiError);
    assert.equal(err.status, 409);
    assert.equal(err.code, 'already_exists');
    assert.equal(err.message, 'email already registered');
    return true;
  });
});

test('reports a response without the envelope by its status', async () => {
  const fetchFn = fakeFetch([{ status: 502 }]);

  await assert.rejects(requestJSON(fetchFn, 'GET', '/api/v1/rooms'), {
    name: 'ApiError',
    status: 502,
    code: 'http_error',
  });
});

test('keeps a valid Retry-After header on ApiError', async () => {
  const fetchFn = fakeFetch([
    { status: 429, headers: { 'Retry-After': '45' }, body: { error: { code: 'rate_limited', message: 'slow down' } } },
  ]);

  await assert.rejects(requestJSON(fetchFn, 'GET', '/api/v1/rooms'), (err) => {
    assert.ok(err instanceof ApiError);
    assert.equal(err.status, 429);
    assert.equal(err.retryAfterMs, 45_000);
    return true;
  });
});

test('parseRetryAfter reads delay-seconds, HTTP dates and rejects invalid values', () => {
  const now = Date.parse('2026-12-20T10:00:00Z');

  assert.equal(parseRetryAfter('120', now), 120_000);
  assert.equal(parseRetryAfter(' 0 ', now), 0);
  assert.equal(parseRetryAfter('Sun, 20 Dec 2026 10:02:00 GMT', now), 120_000);
  assert.equal(parseRetryAfter('Sun, 20 Dec 2026 09:58:00 GMT', now), 0);
  for (const invalid of [undefined, null, '', '   ', '-1', '+5', '1.5', 'soon', 'not a date',
    '999999999999999999999999', '9007199254740991']) {
    assert.equal(parseRetryAfter(invalid, now), null, `expected ${String(invalid)} to be rejected`);
  }
});

test('reports a network failure as status 0', async () => {
  const fetchFn = fakeFetch([new TypeError('Failed to fetch')]);

  await assert.rejects(requestJSON(fetchFn, 'GET', '/api/v1/rooms'), {
    name: 'ApiError',
    status: 0,
    code: 'network',
  });
});

test('sends FormData as it is, leaving the content type to fetch', async () => {
  const fetchFn = fakeFetch([{ status: 201, body: { file_id: 'f-1' } }]);
  const form = new FormData();
  form.append('file', new Blob(['hello']), 'notes.txt');

  const body = await requestJSON(fetchFn, 'POST', '/api/v1/rooms/r-1/files', { body: form, token: 'tok' });

  assert.deepEqual(body, { file_id: 'f-1' });
  // fetch sets multipart/form-data with the boundary itself.
  assert.deepEqual(fetchFn.calls[0].headers, { Authorization: 'Bearer tok' });
  assert.equal(fetchFn.calls[0].body, form);
});

test('requestBlob returns the response bytes', async () => {
  const fetchFn = fakeFetch([{ status: 200, bytes: 'file content' }]);

  const blob = await requestBlob(fetchFn, '/api/v1/files/f-1/content', { token: 'tok' });

  assert.equal(await blob.text(), 'file content');
  assert.deepEqual(fetchFn.calls[0], {
    url: '/api/v1/files/f-1/content',
    method: 'GET',
    headers: { Authorization: 'Bearer tok' },
    body: undefined,
  });
});

test('requestBlob reports errors like requestJSON', async () => {
  const fetchFn = fakeFetch([apiError(404, 'not_found', 'file not found')]);

  await assert.rejects(requestBlob(fetchFn, '/api/v1/files/f-1/content', { token: 'tok' }), {
    name: 'ApiError',
    status: 404,
  });
});

test('requestJSON aborts a request that exceeds timeoutMs', async () => {
  let signal;
  const fetchFn = (_path, init) => {
    signal = init.signal;
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    });
  };

  await assert.rejects(
    requestJSON(fetchFn, 'GET', '/api/v1/devices/device-id', { timeoutMs: 5 }),
    (err) => err instanceof ApiError && err.code === 'timeout' && err.status === 0,
  );
  assert.equal(signal.aborted, true);
});
