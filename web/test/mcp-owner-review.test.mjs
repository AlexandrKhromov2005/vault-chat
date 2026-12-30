import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MCPOwnerReview } from '../static/app/mcp-owner-review.mjs';

const ID = '11111111-1111-4111-8111-111111111111';
const AGENT = '22222222-2222-4222-8222-222222222222';
const ROOM = '33333333-3333-4333-8333-333333333333';
const PENDING = '44444444-4444-4444-8444-444444444444';
const PROOF = 'mcp-review1.' + 'A'.repeat(43);
const PREFIX = '/api/v1/mcp/owner-review/';
const proposed = () => ({ agent_id: AGENT, issuer: 'https://as.example.test', subject: 'synthetic-owner',
  client_id: 'synthetic-client', resource: 'https://mcp.example.test/mcp', room_ids: [ROOM], scope: 'mcp:read',
  grant_expires_at: '2027-01-01T00:00:00.000Z', prior_grant_id: '', prior_epoch: '', prior_version: '' });
const preview = (value = proposed()) => ({ review_id: ID, snapshot: value, challenge: PROOF,
  created_at: '2026-12-30T12:00:00Z', expires_at: '2026-12-30T12:02:00Z' });
const pending = () => ({ state: 'pending', pending_id: PENDING });
const deferred = () => { let resolve; const promise = new Promise((r) => { resolve = r; }); return { promise, resolve }; };
const json = (value, status = 200) => ({ status, ok: status >= 200 && status < 300,
  headers: { get: (name) => name.toLowerCase() === 'content-type' ? 'application/json' : null },
  async text() { return JSON.stringify(value); } });

function fixture(answers, session = { generation: 1, async validAccessToken() { return 'access-1'; }, async refresh() { throw new Error('forbidden automatic retry'); } }) {
  const calls = [];
  const client = new MCPOwnerReview({ session, fetchFn: async (path, init) => {
    calls.push({ path, init, body: JSON.parse(init.body) });
    const answer = answers.shift();
    assert.ok(answer, `unplanned request: ${path}`);
    return typeof answer === 'function' ? answer() : answer;
  } });
  return { client, calls, session };
}

test('review captures exact snapshot and immutable handle, uses same-origin bearer only', async () => {
  const token = deferred();
  const session = { generation: 1, validAccessToken: () => token.promise };
  const original = proposed();
  const { client, calls } = fixture([json(preview()), json(pending())], session);
  const preparing = client.prepare(original);
  original.room_ids.push(AGENT);
  original.scope = 'other';
  token.resolve('access-1');
  const handle = await preparing;
  assert.deepEqual(calls[0].body, proposed());
  assert.deepEqual(handle.snapshot, proposed());
  assert.equal(Object.isFrozen(handle), true);
  assert.equal(Object.isFrozen(handle.snapshot), true);
  assert.equal(Object.isFrozen(handle.snapshot.room_ids), true);
  assert.equal(Object.hasOwn(handle, 'challenge'), false);
  assert.throws(() => handle.snapshot.room_ids.push(AGENT), TypeError);
  assert.deepEqual(await client.confirm(handle, 'synthetic-password'), pending());
  assert.deepEqual(calls.map((r) => r.path), [PREFIX + 'prepare', PREFIX + 'confirm']);
  assert.deepEqual(calls[1].body, { review_id: ID, challenge: PROOF, password: 'synthetic-password' });
  for (const { init } of calls) {
    assert.equal(init.method, 'POST');
    assert.equal(init.mode, 'same-origin');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.redirect, 'error');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.deepEqual(init.headers, { Authorization: 'Bearer access-1', 'Content-Type': 'application/json', 'X-Vault-MCP-Review': '1' });
  }
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.equal(calls.length, 2);
});

test('a 401 never repeats the password; explicit status resolves uncertain result', async () => {
  const { client, calls } = fixture([json(preview()), json({ error: { message: 'do not expose backend detail' } }, 401), json(pending())]);
  const handle = await client.prepare(proposed());
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { status: 401, code: 'review_rejected' });
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.deepEqual(await client.status(handle), pending());
  assert.deepEqual(calls.map((r) => r.path), [PREFIX + 'prepare', PREFIX + 'confirm', PREFIX + 'status']);
  assert.deepEqual(calls[2].body, { review_id: ID });
});

test('network failure burns local one-use state without automatically retrying', async () => {
  const { client, calls } = fixture([json(preview()), () => { throw new Error('synthetic sensitive network detail'); }, json({ state: 'claimed' })]);
  const handle = await client.prepare(proposed());
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'review_unavailable' });
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.deepEqual(await client.status(handle), { state: 'claimed' });
  assert.equal(calls.length, 3);
});

test('old review cannot be used after session generation changes', async () => {
  const { client, session, calls } = fixture([json(preview())]);
  const handle = await client.prepare(proposed());
  session.generation++;
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'unauthenticated' });
  await assert.rejects(client.status(handle), { code: 'unauthenticated' });
  await assert.rejects(client.cancel(handle), { code: 'unauthenticated' });
  assert.equal(calls.length, 1);
});

test('generation change while obtaining token prevents the request', async () => {
  const token = deferred();
  const session = { generation: 1, validAccessToken: () => token.promise };
  const { client, calls } = fixture([], session);
  const preparing = client.prepare(proposed());
  session.generation++;
  token.resolve('new-user-token');
  await assert.rejects(preparing, { code: 'unauthenticated' });
  assert.equal(calls.length, 0);
});

test('a successful stale response is never shown, even if switch is while parsing body', async () => {
  const { client, session, calls } = fixture([json(preview()), () => ({ ...json(pending()), async text() {
    session.generation++;
    return JSON.stringify(pending());
  } })]);
  const handle = await client.prepare(proposed());
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'unauthenticated' });
  assert.equal(calls.length, 2);
  await assert.rejects(client.status(handle), { code: 'unauthenticated' });
});

test('late prepare response after account switch does not create a handle', async () => {
  const reply = deferred();
  const { client, session, calls } = fixture([() => reply.promise]);
  const preparing = client.prepare(proposed());
  await Promise.resolve();
  session.generation++;
  reply.resolve(json(preview()));
  await assert.rejects(preparing, { code: 'unauthenticated' });
  assert.equal(calls.length, 1);
});

test('mutated server snapshot or secret-bearing status is rejected', async () => {
  const wrong = proposed(); wrong.room_ids = [AGENT];
  const { client } = fixture([json(preview(wrong)), json(preview()), json({ ...pending(), nonce: 'unexpected' })]);
  await assert.rejects(client.prepare(proposed()), { code: 'review_unavailable' });
  const handle = await client.prepare(proposed());
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'review_unavailable' });
});

test('cancel discards local confirmation secret and sends no other fields', async () => {
  const { client, calls } = fixture([json(preview()), { status: 204, ok: true }, json({ state: 'cancelled' })]);
  const handle = await client.prepare(proposed());
  await client.cancel(handle);
  assert.deepEqual(calls[1].body, { review_id: ID });
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.deepEqual(await client.status(handle), { state: 'cancelled' });
});

test('renewal epoch is lossless decimal string and partial binding is refused', async () => {
  const renewal = { ...proposed(), prior_grant_id: PENDING, prior_epoch: '9007199254740993', prior_version: '2' };
  const { client, calls } = fixture([json(preview(renewal))]);
  await assert.rejects(client.prepare({ ...renewal, prior_version: '' }), { code: 'invalid_review' });
  await assert.rejects(client.prepare({ ...renewal, prior_epoch: 9007199254740993 }), { code: 'invalid_review' });
  const handle = await client.prepare(renewal);
  assert.equal(handle.snapshot.prior_epoch, '9007199254740993');
  assert.equal(calls[0].body.prior_epoch, '9007199254740993');
});
