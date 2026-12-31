import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ApiError } from '../static/app/http.mjs';
import { MCPBoundOwnerReview } from '../static/app/mcp-owner-review.mjs';

const TRANSACTION = '11111111-1111-4111-8111-111111111111';
const AGENT = '22222222-2222-4222-8222-222222222222';
const ROOM = '33333333-3333-4333-8333-333333333333';
const REVIEW = '44444444-4444-4444-8444-444444444444';
const PENDING = '55555555-5555-4555-8555-555555555555';
const PROOF = 'mcp-review1.' + 'A'.repeat(43);
const PREFIX = '/api/v1/mcp/bound-owner-review/';
const principal = { issuer: 'https://as.example.test', subject: 'synthetic-owner',
  client_id: 'synthetic-client', resource: 'https://mcp.example.test/mcp' };
const createProposal = () => ({ transaction_id: TRANSACTION, agent_id: AGENT, room_ids: [ROOM],
  grant_expires_at: new Date(Date.now() + 300_000).toISOString() });
const preview = (value) => ({ transaction_id: value.transaction_id, review_id: REVIEW,
  snapshot: { agent_id: value.agent_id, room_ids: [...value.room_ids], scope: 'mcp:read', ...principal,
    grant_expires_at: value.grant_expires_at, prior_grant_id: '', prior_epoch: '', prior_version: '' }, challenge: PROOF,
  created_at: new Date(Date.now() - 1_000).toISOString(), expires_at: new Date(Date.now() + 60_000).toISOString() });
const pending = () => ({ state: 'pending', pending_id: PENDING });
const deferred = () => { let resolve; const promise = new Promise((r) => { resolve = r; }); return { promise, resolve }; };
const json = (value, status = 200) => ({ status, ok: status >= 200 && status < 300,
  headers: { get: (name) => name.toLowerCase() === 'content-type' ? 'application/json' : null },
  async text() { return JSON.stringify(value); } });
function fixture(answers, session = { generation: 1, async validAccessToken() { return 'access-1'; }, async refresh() { throw new Error('forbidden automatic retry'); } }) {
  const calls = [];
  const client = new MCPBoundOwnerReview({ session, fetchFn: async (path, init) => {
    calls.push({ path, init, body: JSON.parse(init.body) });
    const answer = answers.shift();
    assert.ok(answer, `unplanned request: ${path}`);
    return typeof answer === 'function' ? answer() : answer;
  } });
  return { client, calls, session };
}

test('bound preview copies decision, shows only exact Auth-derived immutable projection, and separate explicit action confirms once', async () => {
  const proposal = createProposal(); const original = structuredClone(proposal); const response = preview(proposal);
  const token = deferred(); const session = { generation: 1, validAccessToken: () => token.promise };
  const { client, calls } = fixture([json(response), json(pending()), json(pending())], session);
  const preparing = client.prepare(proposal);
  proposal.room_ids.push(AGENT); proposal.transaction_id = PENDING;
  token.resolve('access-1'); const handle = await preparing;
  assert.deepEqual(calls.map((r) => r.path), [PREFIX + 'prepare']);
  assert.deepEqual(calls[0].body, original);
  assert.deepEqual(handle, { transaction_id: TRANSACTION, review_id: REVIEW, snapshot: response.snapshot,
    created_at: response.created_at, expires_at: response.expires_at });
  assert.equal(Object.isFrozen(handle), true); assert.equal(Object.isFrozen(handle.snapshot), true);
  assert.equal(Object.isFrozen(handle.snapshot.room_ids), true);
  assert.equal(Object.hasOwn(handle, 'challenge'), false);
  assert.equal(JSON.stringify(handle).includes(PROOF), false);
  assert.throws(() => handle.snapshot.room_ids.push(AGENT), TypeError);
  await assert.rejects(client.confirm({ ...handle }, 'synthetic-password'), { code: 'invalid_review' });
  assert.equal(calls.length, 1);
  assert.deepEqual(await client.confirm(handle, 'synthetic-password'), pending());
  assert.deepEqual(calls[1].body, { review_id: REVIEW, challenge: PROOF, password: 'synthetic-password' });
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.deepEqual(await client.status(handle), pending());
  assert.deepEqual(calls[2].body, { review_id: REVIEW });
  for (const { init } of calls) {
    assert.equal(init.method, 'POST'); assert.equal(init.mode, 'same-origin'); assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store'); assert.equal(init.redirect, 'error'); assert.equal(init.referrerPolicy, 'no-referrer');
    assert.deepEqual(init.headers, { Authorization: 'Bearer access-1', 'Content-Type': 'application/json', 'X-Vault-MCP-Review': '1' });
    assert.ok(init.signal instanceof AbortSignal);
  }
  assert.deepEqual(calls.map((r) => r.path), [PREFIX + 'prepare', PREFIX + 'confirm', PREFIX + 'status']);
});

test('initial Prepare refuses principal, scope, prior, handle and malformed/duplicate decision fields before token lookup', async () => {
  let tokenCalls = 0;
  const { client, calls } = fixture([], { generation: 1, async validAccessToken() { tokenCalls++; return 'token'; } });
  const p = createProposal();
  for (const [field, value] of Object.entries({ issuer: principal.issuer, subject: principal.subject,
    client_id: principal.client_id, resource: principal.resource, scope: 'mcp:read', prior_grant_id: '',
    transaction_handle: 'synthetic-secret', challenge: PROOF, owner_id: AGENT })) {
    await assert.rejects(client.prepare({ ...p, [field]: value }), { code: 'invalid_review' });
  }
  for (const invalid of [{ ...p, transaction_id: 'invalid' }, { ...p, room_ids: [ROOM, ROOM] },
    { ...p, room_ids: [] }, { ...p, grant_expires_at: '2027-01-01T00:00:00.123001Z' },
    { ...p, grant_expires_at: '2027-01-01T03:00:00.000+03:00' },
    { ...p, grant_expires_at: '2027-02-30T00:00:00Z' }]) {
    await assert.rejects(client.prepare(invalid), { code: 'invalid_review' });
  }
  assert.equal(tokenCalls, 0); assert.equal(calls.length, 0);
});

test('reject all mismatched or secret-bearing server projections, including lost sub-millisecond precision', async () => {
  const p = createProposal(); const edits = [
    (r) => { r.transaction_id = PENDING; }, (r) => { r.snapshot.agent_id = PENDING; },
    (r) => { r.snapshot.room_ids = [PENDING]; }, (r) => { r.snapshot.scope = 'mcp:write'; },
    (r) => { r.snapshot.prior_grant_id = REVIEW; r.snapshot.prior_epoch = '1'; r.snapshot.prior_version = '2'; },
    (r) => { r.snapshot.grant_expires_at = new Date(Date.parse(p.grant_expires_at) + 1).toISOString(); },
    (r) => { r.snapshot.grant_expires_at = p.grant_expires_at.replace('Z', '001Z'); },
    (r) => { r.snapshot.issuer = ''; }, (r) => { r.challenge = 'bad'; },
    (r) => { r.snapshot.nonce = 'synthetic-secret'; }, (r) => { r.grant_id = PENDING; },
    (r) => { r.expires_at = new Date(Date.now() - 1_000).toISOString(); },
    (r) => { const second = Math.floor(Date.now() / 1000) * 1000;
      r.created_at = new Date(second).toISOString().replace('.000Z', '.000001Z');
      r.expires_at = new Date(second + 120_000).toISOString().replace('.000Z', '.000002Z'); },
  ];
  for (const edit of edits) {
    const response = preview(p); edit(response);
    const { client, calls } = fixture([json(response)]);
    await assert.rejects(client.prepare(p), { code: 'review_unavailable' });
    assert.equal(calls.length, 1);
  }
});

test('server UTC omission of zero fractional suffix preserves the exact chosen millisecond instant', async () => {
  const p = createProposal(); p.grant_expires_at = new Date(Math.ceil(Date.now() / 1000) * 1000 + 300_000).toISOString();
  const response = preview(p); response.snapshot.grant_expires_at = p.grant_expires_at.replace('.000Z', 'Z');
  const { client, calls } = fixture([json(response)]);
  const handle = await client.prepare(p);
  assert.equal(calls[0].body.grant_expires_at, p.grant_expires_at);
  assert.equal(handle.snapshot.grant_expires_at, p.grant_expires_at);
});

test('a 401 or failed confirmation consumes challenge without retry; status is a separate nonauthorizing request', async () => {
  for (const failed of [json({ error: { message: 'synthetic private detail' } }, 401),
    () => { throw new ApiError(503, 'synthetic-private-code', 'synthetic private detail'); }]) {
    const p = createProposal(); const { client, calls } = fixture([json(preview(p)), failed, json({ state: 'password_verified' })]);
    const handle = await client.prepare(p);
    await assert.rejects(client.confirm(handle, 'synthetic-password'), (err) => {
      assert.ok(['review_rejected', 'review_unavailable'].includes(err.code));
      assert.equal(err.message.includes('synthetic private detail'), false); return true;
    });
    await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
    assert.deepEqual(await client.status(handle), { state: 'password_verified' });
    assert.deepEqual(calls.map((r) => r.path), [PREFIX + 'prepare', PREFIX + 'confirm', PREFIX + 'status']);
    assert.deepEqual(calls[2].body, { review_id: REVIEW });
  }
});

test('refresh error is redacted before any request and no challenge is replayed', async () => {
  let tokenCalls = 0;
  const session = { generation: 1, async validAccessToken() {
    if (++tokenCalls === 1) return 'access-1';
    throw new ApiError(503, 'private-refresh-code', 'synthetic private refresh detail');
  } };
  const p = createProposal(); const { client, calls } = fixture([json(preview(p))], session);
  const handle = await client.prepare(p);
  await assert.rejects(client.confirm(handle, 'synthetic-password'), (err) => {
    assert.equal(err.code, 'review_unavailable'); assert.equal(err.message.includes('private refresh'), false); return true;
  });
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.equal(calls.length, 1);
});

test('old or discarded review cannot confirm; local discard is not remote cancellation', async () => {
  const p = createProposal(); const { client, session, calls } = fixture([json(preview(p)), json({ state: 'ready' })]);
  const handle = await client.prepare(p);
  client.discard(handle);
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.equal(calls.length, 1); assert.equal(typeof client.cancel, 'undefined');
  assert.deepEqual(await client.status(handle), { state: 'ready' });
  session.generation++;
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'unauthenticated' });
  await assert.rejects(client.status(handle), { code: 'unauthenticated' });
  assert.equal(calls.length, 2);
});

test('session switch while obtaining confirmation token prevents password request', async () => {
  const token = deferred(); let tokenCalls = 0;
  const session = { generation: 1, validAccessToken() { return ++tokenCalls === 1 ? Promise.resolve('access-1') : token.promise; } };
  const p = createProposal(); const { client, calls } = fixture([json(preview(p))], session);
  const handle = await client.prepare(p); const confirming = client.confirm(handle, 'synthetic-password');
  session.generation++; token.resolve('new-owner-token');
  await assert.rejects(confirming, { code: 'unauthenticated' });
  assert.equal(calls.length, 1);
});

test('stale successful Prepare response and session switch during Confirm body reading never surface prior-owner results', async () => {
  const p = createProposal(); const reply = deferred();
  const first = fixture([() => reply.promise]); const preparing = first.client.prepare(p);
  await Promise.resolve(); first.session.generation++; reply.resolve(json(preview(p)));
  await assert.rejects(preparing, { code: 'unauthenticated' }); assert.equal(first.calls.length, 1);
  const second = fixture([json(preview(p)), () => ({ ...json(pending()), async text() {
    second.session.generation++; return JSON.stringify(pending());
  } })]);
  const handle = await second.client.prepare(p);
  await assert.rejects(second.client.confirm(handle, 'synthetic-password'), { code: 'unauthenticated' });
  await assert.rejects(second.client.status(handle), { code: 'unauthenticated' });
  assert.equal(second.calls.length, 2);
});

test('pending is nonauthorizing and confirm/status reject any raw nonce, grant, connected state or invalid opaque ID', async () => {
  const p = createProposal();
  for (const result of [{ ...pending(), nonce: 'synthetic' }, { ...pending(), grant_id: PENDING },
    { state: 'connected', pending_id: PENDING }, { state: 'pending', pending_id: 'invalid' },
    { state: 'password_verified', pending_id: PENDING }, { state: 'ready' }]) {
    const { client, calls } = fixture([json(preview(p)), json(result)]);
    const handle = await client.prepare(p);
    await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'review_unavailable' });
    await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
    assert.equal(calls.length, 2);
  }
  const { client } = fixture([json(preview(p)), json({ state: 'connected' })]);
  const handle = await client.prepare(p);
  await assert.rejects(client.status(handle), { code: 'review_unavailable' });
});

test('session switch while obtaining Prepare token prevents any owner-review request', async () => {
  const token = deferred(); const session = { generation: 1, validAccessToken: () => token.promise };
  const { client, calls } = fixture([], session);
  const preparing = client.prepare(createProposal());
  session.generation++; token.resolve('new-owner-token');
  await assert.rejects(preparing, { code: 'unauthenticated' });
  assert.equal(calls.length, 0);
});

test('expiry during before-send token refresh consumes local challenge without transmitting password', async (t) => {
  let now = Date.now(); t.mock.method(Date, 'now', () => now);
  const token = deferred(); let tokenCalls = 0;
  const session = { generation: 1, validAccessToken() { return ++tokenCalls === 1 ? Promise.resolve('access-1') : token.promise; } };
  const p = createProposal(); const response = preview(p);
  const { client, calls } = fixture([json(response)], session);
  const handle = await client.prepare(p);
  const confirming = client.confirm(handle, 'synthetic-password');
  now = Date.parse(response.expires_at) + 1; token.resolve('access-2');
  await assert.rejects(confirming, { code: 'invalid_review' });
  await assert.rejects(client.confirm(handle, 'synthetic-password'), { code: 'invalid_review' });
  assert.equal(calls.length, 1);
});
