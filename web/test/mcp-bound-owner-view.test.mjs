import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MCPBoundOwnerView } from '../static/app/mcp-bound-owner-view.mjs';
import { deferred, fakeFetch, memoryStorage } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';

const TRANSACTION = '11111111-1111-4111-8111-111111111111';
const AGENT = '22222222-2222-4222-8222-222222222222';
const ROOM = '33333333-3333-4333-8333-333333333333';
const REVIEW = '44444444-4444-4444-8444-444444444444';
const PENDING = '55555555-5555-4555-8555-555555555555';
const OTHER_ROOM = '66666666-6666-4666-8666-666666666666';
const CHALLENGE = 'mcp-review1.' + 'A'.repeat(43);
const TOKEN = 'synthetic-access-secret';
const PASSWORD = 'synthetic-current-password';
const PREFIX = '/api/v1/mcp/bound-owner-review/';
const proposal = () => ({ transaction_id: TRANSACTION, agent_id: AGENT, room_ids: [ROOM, OTHER_ROOM],
  grant_expires_at: new Date(Date.now() + 300_000).toISOString() });
const preview = (value) => ({ transaction_id: value.transaction_id, review_id: REVIEW,
  snapshot: { agent_id: value.agent_id, room_ids: [...value.room_ids], scope: 'mcp:read',
    issuer: 'https://as.example.test', subject: 'synthetic-owner', client_id: '<img src=x>\u202e',
    resource: 'https://mcp.example.test/mcp', grant_expires_at: value.grant_expires_at,
    prior_grant_id: '', prior_epoch: '', prior_version: '' }, challenge: CHALLENGE,
  created_at: new Date(Date.now() - 1_000).toISOString(), expires_at: new Date(Date.now() + 60_000).toISOString() });
const json = (body, status = 200) => ({ status, body, headers: { 'Content-Type': 'application/json' } });
const pending = () => ({ state: 'pending', pending_id: PENDING });
class SyntheticSession extends EventTarget {
  generation = 1;
  user = { id: 'synthetic-owner-id' };
  async validAccessToken() { return TOKEN; }
  switchUser(user) {
    this.generation++;
    this.user = user;
    this.dispatchEvent(new Event(user ? 'signedin' : 'signedout'));
  }
}
function fixture(answers, session = new SyntheticSession()) {
  const document = loadPage();
  const host = document.createElement('section');
  host.className = 'security-panel stack';
  document.body.append(host);
  const storage = memoryStorage();
  window.sessionStorage = window.localStorage = storage;
  const fetchFn = fakeFetch(answers);
  const view = new MCPBoundOwnerView({ host, session, fetchFn });
  const [confirm, decline, status] = host.querySelectorAll('button');
  const password = host.querySelector('input');
  const notice = host.querySelector('p[role="status"]');
  const heading = host.querySelector('h2');
  return { view, session, host, document, storage, fetchFn, confirm, decline, status, password, notice, heading };
}
const flush = async () => { await settle(); await settle(); };
const paths = (f) => f.fetchFn.calls.map((call) => call.url);
const assertNoSecrets = (f) => {
  for (const secret of [TOKEN, CHALLENGE, PASSWORD, PENDING, REVIEW, TRANSACTION]) {
    assert.equal(f.host.textContent.includes(secret), false);
    for (const element of f.host.descendants()) {
      assert.equal([...element.attributes.values()].some((value) => value.includes(secret)), false);
    }
  }
  assert.equal(f.storage.size, 0);
};

test('unmounted view renders exact immutable Auth terms without auto-confirm or HTML, then explicit click consumes once', async () => {
  const p = proposal(); const original = structuredClone(p); const prepared = preview(p); const confirmAnswer = deferred();
  const f = fixture([json(prepared), () => confirmAnswer.promise, json(pending())]);
  assert.deepEqual(paths(f), []);
  assert.equal(f.confirm.hidden, true);
  const opening = f.view.open(p); p.room_ids.push(AGENT); p.agent_id = PENDING;
  await opening;
  assert.deepEqual(paths(f), [PREFIX + 'prepare']);
  assert.deepEqual(f.fetchFn.calls[0].body, original);
  assert.equal(f.document.activeElement, f.heading);
  assert.equal(f.heading.getAttribute('tabindex'), '-1');
  assert.equal(f.password.getAttribute('type'), 'password');
  assert.equal(f.password.getAttribute('autocomplete'), 'off');
  for (const text of [AGENT, ROOM, OTHER_ROOM, original.grant_expires_at, prepared.expires_at,
    'https://as.example.test', 'synthetic-owner', 'https://mcp.example.test/mcp', 'Только чтение (mcp:read)', '<img src=x>\\u{202e}']) {
    assert.ok(f.host.textContent.includes(text), text);
  }
  assert.equal(f.host.querySelector('img'), null);
  assert.equal(f.host.querySelector('form'), null);
  assertNoSecrets(f);
  f.password.value = PASSWORD;
  f.password.dispatchEvent(new Event('input'));
  await flush();
  assert.deepEqual(paths(f), [PREFIX + 'prepare']);
  f.confirm.click(); f.confirm.click();
  assert.equal(f.password.value, '');
  assert.equal(f.confirm.disabled, true);
  await flush();
  assert.deepEqual(paths(f), [PREFIX + 'prepare', PREFIX + 'confirm']);
  assert.deepEqual(f.fetchFn.calls[1].body, { review_id: REVIEW, challenge: CHALLENGE, password: PASSWORD });
  confirmAnswer.resolve(json(pending())); await flush();
  assert.match(f.notice.textContent, /ещё не подключён/);
  assert.equal(f.document.activeElement, f.notice);
  assertNoSecrets(f);
  f.confirm.dispatchEvent(new Event('click')); await flush();
  assert.equal(paths(f).length, 2);
  f.status.click(); await flush();
  assert.deepEqual(paths(f), [PREFIX + 'prepare', PREFIX + 'confirm', PREFIX + 'status']);
  assert.deepEqual(f.fetchFn.calls[2].body, { review_id: REVIEW });
  assertNoSecrets(f);
  f.view.dispose();
});

test('decline discards locally without cancellation, clears password and terms; late prepare cannot resurrect the view', async () => {
  for (const late of [false, true]) {
    const p = proposal(); const response = deferred();
    const f = fixture([late ? () => response.promise : json(preview(p))]);
    const opening = f.view.open(p);
    if (!late) await opening;
    else await flush();
    f.password.value = PASSWORD;
    f.decline.click();
    assert.equal(f.password.value, ''); assert.equal(f.confirm.disabled, true);
    assert.match(f.notice.textContent, /серверный просмотр не отменён/);
    assert.equal(f.host.textContent.includes(AGENT), false);
    if (late) { response.resolve(json(preview(p))); await opening; }
    f.confirm.dispatchEvent(new Event('click'));
    await f.view.open(p); await flush();
    assert.deepEqual(paths(f), [PREFIX + 'prepare']);
    assertNoSecrets(f);
    f.view.dispose();
  }
});

test('unexpected scope, room or secret-bearing projection cannot expose confirmation controls', async () => {
  for (const mutate of [r => { r.snapshot.room_ids = [OTHER_ROOM]; }, r => { r.snapshot.scope = 'mcp:write'; },
    r => { r.snapshot.grant_expires_at = r.snapshot.grant_expires_at.replace('Z', '001Z'); },
    r => { r.nonce = 'synthetic-private-nonce'; }]) {
    const p = proposal(); const r = preview(p); mutate(r);
    const f = fixture([json(r)]); await f.view.open(p);
    assert.equal(f.confirm.hidden, true); assert.equal(f.confirm.disabled, true);
    assert.match(f.notice.textContent, /Не удалось проверить условия/);
    assert.equal(f.host.textContent.includes('synthetic-private-nonce'), false);
    assert.equal(f.host.textContent.includes(AGENT), false);
    f.confirm.dispatchEvent(new Event('click')); await flush();
    assert.deepEqual(paths(f), [PREFIX + 'prepare']);
    assertNoSecrets(f); f.view.dispose();
  }
});

test('session switch before launch, during preview or with password entered closes and clears synchronously', async () => {
  for (const when of ['before', 'preview', 'ready']) {
    const p = proposal(); const answer = deferred(); const f = fixture([when === 'preview' ? () => answer.promise : json(preview(p))]);
    if (when === 'before') f.session.switchUser(null);
    const opening = f.view.open(p);
    if (when === 'ready') { await opening; f.password.value = PASSWORD; }
    if (when === 'preview') await flush();
    if (when !== 'before') f.session.switchUser({ id: 'another-synthetic-owner' });
    assert.equal(f.password.value, ''); assert.equal(f.confirm.disabled, true);
    assert.match(f.notice.textContent, /Сессия изменена/);
    if (when === 'preview') answer.resolve(json(preview(p)));
    await opening;
    f.confirm.dispatchEvent(new Event('click')); await flush();
    assert.deepEqual(paths(f), when === 'before' ? [] : [PREFIX + 'prepare']);
    assert.equal(f.host.textContent.includes(AGENT), false);
    assertNoSecrets(f); f.view.dispose();
  }
});

test('session switch during token lookup prevents password request; old response during confirm never appears in new session', async () => {
  for (const when of ['token', 'response']) {
    const p = proposal(); const later = deferred(); const f = fixture([json(preview(p)), () => later.promise]);
    await f.view.open(p);
    if (when === 'token') f.session.validAccessToken = () => later.promise;
    f.password.value = PASSWORD; f.confirm.click(); await flush();
    f.session.switchUser({ id: 'different-synthetic-owner' });
    assert.equal(f.password.value, '');
    later.resolve(when === 'token' ? TOKEN : json(pending())); await flush();
    assert.deepEqual(paths(f), when === 'token' ? [PREFIX + 'prepare'] : [PREFIX + 'prepare', PREFIX + 'confirm']);
    assert.match(f.notice.textContent, /Сессия изменена/);
    assert.equal(f.status.hidden, true); assert.equal(f.host.textContent.includes(AGENT), false);
    assertNoSecrets(f); f.view.dispose();
  }
});

test('ambiguous confirmation redacts backend, never retries, enables explicit nonauthorizing status only', async () => {
  const p = proposal(); const statusAnswer = deferred();
  const f = fixture([json(preview(p)), json({ error: { message: 'private-backend-detail' } }, 401),
    () => statusAnswer.promise, json({ state: 'connected', grant_id: PENDING })]);
  await f.view.open(p);
  f.password.value = PASSWORD; f.confirm.click(); await flush();
  assert.match(f.notice.textContent, /пароль не отправляйте повторно/);
  assert.equal(f.notice.textContent.includes('private-backend-detail'), false);
  assert.equal(f.password.value, ''); assert.equal(f.confirm.disabled, true);
  f.confirm.dispatchEvent(new Event('click')); await flush();
  assert.equal(paths(f).length, 2);
  f.status.click(); f.status.click(); await flush();
  assert.deepEqual(paths(f), [PREFIX + 'prepare', PREFIX + 'confirm', PREFIX + 'status']);
  statusAnswer.resolve(json({ state: 'password_verified' })); await flush();
  assert.match(f.notice.textContent, /Пароль проверен.*ещё не подключён/);
  f.status.click(); await flush();
  assert.match(f.notice.textContent, /не подтверждён как подключённый/);
  assertNoSecrets(f); f.view.dispose();
});

test('closing in-flight confirmation cannot claim cancellation or present its late result', async () => {
  const p = proposal(); const answer = deferred(); const f = fixture([json(preview(p)), () => answer.promise]);
  await f.view.open(p); f.password.value = PASSWORD; f.confirm.click(); await flush();
  f.decline.click();
  assert.match(f.notice.textContent, /мог быть обработан.*не отмена/);
  assert.equal(f.password.value, '');
  answer.resolve(json(pending())); await flush();
  assert.match(f.notice.textContent, /мог быть обработан.*не отмена/);
  assert.equal(f.status.hidden, true); assert.equal(f.host.textContent.includes(AGENT), false);
  assert.deepEqual(paths(f), [PREFIX + 'prepare', PREFIX + 'confirm']);
  assertNoSecrets(f); f.view.dispose();
});


test('layout class is scoped to the dedicated owner host and removed on disposal without changing existing classes', async () => {
  const p = proposal();
  const f = fixture([json(preview(p))]);
  const unrelated = f.document.createElement('section');
  unrelated.className = 'security-panel stack';
  f.document.body.append(unrelated);
  assert.equal(f.host.className, 'security-panel stack mcp-bound-owner-view');
  assert.equal(unrelated.className, 'security-panel stack');
  await f.view.open(p);
  assert.equal(f.host.className, 'security-panel stack mcp-bound-owner-view');
  assert.deepEqual(paths(f), [PREFIX + 'prepare']);
  f.decline.click();
  assert.deepEqual(paths(f), [PREFIX + 'prepare']);
  f.view.dispose();
  assert.equal(f.host.className, 'security-panel stack');
  assert.equal(unrelated.className, 'security-panel stack');
});
