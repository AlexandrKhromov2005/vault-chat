import { test } from 'node:test';
import assert from 'node:assert/strict';

import { bindUserSearch } from '../static/app/search.mjs';
import { Profiles } from '../static/app/profiles.mjs';
import { deferred } from './fakes.mjs';
import { loadPage } from './minidom.mjs';
import { scriptedApi, texts } from './ui.mjs';

const flush = () => new Promise(resolve => setImmediate(resolve));
const request = prefix => `GET /api/v1/users?query=${prefix}&limit=20`;
const user = username => ({ user_id: `u-${username}`, username });

function setup(t) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const document = loadPage();
  const input = document.getElementById('user-search');
  const list = document.getElementById('user-results');
  const errorLine = document.getElementById('sidebar-error');
  const api = scriptedApi();
  let current = { alive: true, profiles: new Profiles(api) };
  const picked = [];
  bindUserSearch({ input, list, errorLine, scope: () => current, pick: value => picked.push(value), delayMs: 300 });
  return {
    api, input, list, errorLine, picked,
    type(value) { input.value = value; input.dispatchEvent(new Event('input')); },
    async tick(ms) { t.mock.timers.tick(ms); await flush(); },
    reset() {
      current.alive = false;
      current = { alive: true, profiles: new Profiles(api) };
      input.value = '';
      list.replaceChildren();
    },
  };
}

test('an old response cannot fill results during the next debounce', async t => {
  const ui = setup(t);
  const late = deferred();
  ui.api.on(request('bo'), () => late.promise).on(request('ca'), { users: [user('carol')] });
  ui.type('bo');
  await ui.tick(300);
  assert.deepEqual(ui.api.calls.map(call => call.key), [request('bo')]);

  ui.type('ca');
  late.resolve({ users: [user('bob')] });
  await flush();
  assert.deepEqual(texts(ui.list), [], 'outdated response during debounce');
  await ui.tick(299);
  assert.deepEqual(ui.api.calls.map(call => call.key), [request('bo')]);
  await ui.tick(1);
  assert.deepEqual(texts(ui.list), ['carol']);
  assert.deepEqual(ui.api.calls.map(call => call.key), [request('bo'), request('ca')]);
  ui.list.querySelector('button').click();
  assert.deepEqual(ui.picked, [user('carol')]);
});

test('input invalidates rendered picks and a programmatic clear cancels a queued query', async t => {
  const ui = setup(t);
  ui.api.on(request('bo'), { users: [user('bob')] });
  ui.type('bo');
  await ui.tick(300);
  const stale = ui.list.querySelector('button');
  assert.ok(stale);
  ui.type('ca');
  assert.deepEqual(texts(ui.list), [], 'results are cleared immediately');
  stale.click();
  assert.deepEqual(ui.picked, []);
  // Existing owners clear input/list directly after navigation or room changes.
  ui.input.value = '';
  ui.list.replaceChildren();
  await ui.tick(300);
  assert.deepEqual(ui.api.calls.map(call => call.key), [request('bo')]);
});

test('stale errors and queries queued for a prior scope are dropped', async t => {
  const ui = setup(t);
  const late = deferred();
  ui.api.on(request('bo'), () => late.promise.then(() => { throw new Error('synthetic stale error'); }))
    .on(request('ca'), { users: [user('carol')] });
  ui.type('bo');
  await ui.tick(300);
  ui.type('ca');
  late.resolve();
  await flush();
  assert.equal(ui.errorLine.textContent, '');
  ui.reset();
  await ui.tick(300);
  assert.deepEqual(ui.api.calls.map(call => call.key), [request('bo')]);
  assert.deepEqual(texts(ui.list), []);
  ui.type('ca');
  await ui.tick(300);
  assert.deepEqual(ui.api.calls.map(call => call.key), [request('bo'), request('ca')]);
  assert.deepEqual(texts(ui.list), ['carol']);
});
