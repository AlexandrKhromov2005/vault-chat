import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ApiError } from '../static/app/http.mjs';
import { Workspace } from '../static/app/workspace.mjs';
import { deferred } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';
import { click, scriptedApi, signedIn, submit } from './ui.mjs';

const ROOMS = 'GET /api/v1/rooms?limit=100';
const HISTORY = 'GET /api/v1/rooms/r-team/messages?limit=50';
const SEARCH = 'POST /api/v1/rooms/r-team/messages/search';
const team = { room_id: 'r-team', kind: 'channel', name: 'Проект', owner_id: 'u-1', private: true, created_at: '2026-10-18T09:00:00Z' };
const other = { ...team, room_id: 'r-other', name: 'Другой' };

const msg = (sequence, sender = 'u-2', text = `#${sequence}`) => ({
  message_id: `m-${sequence}`, room_id: 'r-team', sender_id: sender, client_message_id: `c-${sequence}`,
  text, sequence, created_at: '2026-10-18T12:00:00Z',
});

// historyPage builds a newest-first history page from oldest-first inputs.
const historyPage = (messages, nextCursor = '') => ({ messages: [...messages].reverse(), next_cursor: nextCursor });

function scripted() {
  return scriptedApi()
    .on(ROOMS, { rooms: [team, other], next_cursor: '' })
    .on('GET /api/v1/users/u-1', { user_id: 'u-1', username: 'alice' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' })
    .on(HISTORY, historyPage([]))
    .on('GET /api/v1/rooms/r-other/messages?limit=50', historyPage([]));
}

const roomButton = ($, name) =>
  $('room-list').querySelectorAll('button').find((button) => button.querySelector('span.room-name').textContent === name);

async function openTeam(api, session = signedIn('u-1', 'alice')) {
  const document = loadPage();
  const $ = (id) => document.getElementById(id);
  const workspace = new Workspace({ api, session, searchDelayMs: 0 });
  await workspace.refresh();
  await click(roomButton($, 'Проект'));
  return { $, workspace, session };
}

// messageSearch locates the open room's search controls. On the current page
// the first assertion fails at runtime because the production form is missing.
function messageSearch($) {
  const form = $('message-search-form');
  assert.ok(form, 'expected the open room to contain a message search form (#message-search-form)');
  assert.equal(form.closest('#room'), $('room'), 'the message search form must be inside the open room');
  const ui = {
    form,
    toggle: $('toggle-message-search'),
    panel: $('message-search'),
    query: form.elements.query,
    mode: form.elements.mode,
    submit: form.querySelector('button[type="submit"]'),
    close: $('message-search-close'),
    status: $('message-search-status'),
    error: $('message-search-error'),
    results: $('message-search-results'),
    more: $('message-search-more'),
  };
  assert.ok(ui.query, 'message search query input is missing');
  assert.ok(ui.mode, 'message search mode selector is missing');
  assert.ok(ui.submit, 'message search submit button is missing');
  assert.ok(ui.close, 'message search close/clear button is missing');
  assert.ok(ui.status, 'message search status line is missing');
  assert.ok(ui.error, 'message search error line is missing');
  assert.ok(ui.results, 'message search results list is missing');
  assert.ok(ui.more, 'message search pagination button is missing');
  return ui;
}

async function runSearch(ui, query, mode = 'prefix') {
  if (ui.panel.hidden && !ui.toggle.hidden) await click(ui.toggle);
  ui.query.value = query;
  ui.mode.value = mode;
  await submit(ui.form);
}

async function flush() {
  await settle();
  await settle();
}

const messageBySequence = ($, sequence) =>
  $('message-list').querySelectorAll('li').find((item) => item.getAttribute('data-sequence') === String(sequence));

test('search starts collapsed, opens with focus and retains an in-flight query when hidden', async () => {
  const late = deferred();
  const api = scripted().on(SEARCH, () => late.promise);
  const { $ } = await openTeam(api);
  const toggle = $('toggle-message-search');
  const panel = $('message-search');
  const ui = messageSearch($);
  assert.ok(toggle);
  assert.equal(toggle.hidden, false);
  assert.equal(toggle.getAttribute('aria-controls'), 'message-search');
  assert.equal(toggle.getAttribute('aria-expanded'), 'false');
  assert.equal(panel.hidden, true);

  await click(toggle);
  assert.equal(panel.hidden, false);
  assert.equal(toggle.getAttribute('aria-expanded'), 'true');
  assert.equal(document.activeElement, ui.query);
  await runSearch(ui, 'найти', 'phrase');
  await click(toggle);
  assert.equal(panel.hidden, true);
  assert.equal(document.activeElement, toggle);
  assert.equal(toggle.getAttribute('aria-expanded'), 'false');
  assert.equal(toggle.getAttribute('data-search-retained'), 'true');
  assert.match(toggle.getAttribute('aria-label'), /сохранённый запрос/);
  late.resolve({ messages: [msg(4, 'u-2', 'найдено')], next_cursor: '3' });
  await flush();
  assert.equal(panel.hidden, true);
  assert.equal(ui.results.children.length, 1);
  await click(toggle);
  assert.equal(document.activeElement, ui.query);
  assert.equal(ui.query.value, 'найти');
  assert.equal(ui.mode.value, 'phrase');
  assert.equal(ui.results.children.length, 1);
  assert.equal(ui.more.hidden, false);
  assert.equal(api.calls.filter((call) => call.key === SEARCH).length, 1);
});

test('Escape hides the search without clearing its error; clear stays separate', async () => {
  const api = scripted().on(SEARCH, () => { throw new ApiError(0, 'network', 'offline'); });
  const { $ } = await openTeam(api);
  const toggle = $('toggle-message-search');
  const panel = $('message-search');
  const ui = messageSearch($);
  await click(toggle);
  await runSearch(ui, 'поиск');
  assert.match(ui.error.textContent, /Нет связи/);
  const event = Object.assign(new Event('keydown', { cancelable: true }), { key: 'Escape' });
  panel.dispatchEvent(event);
  assert.equal(event.defaultPrevented, true);
  assert.equal(panel.hidden, true);
  assert.equal(document.activeElement, toggle);
  await click(toggle);
  assert.equal(ui.query.value, 'поиск');
  assert.match(ui.error.textContent, /Нет связи/);
  await click(ui.close);
  assert.equal(panel.hidden, false);
  assert.equal(ui.query.value, '');
  assert.equal(ui.error.textContent, '');
  assert.equal(document.activeElement, ui.query);
});

test('search opened during initial history loading keeps focus when history arrives', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, () => late.promise);
  const document = loadPage();
  const $ = id => document.getElementById(id);
  const workspace = new Workspace({ api, session: signedIn('u-1', 'alice') });
  await workspace.refresh();
  await click(roomButton($, 'Проект'));
  await click($('toggle-message-search'));
  assert.equal(document.activeElement, $('message-search-query'));
  late.resolve(historyPage([msg(1)]));
  await flush();
  assert.equal(document.activeElement, $('message-search-query'));
});

test('the open room has a message search form with explicit controls', async () => {
  const api = scripted();
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  assert.equal(ui.query.tagName, 'INPUT');
  assert.equal(ui.mode.tagName, 'SELECT');
  assert.deepEqual(
    ui.mode.querySelectorAll('option').map((option) => option.getAttribute('value')),
    ['prefix', 'phrase'],
  );
  assert.equal(ui.submit.tagName, 'BUTTON');
  assert.equal(ui.close.tagName, 'BUTTON');
  assert.equal(ui.close.getAttribute('type'), 'button');
  assert.equal(ui.status.getAttribute('role'), 'status');
  assert.equal(ui.error.getAttribute('role'), 'alert');
  assert.equal(ui.more.tagName, 'BUTTON');
  assert.equal(ui.more.getAttribute('type'), 'button');
  assert.equal(ui.more.hidden, true);
});

test('message search posts query and mode, then pages with the returned cursor', async () => {
  const api = scripted().on(SEARCH, (options) => {
    if (options.body.cursor === '') {
      return { messages: [msg(9, 'u-2', 'девятое'), msg(4, 'u-2', 'четвёртое')], next_cursor: '4' };
    }
    return { messages: [msg(2, 'u-2', 'второе')], next_cursor: '' };
  });
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'кошка', 'phrase');

  const searches = api.calls.filter((call) => call.key === SEARCH);
  assert.equal(searches.length, 1);
  assert.deepEqual(searches[0].body, { query: 'кошка', mode: 'phrase', cursor: '', limit: 20 });
  assert.equal(ui.results.children.length, 2);
  assert.equal(ui.more.hidden, false);

  await click(ui.more);

  const paged = api.calls.filter((call) => call.key === SEARCH);
  assert.equal(paged.length, 2);
  assert.deepEqual(paged[1].body, { query: 'кошка', mode: 'phrase', cursor: '4', limit: 20 });
  assert.equal(ui.results.children.length, 3);
  assert.ok(ui.results.children[0].textContent.includes('девятое'));
  assert.ok(ui.results.children[1].textContent.includes('четвёртое'));
  assert.ok(ui.results.children[2].textContent.includes('второе'));
  assert.equal(ui.more.hidden, true);
});

test('message search shows loading, then sender, time and text without markup', async () => {
  const late = deferred();
  const raw = '<img src=x onerror=alert(1)>\nвторая строка';
  const api = scripted().on(SEARCH, () => late.promise);
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await click(ui.toggle);
  ui.query.value = 'найти';
  ui.mode.value = 'prefix';
  await submit(ui.form);

  assert.match(ui.status.textContent, /ищ|поиск|загруз/i);
  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.error.textContent, '');

  late.resolve({ messages: [msg(4, 'u-2', raw)], next_cursor: '' });
  await flush();

  assert.equal(ui.results.children.length, 1);
  const item = ui.results.children[0];
  assert.match(item.textContent, /bob/);
  assert.ok(item.textContent.includes(raw));
  assert.equal(item.querySelector('img'), null);
  const time = item.querySelector('time');
  assert.ok(time, 'a search result should show a time element');
  assert.equal(time.getAttribute('datetime'), '2026-10-18T12:00:00Z');
  assert.ok(time.textContent.trim().length > 0);
  assert.equal(ui.error.textContent, '');
  assert.doesNotMatch(ui.status.textContent, /ищ|поиск|загруз/i);
});

test('message search reports an empty result page', async () => {
  const api = scripted().on(SEARCH, { messages: [], next_cursor: '' });
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'нет', 'prefix');

  assert.equal(ui.results.children.length, 0);
  assert.match(ui.status.textContent, /не найдено/i);
  assert.equal(ui.error.textContent, '');
  assert.equal(ui.more.hidden, true);
});

test('a failed search shows a normal error and a later search can recover', async () => {
  let fail = true;
  const api = scripted().on(SEARCH, () => {
    if (fail) throw new ApiError(0, 'network', 'offline');
    return { messages: [msg(3, 'u-2', 'нашлось')], next_cursor: '' };
  });
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'поиск', 'prefix');

  assert.match(ui.error.textContent, /Нет связи/);
  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.more.hidden, true);
  assert.doesNotMatch(ui.status.textContent, /ищ|поиск|загруз/i);

  fail = false;
  await runSearch(ui, 'поиск', 'prefix');

  assert.equal(ui.error.textContent, '');
  assert.equal(ui.results.children.length, 1);
  assert.ok(ui.results.children[0].textContent.includes('нашлось'));
});

test('clearing search resets its query, status and results', async () => {
  const api = scripted().on(SEARCH, { messages: [msg(5, 'u-2', 'найдено')], next_cursor: '4' });
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'найдено', 'prefix');
  assert.equal(ui.results.children.length, 1);
  assert.equal(ui.more.hidden, false);

  await click(ui.close);

  assert.equal(ui.query.value, '');
  assert.equal(ui.status.textContent, '');
  assert.equal(ui.error.textContent, '');
  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.more.hidden, true);
});

test('message search is unavailable for e2ee and unknown room modes', async () => {
  for (const mode of ['e2ee_v1', 'future_mode']) {
    const api = scriptedApi()
      .on(ROOMS, { rooms: [{ ...team, encryption_mode: mode }], next_cursor: '' })
      .on(HISTORY, historyPage([]));
    const { $ } = await openTeam(api);
    const ui = messageSearch($);

    assert.equal(ui.toggle.hidden, true);
    assert.equal(ui.panel.hidden, true);
    assert.ok(
      ui.form.hidden || (ui.query.disabled && ui.mode.disabled && ui.submit.disabled),
      `${mode}: message search must be hidden or disabled`,
    );

    await runSearch(ui, 'секрет', 'prefix');

    assert.equal(api.calls.filter((call) => call.key === SEARCH).length, 0, mode);
    assert.equal(ui.results.children.length, 0, mode);
  }
});

test('changing rooms clears search results and drops a late response', async () => {
  const late = deferred();
  const api = scripted().on(SEARCH, (options) => {
    if (options.body.query === 'первый') return { messages: [msg(4, 'u-2', 'первое')], next_cursor: '' };
    return late.promise;
  });
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'первый', 'prefix');
  assert.equal(ui.results.children.length, 1);
  await runSearch(ui, 'второй', 'phrase');

  await click(roomButton($, 'Другой'));

  assert.equal(ui.panel.hidden, true);
  assert.equal(ui.toggle.getAttribute('aria-expanded'), 'false');
  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.status.textContent, '');
  assert.equal(ui.error.textContent, '');
  assert.equal(ui.more.hidden, true);

  late.resolve({ messages: [msg(6, 'u-2', 'поздний ответ')], next_cursor: '2' });
  await flush();

  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.status.textContent, '');
  assert.equal(ui.error.textContent, '');
  assert.equal(ui.more.hidden, true);
});

test('signing out clears search results and drops a late response', async () => {
  const late = deferred();
  const api = scripted().on(SEARCH, (options) => {
    if (options.body.query === 'первый') return { messages: [msg(4, 'u-2', 'первое')], next_cursor: '' };
    return late.promise;
  });
  const { $, workspace } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'первый', 'prefix');
  assert.equal(ui.results.children.length, 1);
  await runSearch(ui, 'второй', 'phrase');

  workspace.reset();

  assert.equal(ui.panel.hidden, true);
  assert.equal(ui.toggle.hidden, true);
  assert.equal(ui.toggle.getAttribute('data-search-retained'), 'false');
  assert.equal(ui.query.value, '');
  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.status.textContent, '');
  assert.equal(ui.error.textContent, '');
  assert.equal(ui.more.hidden, true);

  late.resolve({ messages: [msg(6, 'u-2', 'секрет Алисы')], next_cursor: '2' });
  await flush();

  assert.equal(ui.results.children.length, 0);
  assert.equal(ui.status.textContent, '');
  assert.equal(ui.error.textContent, '');
  assert.equal(ui.more.hidden, true);
});

test('a late response for an old query cannot overwrite a newer query', async () => {
  const old = deferred();
  const api = scripted().on(SEARCH, (options) => {
    if (options.body.query === 'старый') return old.promise;
    if (options.body.query === 'новый') return { messages: [msg(8, 'u-2', 'новый текст')], next_cursor: '' };
    throw new Error(`unexpected query ${options.body.query}`);
  });
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'старый', 'prefix');
  await runSearch(ui, 'новый', 'phrase');

  assert.equal(ui.results.children.length, 1);
  assert.ok(ui.results.textContent.includes('новый текст'));

  old.resolve({ messages: [msg(1, 'u-2', 'старый текст')], next_cursor: '1' });
  await flush();

  assert.equal(ui.results.children.length, 1);
  assert.ok(ui.results.textContent.includes('новый текст'));
  assert.ok(!ui.results.textContent.includes('старый текст'));
  assert.equal(ui.error.textContent, '');
});

test('clicking a result loads its context, highlights the target and keeps older history available', async () => {
  const CONTEXT = 'GET /api/v1/rooms/r-team/messages?limit=50&after=4';
  const OLDER = 'GET /api/v1/rooms/r-team/messages?limit=50&cursor=5';
  const api = scripted()
    .on(HISTORY, historyPage([msg(9), msg(10)], '9'))
    .on(SEARCH, { messages: [msg(6, 'u-2', 'новое'), msg(5, 'u-2', 'найдено-5')], next_cursor: '' })
    .on(CONTEXT, {
      messages: [msg(5, 'u-2', 'найдено-5'), msg(6, 'u-2', 'новое'), msg(7), msg(8), msg(9), msg(10)],
      next_cursor: '',
    })
    .on(OLDER, historyPage([msg(2), msg(3), msg(4)]));
  const { $ } = await openTeam(api);
  const ui = messageSearch($);

  await runSearch(ui, 'найдено', 'phrase');
  const result = ui.results.querySelectorAll('button').find((button) => button.textContent.includes('найдено-5'));
  assert.ok(result, 'the search result should be clickable');
  await click(result);

  assert.ok(api.calls.some((call) => call.key === CONTEXT));
  const target = messageBySequence($, 5);
  assert.ok(target, 'the target message should be shown in the timeline');
  assert.ok(target.querySelector('p.message-text').textContent.includes('найдено-5'));
  assert.ok(target.className.split(/\s+/).includes('highlighted'));
  assert.equal($('load-older').hidden, false);

  await click($('load-older'));

  assert.ok(api.calls.some((call) => call.key === OLDER));
  const sequences = $('message-list').querySelectorAll('li').map((item) => item.getAttribute('data-sequence'));
  assert.deepEqual(sequences, ['2', '3', '4', '5', '6', '7', '8', '9', '10']);
  const reloadedTarget = messageBySequence($, 5);
  assert.ok(reloadedTarget.className.split(/\s+/).includes('highlighted'));
});
