import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ApiError } from '../static/app/http.mjs';
import { Workspace } from '../static/app/workspace.mjs';
import { deferred } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';
import { click, scriptedApi, signedIn, submit, texts, type } from './ui.mjs';

const ROOMS = 'GET /api/v1/rooms?limit=100';
const dialog = {
  room_id: 'r-dialog', kind: 'direct', private: true, created_at: '2026-10-18T10:00:00Z',
  participant_ids: ['u-1', 'u-2'], last_message_at: '2026-10-18T11:00:00Z',
};
const channel = { room_id: 'r-team', kind: 'channel', name: 'Проект', owner_id: 'u-1', private: true, created_at: '2026-10-18T09:00:00Z' };

// setup answers the history of every room these tests open with no messages.
function setup(api, session = signedIn('u-1', 'alice')) {
  for (const id of ['r-dialog', 'r-team', 'r-news']) api.on(`GET /api/v1/rooms/${id}/messages?limit=50`, { messages: [], next_cursor: '' });
  const document = loadPage();
  const workspace = new Workspace({ api, session, searchDelayMs: 0 });
  return { $: (id) => document.getElementById(id), workspace, session };
}

const roomNames = ($) => $('room-list').querySelectorAll('span.room-name').map((name) => name.textContent);

test('lists channels and direct dialogs in separate Russian groups', async () => {
  const api = scriptedApi()
    .on(ROOMS, { rooms: [dialog, channel], next_cursor: '' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' });
  const { $, workspace } = setup(api);

  await workspace.refresh();

  assert.deepEqual(roomNames($), ['Проект', 'bob']);
  assert.deepEqual($('room-list').querySelectorAll('h2').map((heading) => heading.textContent), ['Каналы', 'Личные сообщения']);
  assert.equal($('room-list-status')?.textContent, '');
  assert.equal($('room').hidden, true);
  assert.equal($('no-room').hidden, false);
});

test('closing a room returns to its preserved list on narrow screens', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [channel], next_cursor: '' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  assert.equal($('room').hidden, false);

  await click($('close-room'));

  assert.equal($('room').hidden, true);
  assert.equal($('no-room').hidden, false);
  assert.equal($('workspace').className.includes('room-open'), false);
  assert.deepEqual(roomNames($), ['Проект']);
});

test('a room list answered after sign-out does not reach the next user', async () => {
  // Review of #62: Alice's late room list replaced Bob's sidebar and showed
  // the name of Alice's private channel.
  const late = deferred();
  const api = scriptedApi().on(ROOMS, () => late.promise);
  const { $, workspace, session } = setup(api);
  const aliceRefresh = workspace.refresh();

  workspace.reset();
  session.user = { id: 'u-2', username: 'bob' };
  api.on(ROOMS, { rooms: [{ ...channel, room_id: 'r-bob', name: 'Команда Боба', owner_id: 'u-2' }], next_cursor: '' });
  await workspace.refresh();
  late.resolve({ rooms: [{ ...channel, name: 'Секрет Алисы' }], next_cursor: '' });
  await aliceRefresh;

  assert.deepEqual(roomNames($), ['Команда Боба']);
});

test('search results answered after sign-out are dropped', async () => {
  const late = deferred();
  const api = scriptedApi().on('GET /api/v1/users?query=bo&limit=20', () => late.promise);
  const { $, workspace } = setup(api);
  await type($('user-search'), 'bo');

  workspace.reset();
  late.resolve({ users: [{ user_id: 'u-2', username: 'bob' }] });
  await settle();

  assert.deepEqual(texts($('user-results')), []);
});

test('picking a found user opens a direct dialog', async () => {
  const api = scriptedApi()
    .on('GET /api/v1/users?query=bo&limit=20', { users: [{ user_id: 'u-2', username: 'bob' }] })
    .on('POST /api/v1/rooms/direct', dialog);
  const { $ } = setup(api);

  await type($('user-search'), 'bo');
  assert.deepEqual(texts($('user-results')), ['bob']);
  await click($('user-results').querySelector('button'));

  assert.deepEqual(api.calls.find((call) => call.key === 'POST /api/v1/rooms/direct').body, { peer_user_id: 'u-2' });
  assert.deepEqual(roomNames($), ['bob']);
  assert.equal($('room').hidden, false);
  assert.equal($('room-title').textContent, 'bob');
  assert.equal($('room-kind').textContent, 'личный диалог');
  assert.equal($('user-search').value, '');
  assert.deepEqual(texts($('user-results')), []);
});

test('creates a channel and opens it', async () => {
  const api = scriptedApi().on('POST /api/v1/rooms/channels', { ...channel, name: 'Новости', room_id: 'r-news' });
  const { $ } = setup(api);
  const form = $('channel-form');
  form.closest('details').open = true;
  form.elements.name.value = '  Новости  ';

  await submit(form);

  assert.deepEqual(api.calls[0].body, { name: 'Новости', private: true });
  assert.equal($('room-title').textContent, 'Новости');
  assert.equal($('room-kind').textContent, 'закрытый канал');
  assert.equal(form.closest('details').open, false);
  assert.equal(form.elements.name.value, '');
});

test('a room that vanished from the list is closed', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [channel], next_cursor: '' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  assert.equal($('room').hidden, false);

  api.on(ROOMS, { rooms: [], next_cursor: '' });
  await workspace.refresh();

  assert.equal($('room').hidden, true);
  assert.match($('sidebar-error').textContent, /больше недоступна/);
});

test('a failed refresh is reported', async () => {
  const api = scriptedApi().on(ROOMS, () => {
    throw new ApiError(0, 'network', 'offline');
  });
  const { $, workspace } = setup(api);

  await workspace.refresh();

  assert.match($('sidebar-error').textContent, /Нет связи/);
});

test('reset clears the page', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [channel], next_cursor: '' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  await click($('room-list').querySelector('button'));

  workspace.reset();

  assert.deepEqual(roomNames($), []);
  assert.equal($('room').hidden, true);
  assert.equal($('no-room').hidden, false);
});

// The first read must not be presented as an empty list. A failed read
// also must not tell users that their rooms are gone.
test('room list distinguishes loading, unavailable and genuinely empty', async () => {
  let rejectLoad;
  const pending = new Promise((resolve, reject) => { rejectLoad = reject; });
  const api = scriptedApi().on(ROOMS, () => pending);
  const { $, workspace } = setup(api);
  const loading = workspace.refresh();
  assert.equal($('room-list-status')?.getAttribute('role'), 'status');
  assert.equal($('room-list-status')?.textContent, 'Загрузка чатов…');
  rejectLoad(new ApiError(0, 'network', 'offline'));
  await loading;
  assert.match($('sidebar-error').textContent, /Нет связи/);
  assert.equal($('room-list-status')?.textContent, 'Не удалось загрузить список. Нажмите «Обновить».');
  api.on(ROOMS, { rooms: [], next_cursor: '' });
  await workspace.refresh();
  assert.equal($('room-list-status')?.textContent, 'Чатов пока нет. Найдите пользователя или создайте канал.');
  assert.deepEqual($('room-list').querySelectorAll('h2').map((heading) => heading.textContent), []);
  assert.equal($('sidebar-error').textContent, '');
  api.on(ROOMS, { rooms: [channel], next_cursor: '' });
  await workspace.refresh();
  assert.equal($('room-list-status')?.textContent, '');
  assert.deepEqual($('room-list').querySelectorAll('h2').map((heading) => heading.textContent), ['Каналы']);
  workspace.reset();
  assert.equal($('room-list-status')?.textContent, 'Загрузка чатов…');
});

test('the active room is exposed to assistive technology and closing restores keyboard focus', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [channel], next_cursor: '' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  assert.equal($('room-list').querySelector('button').getAttribute('aria-current'), null);
  await click($('room-list').querySelector('button'));
  assert.equal($('room-list').querySelector('button').getAttribute('aria-current'), 'true');
  await click($('close-room'));
  const button = $('room-list').querySelector('button');
  assert.equal(button.getAttribute('aria-current'), null);
  assert.equal(document.activeElement, button);
});

test('room filter searches already-loaded titles locally and retains active query during refresh', async () => {
  const api = scriptedApi()
    .on(ROOMS, { rooms: [dialog, channel], next_cursor: '' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  const calls = api.calls.length;
  const filter = $('room-filter');
  filter.focus();
  await type(filter, '  ПРОЕКТ  ');
  assert.deepEqual(roomNames($), ['Проект']);
  assert.equal(document.activeElement, filter);
  await type(filter, 'BO');
  assert.deepEqual(roomNames($), ['bob']);
  await type(filter, 'несуществующий');
  assert.deepEqual(roomNames($), []);
  assert.match($('room-list-status').textContent, /Чаты не найдены/);
  assert.equal(api.calls.length, calls);
  await workspace.refresh();
  assert.equal(filter.value, 'несуществующий');
  assert.deepEqual(roomNames($), []);
  await type(filter, '');
  assert.deepEqual(roomNames($), ['Проект', 'bob']);
  assert.equal($('room-list-status').textContent, '');
});

test('filter does not change loading/empty state or leak query into a new account', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [], next_cursor: '' });
  const { $, workspace } = setup(api);
  await type($('room-filter'), 'личный');
  assert.equal($('room-list-status').textContent, 'Загрузка чатов…');
  await workspace.refresh();
  assert.match($('room-list-status').textContent, /Чатов пока нет/);
  workspace.reset();
  assert.equal($('room-filter').value, '');
  assert.equal($('room-list-status').textContent, 'Загрузка чатов…');
});

test('opening and closing a filtered room retains filter and keyboard return focus', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [channel], next_cursor: '' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  await type($('room-filter'), 'про');
  await click($('room-list').querySelector('button'));
  await click($('close-room'));
  assert.equal($('room-filter').value, 'про');
  assert.deepEqual(roomNames($), ['Проект']);
  assert.equal(document.activeElement, $('room-list').querySelector('button'));
});

test('creating a room outside the current filter deliberately reveals it on return', async () => {
  const api = scriptedApi().on(ROOMS, { rooms: [channel], next_cursor: '' })
    .on('POST /api/v1/rooms/channels', { ...channel, name: 'Новости', room_id: 'r-news' });
  const { $, workspace } = setup(api);
  await workspace.refresh();
  await type($('room-filter'), 'Проект');
  const form = $('channel-form');
  form.elements.name.value = 'Новости';
  await submit(form);
  assert.equal($('room-filter').value, '');
  assert.equal($('room-title').textContent, 'Новости');
  await click($('close-room'));
  assert.deepEqual(roomNames($), ['Новости', 'Проект']);
  assert.equal(document.activeElement, $('room-list').querySelector('button'));
});
