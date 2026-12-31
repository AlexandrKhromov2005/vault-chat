import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ApiError } from '../static/app/http.mjs';
import { Workspace } from '../static/app/workspace.mjs';
import { deferred } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';
import { click, notFound, scriptedApi, signedIn, submit } from './ui.mjs';

const ROOMS = 'GET /api/v1/rooms?limit=100';
const HISTORY = 'GET /api/v1/rooms/r-team/messages?limit=50';
const SEND = 'POST /api/v1/rooms/r-team/messages';
const team = { room_id: 'r-team', kind: 'channel', name: 'Проект', owner_id: 'u-1', private: true, created_at: '2026-10-18T09:00:00Z' };
const other = { ...team, room_id: 'r-other', name: 'Другой' };

const msg = (sequence, sender = 'u-2', text = `#${sequence}`) => ({
  message_id: `m-${sequence}`, room_id: 'r-team', sender_id: sender, client_message_id: `c-${sequence}`,
  text, sequence, created_at: '2026-10-18T12:00:00Z',
});
const page = (messages, nextCursor = '') => ({ messages: [...messages].reverse(), next_cursor: nextCursor });

function scripted() {
  return scriptedApi()
    .on(ROOMS, { rooms: [team, other], next_cursor: '' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' });
}

async function openTeam(api, session = signedIn('u-1', 'alice')) {
  const document = loadPage();
  const $ = (id) => document.getElementById(id);
  const workspace = new Workspace({ api, session, searchDelayMs: 0 });
  await workspace.refresh();
  const buttons = $('room-list').querySelectorAll('button');
  await click(buttons.find((button) => button.querySelector('span.room-name').textContent === 'Проект'));
  return { $, workspace, session };
}

const shown = ($) => $('message-list').children.map((item) => [
  item.querySelector('span.message-author').textContent,
  item.querySelector('p.message-text')?.textContent,
]);

test('composer controls have readable names and follow the visual typing order in the DOM', async () => {
  const { $ } = await openTeam(scripted().on(HISTORY, page([msg(1)])));
  const row = $('composer').querySelector('.composer-row');
  const controls = [...row.children].filter((child) => ['TEXTAREA', 'BUTTON'].includes(child.tagName));
  assert.deepEqual(controls, [$('message-text'), $('attach'), row.querySelector('button[type="submit"]')]);
  assert.equal($('message-text').getAttribute('aria-label'), 'Сообщение');
  assert.equal($('attach').textContent, 'Прикрепить');
  assert.equal(controls[2].textContent, 'Отправить');
  assert.equal($('file-input').hidden, true);
});

test('opening a room shows its latest messages, oldest first', async () => {
  const api = scripted().on(HISTORY, page([msg(1), msg(2, 'u-1')]));
  const { $ } = await openTeam(api);

  assert.deepEqual(shown($), [['bob', '#1'], ['вы', '#2']]);
  assert.equal($('message-list').children[1].className, 'message own');
  assert.equal($('load-older').hidden, true);
});

test('long history exposes a keyboard-accessible jump to the end without sending or losing a draft', async () => {
  const api = scripted().on(HISTORY, page([msg(1), msg(2)]));
  const { $, workspace } = await openTeam(api);
  const box = $('messages');
  const button = $('jump-to-bottom');
  assert.equal(button.hidden, true);
  assert.equal(box.getAttribute('role'), 'region');
  assert.equal(box.getAttribute('aria-label'), 'История сообщений');
  assert.equal(box.getAttribute('tabindex'), '0');
  assert.equal(button.getAttribute('aria-controls'), 'messages');
  assert.equal(button.getAttribute('aria-label'), 'Вниз, к концу списка сообщений');
  box.scrollHeight = 1200; box.clientHeight = 200; box.scrollTop = 953;
  box.dispatchEvent(new Event('scroll'));
  assert.equal(button.hidden, true);
  box.scrollTop = 952;
  box.dispatchEvent(new Event('scroll'));
  assert.equal(button.hidden, false);
  box.scrollTop = 300;
  $('message-text').value = 'Незавершённый черновик';
  await workspace.handleEvent({ type:'message.created', room_id:'r-team', message:msg(3) });
  assert.equal(box.scrollTop, 300, 'live message must not displace a reader in history');
  assert.equal(button.hidden, false);
  const calls = api.calls.length;
  button.focus();
  await click(button);
  assert.equal(box.scrollTop, box.scrollHeight);
  assert.equal(button.hidden, true);
  assert.equal(document.activeElement, box);
  assert.equal($('message-text').value, 'Незавершённый черновик');
  assert.equal(api.calls.length, calls, 'jump is local presentation only');
});

test('scrolling to the end normally restores focus and changing rooms clears the old jump', async () => {
  const api = scripted().on(HISTORY, page([msg(1)]))
    .on(HISTORY.replace('r-team','r-other'), page([]));
  const { $ } = await openTeam(api);
  const box = $('messages');
  const button = $('jump-to-bottom');
  box.scrollHeight = 1000; box.clientHeight = 200; box.scrollTop = 200;
  box.dispatchEvent(new Event('scroll'));
  assert.equal(button.hidden, false);
  button.focus();
  box.scrollTop = 800;
  box.dispatchEvent(new Event('scroll'));
  assert.equal(button.hidden, true);
  assert.equal(document.activeElement, box);
  box.scrollTop = 200;
  box.dispatchEvent(new Event('scroll'));
  assert.equal(button.hidden, false);
  await click($('room-list').querySelectorAll('button').find(b => b.querySelector('span.room-name').textContent === 'Другой'));
  assert.equal(button.hidden, true);
  box.scrollTop = 200;
  box.dispatchEvent(new Event('scroll'));
  assert.equal(button.hidden, true, 'empty current room must not display stale jump');
});

test('plain rooms keep the exact E2EE placeholder wording as ordinary message text', async () => {
  const placeholder = 'Encrypted message. Update Vault Chat.';
  const api = scripted().on(HISTORY, page([msg(1, 'u-2', placeholder)]));
  const { $ } = await openTeam(api);

  const item = $('message-list').querySelector('li.message');
  assert.equal(item.querySelector('.message-text').textContent, placeholder);
  assert.equal(item.querySelector('.message-encrypted'), null);
});

test('message text is shown as text, never as markup', async () => {
  const api = scripted().on(HISTORY, page([msg(1, 'u-2', '<img src=x onerror=alert(1)>\nвторая строка')]));
  const { $ } = await openTeam(api);

  const text = $('message-list').querySelector('p.message-text');
  assert.equal(text.children.length, 0);
  assert.equal(text.textContent, '<img src=x onerror=alert(1)>\nвторая строка');
});

test('older messages load on request', async () => {
  const api = scripted()
    .on(HISTORY, page([msg(3), msg(4)], '3'))
    .on(`${HISTORY}&cursor=3`, page([msg(1), msg(2)]));
  const { $ } = await openTeam(api);
  assert.equal($('load-older').hidden, false);

  await click($('load-older'));

  assert.deepEqual(shown($).map(([, text]) => text), ['#1', '#2', '#3', '#4']);
  assert.equal($('load-older').hidden, true);
});

test('composer disables an empty text-only draft and exposes pending send while allowing typing', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, page([])).on(SEND, () => late.promise);
  const { $ } = await openTeam(api);
  const input = $('message-text');
  const button = $('composer').querySelector('button[type="submit"]');
  const status = $('composer-status');
  assert.equal(button.disabled, true);
  assert.equal(status?.getAttribute('role'), 'status');
  assert.equal(input.getAttribute('aria-describedby'), 'composer-keyboard-help');
  const type = value => { input.value = value; input.dispatchEvent(new Event('input')); };
  type('   ');
  assert.equal(button.disabled, true);
  type('Первое');
  assert.equal(button.disabled, false);
  button.focus();
  await submit($('composer'));
  assert.equal(button.disabled, true);
  assert.equal(button.textContent, 'Отправляем…');
  assert.equal(button.getAttribute('aria-busy'), 'true');
  assert.equal(status.textContent, 'Отправка сообщения…');
  assert.equal(input.disabled, false);
  type('Следующий черновик');
  input.focus();
  await submit($('composer'));
  assert.equal(api.calls.filter((call) => call.key === SEND).length, 1);
  late.resolve(msg(1, 'u-1', 'Первое'));
  await settle();await settle();
  assert.equal(input.value, 'Следующий черновик');
  assert.equal(button.disabled, false);
  assert.equal(button.textContent, 'Отправить');
  assert.equal(button.getAttribute('aria-busy'), 'false');
  assert.equal(status.textContent, '');
  assert.equal(document.activeElement, input);
  type('');
  assert.equal(button.disabled, true);
});

test('after a send-button action focus returns to composer only if the user did not move', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, page([])).on(SEND, () => late.promise);
  const { $ } = await openTeam(api);
  const input = $('message-text');
  const button = $('composer').querySelector('button[type="submit"]');
  input.value = 'Привет';input.dispatchEvent(new Event('input'));
  button.focus();
  await submit($('composer'));
  late.resolve(msg(1, 'u-1', 'Привет'));
  await settle();await settle();
  assert.equal(document.activeElement, input);
  assert.equal(button.disabled, true);
});

test('late send completion does not steal focus from search opened meanwhile', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, page([])).on(SEND, () => late.promise);
  const { $ } = await openTeam(api);
  const input = $('message-text');
  input.value = 'Привет';input.dispatchEvent(new Event('input'));
  $('composer').querySelector('button[type="submit"]').focus();
  await submit($('composer'));
  await click($('toggle-message-search'));
  assert.equal(document.activeElement, $('message-search-query'));
  late.resolve(msg(1, 'u-1', 'Привет'));
  await settle();await settle();
  assert.equal(document.activeElement, $('message-search-query'));
});

test('Enter sends the message and the room moves to the top', async () => {
  const api = scripted()
    .on(ROOMS, { rooms: [other, team], next_cursor: '' })
    .on(HISTORY, page([msg(1)]))
    .on(SEND, (options) => msg(2, 'u-1', options.body.text));
  const { $ } = await openTeam(api);

  $('message-text').value = 'Привет';
  $('message-text').dispatchEvent(Object.assign(new Event('keydown', { cancelable: true }), { key: 'Enter' }));
  await settle();
  await settle();

  assert.equal(api.calls.at(-1).key, SEND);
  assert.equal(api.calls.at(-1).body.text, 'Привет');
  assert.deepEqual(shown($).at(-1), ['вы', 'Привет']);
  assert.equal($('message-text').value, '');
  assert.equal($('room-list').querySelector('span.room-name').textContent, 'Проект');
});

test('a failed send keeps the text and retries under the same message ID', async () => {
  let fail = true;
  const api = scripted().on(HISTORY, page([])).on(SEND, (options) => {
    if (fail) throw new ApiError(0, 'network', 'offline');
    return msg(1, 'u-1', options.body.text);
  });
  const { $ } = await openTeam(api);
  $('message-text').value = 'Важное';

  await submit($('composer'));
  assert.equal($('message-text').value, 'Важное');
  assert.match($('room-error').textContent, /Нет связи/);
  fail = false;
  await submit($('composer'));

  const sends = api.calls.filter((call) => call.key === SEND);
  assert.equal(sends.length, 2);
  assert.equal(sends[1].body.client_message_id, sends[0].body.client_message_id);
  assert.equal($('message-text').value, '');
  assert.equal($('room-error').textContent, '', 'successful retry clears previous send error');
});

test('a second submit while sending is ignored', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, page([])).on(SEND, () => late.promise);
  const { $ } = await openTeam(api);
  $('message-text').value = 'Один раз';

  await submit($('composer'));
  await submit($('composer'));
  late.resolve(msg(1, 'u-1', 'Один раз'));
  await settle();

  assert.equal(api.calls.filter((call) => call.key === SEND).length, 1);
});

test('whitespace alone is not sent', async () => {
  const api = scripted().on(HISTORY, page([]));
  const { $ } = await openTeam(api);
  $('message-text').value = '  \n ';

  await submit($('composer'));

  assert.equal(api.calls.filter((call) => call.key === SEND).length, 0);
});

test('a room that answers 404 is dropped from the list', async () => {
  const api = scripted().on(HISTORY, notFound);
  const { $ } = await openTeam(api);

  assert.equal($('room').hidden, true);
  assert.deepEqual($('room-list').querySelectorAll('span.room-name').map((name) => name.textContent), ['Другой']);
  assert.match($('sidebar-error').textContent, /больше недоступна/);
});

test('history answered after sign-out is not shown', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, () => late.promise);
  const { $, workspace } = await openTeam(api);

  workspace.reset();
  late.resolve(page([msg(1, 'u-2', 'секрет Алисы')]));
  await settle();

  assert.deepEqual(shown($), []);
});

test('a late 404 for the previous user does not close the next user\'s room', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, () => late.promise.then(notFound));
  const { $, workspace } = await openTeam(api);

  workspace.reset();
  api.on(HISTORY, page([]));
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  late.resolve();
  await settle();

  assert.equal($('room-title').textContent, 'Проект');
  assert.equal($('room').hidden, false);
  assert.equal($('sidebar-error').textContent, '');
});

test('history of a room the user has left for another is not shown', async () => {
  const late = deferred();
  const api = scripted()
    .on(HISTORY, () => late.promise)
    .on('GET /api/v1/rooms/r-other/messages?limit=50', page([]));
  const { $ } = await openTeam(api);

  await click($('room-list').querySelectorAll('button')[1]);
  late.resolve(page([msg(1)]));
  await settle();

  assert.equal($('room-title').textContent, 'Другой');
  assert.deepEqual(shown($), []);
});

test('encrypted and unknown room modes never fall back to plaintext actions', async () => {
  for (const mode of ['e2ee_v1', 'future_mode']) {
    const api = scriptedApi()
      .on(ROOMS, { rooms: [{ ...team, encryption_mode: mode }], next_cursor: '' })
      .on(HISTORY, page([]));
    const document = loadPage();
    const $ = (id) => document.getElementById(id);
    let callsStarted = 0;
    const calls = {
      available: true,
      view: { state: 'ended' },
      addEventListener() {},
      start() { callsStarted++; },
    };
    const workspace = new Workspace({ api, session: signedIn('u-1', 'alice'), calls, searchDelayMs: 0 });
    await workspace.refresh();
    await click($('room-list').querySelector('button'));

    assert.equal($('composer').querySelector('button[type="submit"]').disabled, true, mode);
    assert.equal($('message-text').disabled, true, mode);
    assert.equal($('attach').disabled, true, mode);
    assert.equal($('call-start').disabled, true, mode);
    assert.match($('room-error').textContent, /зашифрован|неподдерживаем/i, mode);

    $('message-text').value = 'plaintext must not be sent';
    await submit($('composer'));
    await click($('call-start'));
    assert.equal(api.calls.filter((call) => call.key === SEND).length, 0, mode);
    assert.equal(callsStarted, 0, mode);
  }
});

test('refresh catches up the open room after its newest message', async () => {
  const api = scripted()
    .on(HISTORY, page([msg(1)]))
    .on('GET /api/v1/rooms/r-team/messages?limit=100&after=0', { messages: [msg(1), msg(2)], next_cursor: '' });
  const { $, workspace } = await openTeam(api);

  await workspace.refresh();

  assert.deepEqual(shown($).map(([, text]) => text), ['#1', '#2']);
});

const replies = HISTORY.split('?')[0] + '/m-1/replies?limit=50';
const reply = (sequence) => ({ ...msg(sequence), thread_root_id: 'm-1' });

test('room counts replies once and thread pages stay separate from the room draft', async () => {
  const root = { ...msg(1), reply_count: 1, last_reply_sequence: 2, last_reply_at: msg(2).created_at };
  const api = scripted().on(HISTORY, page([root, reply(2), reply(3)]))
    .on(replies, { root, ...page([reply(3)], '3') })
    .on(replies + '&cursor=3', { root, ...page([reply(2)]) })
    .on(SEND, ({ body }) => ({ ...reply(4), text: body.text, sender_id: 'u-1' }));
  const { $ } = await openTeam(api);
  assert.deepEqual(shown($), [['bob', '#1']]);
  $('message-text').value = 'room draft';
  const button = $('message-list').querySelector('.open-thread');
  assert.match(button.textContent, /2/);
  await click(button);
  assert.equal($('message-text').value, '');
  await click($('load-older'));
  assert.deepEqual(shown($).map(([, text]) => text), ['#1', '#2', '#3']);
  assert.equal($('message-list').querySelector('.open-thread'), null);
  $('message-text').value = 'answer';
  await submit($('composer'));
  assert.equal(api.calls.find((c) => c.key === SEND).body.thread_root_id, 'm-1');
  assert.equal(shown($).at(-1)[1], 'answer');
  await click($('thread-close'));
  assert.equal($('message-text').value, 'room draft');
  assert.match($('message-list').querySelector('.open-thread').textContent, /3/);
});

test('a foreign thread page cannot redirect a room send', async () => {
  const api = scripted().on(HISTORY, page([msg(1)]))
    .on(replies, { root: msg(9), ...page([reply(2)]) });
  const { $ } = await openTeam(api);
  await click($('message-list').querySelector('.open-thread'));
  assert.equal($('thread-bar').hidden, true);
  assert.deepEqual(shown($), [['bob', '#1']]);
  assert.ok($('room-error').textContent);
});

test('late thread responses cannot replace a different room', async () => {
  const late = deferred();
  const api = scripted().on(HISTORY, page([msg(1)]))
    .on(replies, () => late.promise)
    .on(HISTORY.replace('r-team', 'r-other'), page([]));
  const { $ } = await openTeam(api);
  await click($('message-list').querySelector('.open-thread'));
  await click($('room-list').querySelectorAll('button').find(b => b.querySelector('span.room-name').textContent === 'Другой'));
  late.resolve({ root: msg(1), ...page([reply(2)]) });
  await settle();
  assert.equal($('thread-bar').hidden, true);
  assert.deepEqual(shown($), []);
});

test('live replies and reconnect merge without double counting, deletion locks the thread', async () => {
  const root = msg(1);
  const api = scripted().on(HISTORY, page([root]))
    .on(replies, { root, ...page([]) })
    .on('GET /api/v1/rooms/r-team/messages?limit=100&after=0',
      { messages: [root, reply(2), reply(3)], next_cursor: '' });
  const { $, workspace } = await openTeam(api);
  await click($('message-list').querySelector('.open-thread'));
  const event = { type: 'message.created', room_id: 'r-team', message: reply(2) };
  await workspace.handleEvent(event);
  await workspace.handleEvent(event);
  await workspace.refresh();
  assert.deepEqual(shown($).map(([, text]) => text), ['#1', '#2', '#3']);
  await workspace.handleEvent({ type: 'message.updated', room_id: 'r-team',
    message: { ...root, revision: 1, deleted_at: root.created_at, text: undefined } });
  assert.equal($('message-text').disabled, true);
  await click($('thread-close'));
  assert.match($('message-list').querySelector('.open-thread').textContent, /2/);
});
