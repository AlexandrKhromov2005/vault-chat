import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ApiError } from '../static/app/http.mjs';
import { Workspace } from '../static/app/workspace.mjs';
import { deferred } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';
import { click, notFound, scriptedApi, signedIn, submit, type } from './ui.mjs';

const ROOMS = 'GET /api/v1/rooms?limit=100';
const HISTORY = 'GET /api/v1/rooms/r-team/messages?limit=50';
const REREAD = 'GET /api/v1/rooms/r-team/messages?limit=100&after=0';
const SEARCH = 'POST /api/v1/rooms/r-team/messages/search';
const SEND = 'POST /api/v1/rooms/r-team/messages';
const PATCH = (messageId = 'm-1') => `PATCH /api/v1/rooms/r-team/messages/${messageId}`;
const DELETE = (messageId = 'm-1') => `DELETE /api/v1/rooms/r-team/messages/${messageId}`;
// No request reads one message: the client rereads the catch-up page that
// starts at its sequence.
const READ = (sequence) => `GET /api/v1/rooms/r-team/messages?limit=1&after=${sequence - 1}`;

// Alice (u-1) is signed in and owns the channel; Bob (u-2) is a member.
const team = { room_id: 'r-team', kind: 'channel', name: 'Проект', owner_id: 'u-1', private: true, created_at: '2026-10-18T09:00:00Z' };

const msg = (sequence, fields = {}) => ({
  message_id: `m-${sequence}`, room_id: 'r-team', sender_id: 'u-1', client_message_id: `c-${sequence}`,
  text: `#${sequence}`, sequence, created_at: '2026-10-18T12:00:00Z', ...fields,
});
const edit = (sequence, text, revision, fields = {}) => msg(sequence, { text, revision, edited_at: '2026-10-18T12:30:00Z', ...fields });
const tombstone = (sequence, fields = {}) => msg(sequence, { text: '', revision: 1, deleted_at: '2026-10-18T13:00:00Z', ...fields });
const page = (...messages) => ({ messages: [...messages].reverse(), next_cursor: '' });
const changed = (message) => ({ type: 'message.updated', room_id: 'r-team', message });
const created = (message) => ({ type: 'message.created', room_id: 'r-team', message });
const fileInfo = (fileId) => ({
  file_id: fileId, room_id: 'r-team', owner_id: 'u-2', filename: 'plan.pdf', content_type: 'application/pdf', size: 10,
  created_at: '2026-10-18T12:00:00Z',
});
const refuse = (status, code, message) => () => {
  throw new ApiError(status, code, message);
};

function scripted(...history) {
  return scriptedApi()
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' })
    .on(HISTORY, page(...history));
}

// openRoom shows `room` to Alice. window.confirm is recorded: deletion is
// confirmed in the page instead.
async function openRoom(api, room = team) {
  api.on(ROOMS, { rooms: [room], next_cursor: '' });
  const document = loadPage();
  const confirms = [];
  globalThis.window.confirm = (question) => {
    confirms.push(question);
    return true;
  };
  const $ = (id) => document.getElementById(id);
  const workspace = new Workspace({ api, session: signedIn('u-1', 'alice'), searchDelayMs: 0 });
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  return { $, document, workspace, confirms };
}

const item = ($, index) => $('message-list').children[index];
const textOf = ($, index) => item($, index).querySelector('p.message-text')?.textContent;
const deletedNote = ($, index) => item($, index).querySelector('p.message-deleted')?.textContent;
const editedMark = ($, index) => item($, index).querySelector('span.message-edited');
const editor = ($, index) => item($, index).querySelector('form.message-edit');
const editorText = ($, index) => editor($, index)?.querySelector('textarea');
const confirmation = ($, index) => item($, index).querySelector('div.message-confirm');

// actions lists the edit and delete controls a message offers.
const actions = ($, index) => item($, index).querySelectorAll('button')
  .map((button) => button.dataset.action)
  .filter(Boolean);

function action($, index, name) {
  const button = item($, index).querySelector(`button[data-action="${name}"]`);
  assert.ok(button, `message ${index} offers ${name}`);
  return button;
}

const changes = (api) => api.calls
  .filter((call) => /^(PATCH|DELETE) /.test(call.key))
  .map((call) => (call.body === undefined ? [call.key] : [call.key, call.body]));

async function press(element, key, fields = {}) {
  element.dispatchEvent(Object.assign(new Event('keydown', { cancelable: true }), { key, ...fields }));
  await settle();
  await settle();
}

async function startEditing($, index, text) {
  await click(action($, index, 'edit'));
  assert.ok(editorText($, index), `message ${index} turns into an editor`);
  await type(editorText($, index), text);
}

test('a deleted message shows a tombstone and offers nothing', async () => {
  const api = scripted(
    tombstone(1, { sender_id: 'u-2', revision: 2, edited_at: '2026-10-18T12:30:00Z' }),
    tombstone(2),
    msg(3, { text: 'Живое' }),
  );
  const { $ } = await openRoom(api);

  for (const index of [0, 1]) {
    assert.equal(deletedNote($, index), 'Сообщение удалено');
    assert.match(item($, index).className, /\bdeleted\b/);
    assert.equal(item($, index).querySelector('p.message-text'), null);
    assert.equal(item($, index).querySelector('div.reactions'), null);
    assert.equal(editedMark($, index), null);
    assert.deepEqual(actions($, index), []);
  }
  // The tombstone keeps its place, sender and time.
  assert.equal(item($, 0).querySelector('span.message-author').textContent, 'bob');
  assert.equal(item($, 0).querySelector('time').getAttribute('datetime'), '2026-10-18T12:00:00Z');
  assert.equal(textOf($, 2), 'Живое');
});

test('an edited message is marked as changed', async () => {
  const api = scripted(edit(1, 'Исправлено', 1, { sender_id: 'u-2' }), msg(2, { sender_id: 'u-2' }));
  const { $ } = await openRoom(api);

  assert.equal(textOf($, 0), 'Исправлено');
  assert.equal(editedMark($, 0)?.textContent, 'изменено');
  assert.match(editedMark($, 0).getAttribute('title'), /^Изменено /);
  assert.equal(editedMark($, 1), null);
});

test('a member edits and deletes only their own messages', async () => {
  const api = scripted(msg(1), msg(2, { sender_id: 'u-2' }));
  const { $ } = await openRoom(api, { ...team, owner_id: 'u-3' });

  assert.deepEqual(actions($, 0), ['edit', 'delete']);
  assert.deepEqual(actions($, 1), []);
  // Real buttons with names: reachable with Tab and read out.
  assert.equal(action($, 0, 'edit').getAttribute('type'), 'button');
  assert.equal(action($, 0, 'edit').getAttribute('aria-label'), 'Изменить сообщение');
  assert.equal(action($, 0, 'delete').getAttribute('aria-label'), 'Удалить сообщение');
});

test('the channel owner may delete another member\'s message but not edit it', async () => {
  const api = scripted(msg(1, { sender_id: 'u-2' }));
  const { $ } = await openRoom(api);

  assert.deepEqual(actions($, 0), ['delete']);
  assert.equal(action($, 0, 'delete').getAttribute('aria-label'), 'Удалить сообщение участника');
});

test('in a direct dialog the other participant\'s messages offer nothing', async () => {
  const dialog = { room_id: 'r-team', kind: 'direct', private: true, participant_ids: ['u-1', 'u-2'], created_at: '2026-10-18T09:00:00Z' };
  const api = scripted(msg(1), msg(2, { sender_id: 'u-2' }));
  const { $ } = await openRoom(api, dialog);

  assert.deepEqual(actions($, 0), ['edit', 'delete']);
  assert.deepEqual(actions($, 1), []);
});

test('encrypted rooms offer neither edits nor deletion', async () => {
  const api = scripted(msg(1), msg(2, { sender_id: 'u-2' }));
  const { $ } = await openRoom(api, { ...team, encryption_mode: 'e2ee_v1' });

  assert.deepEqual(actions($, 0), []);
  assert.deepEqual(actions($, 1), []);
});

test('an edit happens in place and is sent from the revision shown', async () => {
  const api = scripted(edit(1, 'Старый текст', 2))
    .on(PATCH(), ({ body }) => edit(1, body.text, 3, { edited_at: '2026-10-18T12:40:00Z' }));
  const { $, document } = await openRoom(api);

  await click(action($, 0, 'edit'));
  assert.ok(editor($, 0), 'the message turns into an editor');
  assert.equal(editorText($, 0).value, 'Старый текст');
  assert.equal(document.activeElement, editorText($, 0));
  assert.equal(textOf($, 0), undefined);
  assert.ok(!actions($, 0).includes('edit') && !actions($, 0).includes('delete'));

  await type(editorText($, 0), 'Новый текст');
  await submit(editor($, 0));

  assert.deepEqual(changes(api), [[PATCH(), { text: 'Новый текст', revision: 2 }]]);
  assert.equal(editor($, 0), null);
  assert.equal(textOf($, 0), 'Новый текст');
  assert.equal(editedMark($, 0)?.textContent, 'изменено');
  assert.equal(document.activeElement, action($, 0, 'edit'));
});

test('Enter saves an edit, Shift+Enter does not, and Escape cancels it', async () => {
  const api = scripted(msg(1, { text: 'Было' }))
    .on(PATCH(), ({ body }) => edit(1, body.text, 1));
  const { $, document } = await openRoom(api);

  await startEditing($, 0, 'Черновик');
  // Escape cancels anywhere in the editor, on its buttons too: keydown
  // bubbles to the form, which the minimal DOM leaves to the test.
  await press(editor($, 0), 'Escape', { isComposing: true });
  assert.equal(editorText($, 0)?.value, 'Черновик', 'Escape that ends an input method composition keeps the edit');
  await press(editor($, 0), 'Escape');

  assert.ok(!editor($, 0), 'Escape cancels the edit');
  assert.equal(textOf($, 0), 'Было');
  assert.equal(document.activeElement, action($, 0, 'edit'));

  await click(action($, 0, 'edit'));
  assert.equal(editorText($, 0).value, 'Было', 'a cancelled draft is dropped');
  await type(editorText($, 0), 'Стало');
  await press(editorText($, 0), 'Enter', { shiftKey: true });
  assert.deepEqual(changes(api), []);
  await press(editorText($, 0), 'Enter');

  assert.deepEqual(changes(api), [[PATCH(), { text: 'Стало', revision: 0 }]]);
  assert.equal(textOf($, 0), 'Стало');
});

test('another edit does not drop a changed draft, and an unchanged one gives way', async () => {
  const api = scripted(msg(1, { text: 'Было' }), msg(2));
  const { $, document } = await openRoom(api);
  await startEditing($, 0, 'Длинный черновик');

  await click(action($, 1, 'edit'));

  assert.equal(editorText($, 0)?.value, 'Длинный черновик', 'the changed draft is kept');
  assert.equal(editor($, 1), null);
  assert.match($('room-error').textContent, /сохраните или отмените/);
  assert.equal(document.activeElement, editorText($, 0), 'the user is taken to the draft');

  await press(editor($, 0), 'Escape');
  await click(action($, 0, 'edit'));
  await click(action($, 1, 'edit'));

  assert.equal(editor($, 0), null);
  assert.ok(editor($, 1), 'an unchanged edit gives way');
  assert.equal($('room-error').textContent, '');
});

test('a search result is not opened over a changed draft', async () => {
  const found = msg(3, { sender_id: 'u-2', text: 'план' });
  const api = scripted(msg(1, { text: 'Было' }), msg(2), found)
    .on(SEARCH, { messages: [found], next_cursor: '' })
    .on('GET /api/v1/rooms/r-team/messages?limit=50&after=2', page(found));
  const { $, document } = await openRoom(api);
  await startEditing($, 0, 'Длинный черновик');
  await click($('toggle-message-search'));
  $('message-search-query').value = 'план';
  await submit($('message-search-form'));

  await click($('message-search-results').querySelector('button'));

  assert.equal(editorText($, 0)?.value, 'Длинный черновик', 'the draft is not dropped with its message');
  assert.match($('room-error').textContent, /сохраните или отмените/);
  assert.equal(document.activeElement, editorText($, 0), 'the user is taken to the draft');

  await press(editor($, 0), 'Escape');
  await click($('message-search-results').querySelector('button'));

  assert.deepEqual($('message-list').children.map((li) => li.dataset.sequence), ['3']);
});

test('an unchanged edit sends nothing, and text without files cannot be emptied', async () => {
  const api = scripted(msg(1, { text: 'Текст' }));
  const { $ } = await openRoom(api);

  await click(action($, 0, 'edit'));
  await submit(editor($, 0));
  assert.equal(editor($, 0), null);

  await startEditing($, 0, '   ');
  await submit(editor($, 0));

  assert.match($('room-error').textContent, /пуст/);
  assert.ok(editor($, 0), 'the editor stays open');
  assert.deepEqual(changes(api), []);
});

test('an edit refused as a conflict rereads the message and keeps both texts', async () => {
  // Another device edited the message after this one showed it. Its text
  // must not be overwritten silently, nor the user's draft lost.
  const api = scripted(msg(1, { text: 'Исходный' }))
    .on(PATCH(), refuse(409, 'conflict', 'message changed since the given revision'))
    .on(READ(1), page(edit(1, 'С телефона', 1)));
  const { $ } = await openRoom(api);

  await startEditing($, 0, 'С ноутбука');
  await submit(editor($, 0));

  assert.deepEqual(changes(api), [[PATCH(), { text: 'С ноутбука', revision: 0 }]]);
  assert.match($('room-error').textContent, /другом устройстве/);
  assert.equal(editorText($, 0)?.value, 'С ноутбука');
  assert.match(editor($, 0).querySelector('p.message-edit-notice')?.textContent ?? '', /С телефона/);

  // Saving again is a decision made with the other text in view.
  api.on(PATCH(), ({ body }) => edit(1, body.text, 2));
  await submit(editor($, 0));

  assert.deepEqual(changes(api)[1], [PATCH(), { text: 'С ноутбука', revision: 1 }]);
  assert.equal(editor($, 0), null);
  assert.equal(textOf($, 0), 'С ноутбука');
  assert.equal($('room-error').textContent, '');
});

test('a change from another device during an edit is shown, and the edit keeps its revision', async () => {
  const api = scripted(msg(1, { text: 'Исходный' }))
    .on(PATCH(), refuse(409, 'conflict', 'message changed since the given revision'))
    .on(READ(1), page(edit(1, 'С телефона', 1)));
  const { $, document, workspace } = await openRoom(api);
  await startEditing($, 0, 'Черновик');

  await workspace.handleEvent(changed(edit(1, 'С телефона', 1)));

  assert.equal(editorText($, 0)?.value, 'Черновик');
  assert.equal(document.activeElement, editorText($, 0));
  assert.match(editor($, 0).querySelector('p.message-edit-notice')?.textContent ?? '', /С телефона/);

  await submit(editor($, 0));

  assert.deepEqual(changes(api), [[PATCH(), { text: 'Черновик', revision: 0 }]]);
  assert.match($('room-error').textContent, /другом устройстве/);
});

test('an edit after the 48-hour window is explained and keeps the draft', async () => {
  const api = scripted(msg(1, { text: 'Старое' }))
    .on(PATCH(), refuse(409, 'failed_precondition', 'edit window has closed'))
    .on(READ(1), page(msg(1, { text: 'Старое' })));
  const { $ } = await openRoom(api);

  await startEditing($, 0, 'Новое');
  await submit(editor($, 0));

  assert.match($('room-error').textContent, /48 час/);
  assert.equal(editorText($, 0)?.value, 'Новое');
});

test('an edit of a message deleted meanwhile ends in its tombstone', async () => {
  const api = scripted(msg(1, { text: 'Было' }))
    .on(PATCH(), refuse(409, 'failed_precondition', 'message is deleted'))
    .on(READ(1), page(tombstone(1)));
  const { $ } = await openRoom(api);

  await startEditing($, 0, 'Стало');
  await submit(editor($, 0));

  assert.equal(editor($, 0), null);
  assert.equal(deletedNote($, 0), 'Сообщение удалено');
  assert.match($('room-error').textContent, /удален/);
});

test('refused and failed changes are reported and change nothing', async () => {
  const api = scripted(msg(1, { text: 'Моё' }), msg(2, { sender_id: 'u-2', text: 'Чужое' }))
    .on(PATCH(), refuse(403, 'permission_denied', 'room operation forbidden'))
    .on(DELETE('m-2'), refuse(403, 'permission_denied', 'room operation forbidden'));
  const { $ } = await openRoom(api);

  await startEditing($, 0, 'Новое');
  await submit(editor($, 0));
  assert.match($('room-error').textContent, /только свои/);
  assert.equal(textOf($, 0), 'Моё');

  await click(action($, 1, 'delete'));
  await click(action($, 1, 'confirm-delete'));
  assert.match($('room-error').textContent, /владел/);
  assert.equal(textOf($, 1), 'Чужое');

  api.on(DELETE('m-2'), refuse(0, 'network', 'offline'));
  await click(action($, 1, 'delete'));
  await click(action($, 1, 'confirm-delete'));
  assert.match($('room-error').textContent, /Нет связи/);
  assert.equal(textOf($, 1), 'Чужое');
  assert.equal(deletedNote($, 1), undefined);
});

test('a change answered 404 drops the room', async () => {
  const api = scripted(msg(1)).on(DELETE(), notFound);
  const { $ } = await openRoom(api);

  await click(action($, 0, 'delete'));
  await click(action($, 0, 'confirm-delete'));

  assert.equal($('room').hidden, true);
  assert.match($('sidebar-error').textContent, /больше недоступна/);
});

test('a deletion is confirmed in the page and leaves a tombstone', async () => {
  const api = scripted(msg(1, { text: 'Лишнее' })).on(DELETE(), tombstone(1));
  const { $, document, confirms } = await openRoom(api);

  await click(action($, 0, 'delete'));
  assert.ok(confirmation($, 0), 'the deletion asks first');
  assert.match(confirmation($, 0).textContent, /Удалить сообщение/);
  assert.equal(action($, 0, 'delete').getAttribute('aria-expanded'), 'true');
  assert.equal(document.activeElement, action($, 0, 'cancel-delete'));
  assert.deepEqual(changes(api), []);

  await click(action($, 0, 'cancel-delete'));
  assert.equal(confirmation($, 0), null);
  assert.equal(document.activeElement, action($, 0, 'delete'));

  await click(action($, 0, 'delete'));
  await press(confirmation($, 0), 'Escape');
  assert.equal(confirmation($, 0), null);
  assert.equal(document.activeElement, action($, 0, 'delete'));
  assert.deepEqual(changes(api), []);

  await click(action($, 0, 'delete'));
  await click(action($, 0, 'confirm-delete'));

  assert.deepEqual(changes(api), [[DELETE()]]);
  assert.equal(deletedNote($, 0), 'Сообщение удалено');
  assert.deepEqual(actions($, 0), []);
  assert.deepEqual(confirms, []);
});

test('the channel owner deletes another member\'s message', async () => {
  const api = scripted(msg(1, { sender_id: 'u-2', text: 'Спам' })).on(DELETE(), tombstone(1, { sender_id: 'u-2' }));
  const { $ } = await openRoom(api);

  await click(action($, 0, 'delete'));
  assert.match(confirmation($, 0)?.textContent ?? '', /участника/);
  await click(action($, 0, 'confirm-delete'));

  assert.deepEqual(changes(api), [[DELETE()]]);
  assert.equal(deletedNote($, 0), 'Сообщение удалено');
  assert.equal(item($, 0).querySelector('span.message-author').textContent, 'bob');
});

test('a live edit applies only with a greater revision and keeps the reactions', async () => {
  const api = scripted(edit(1, 'v1', 1, { sender_id: 'u-2', reactions: [{ reaction: 'heart', count: 2, me: true }], reactions_version: 4 }));
  const { $, workspace } = await openRoom(api);

  await workspace.handleEvent(changed(edit(1, 'v2', 2, { sender_id: 'u-2' })));

  assert.equal(textOf($, 0), 'v2');
  assert.equal(editedMark($, 0)?.textContent, 'изменено');
  assert.equal(item($, 0).querySelector('button.reaction')?.textContent, '❤️ 2');

  // Repeated and older copies change nothing, a stale deletion included.
  await workspace.handleEvent(changed(edit(1, 'другая v2', 2, { sender_id: 'u-2' })));
  await workspace.handleEvent(changed(edit(1, 'v1', 1, { sender_id: 'u-2' })));
  await workspace.handleEvent(changed(tombstone(1, { sender_id: 'u-2', revision: 2 })));

  assert.equal(textOf($, 0), 'v2');
  assert.equal(deletedNote($, 0), undefined);
});

test('a live deletion leaves a tombstone that a late reaction change cannot fill', async () => {
  const api = scripted(msg(1, {
    sender_id: 'u-2', text: 'План', attachment_ids: ['f-1'],
    reactions: [{ reaction: 'fire', count: 1, me: false }], reactions_version: 1,
  })).on('GET /api/v1/files/f-1', { file_id: 'f-1', filename: 'plan.pdf', size: 10, content_type: 'application/pdf' });
  const { $, workspace } = await openRoom(api);
  assert.ok(item($, 0).querySelector('ul.attachments'));

  await workspace.handleEvent(changed(tombstone(1, { sender_id: 'u-2' })));
  // A reaction committed before the deletion may be announced after it.
  await workspace.handleEvent({
    type: 'reaction.updated', room_id: 'r-team', message_id: 'm-1', user_id: 'u-3', reaction: 'heart', reacted: true,
    reactions_version: 2, reactions: [{ reaction: 'fire', count: 1 }, { reaction: 'heart', count: 1 }],
  });

  assert.equal(deletedNote($, 0), 'Сообщение удалено');
  assert.equal(item($, 0).querySelector('ul.attachments'), null);
  assert.equal(item($, 0).querySelector('button.reaction'), null);
  assert.equal(item($, 0).querySelector('div.reactions'), null);
});

test('a render begun before a deletion does not bring the deleted message back', async () => {
  // A render waits for the names and files of the messages it shows. One
  // begun for a new message with a file waits for the file's metadata; the
  // deletion that follows has no file to wait for and is drawn first.
  const metadata = deferred();
  const api = scripted(msg(1, { sender_id: 'u-2' }))
    .on('GET /api/v1/files/f-2', () => metadata.promise);
  const { $, workspace } = await openRoom(api);

  const arriving = workspace.handleEvent(created(msg(2, { sender_id: 'u-2', text: 'Секрет', attachment_ids: ['f-2'] })));
  await settle();
  await workspace.handleEvent(changed(tombstone(2, { sender_id: 'u-2' })));
  assert.equal(deletedNote($, 1), 'Сообщение удалено');

  metadata.resolve(fileInfo('f-2'));
  await arriving;

  assert.equal(textOf($, 1), undefined, 'the deleted text is not shown again');
  assert.equal(item($, 1).querySelector('ul.attachments'), null);
  assert.equal(deletedNote($, 1), 'Сообщение удалено');
});

test('a render that draws messages newer than it began with loads their senders first', async () => {
  const metadata = deferred();
  const profile = deferred();
  const api = scripted(msg(1, { sender_id: 'u-2' }))
    .on('GET /api/v1/files/f-2', () => metadata.promise)
    .on('GET /api/v1/users/u-3', () => profile.promise);
  const { $, workspace } = await openRoom(api);
  const authors = () => $('message-list').children.map((li) => li.querySelector('span.message-author').textContent);

  const first = workspace.handleEvent(created(msg(2, { sender_id: 'u-2', attachment_ids: ['f-2'] })));
  await settle();
  const second = workspace.handleEvent(created(msg(3, { sender_id: 'u-3' })));
  await settle();
  metadata.resolve(fileInfo('f-2'));
  await settle();
  await settle();

  // A sender whose name is still loading is not shown as a deleted user.
  assert.ok(!authors().includes('удалённый пользователь'), authors().join(', '));

  profile.resolve({ user_id: 'u-3', username: 'carol' });
  await Promise.all([first, second]);
  assert.deepEqual(authors(), ['bob', 'bob', 'carol']);
});

test('a reconnect brings missed edits and deletions but does not undo newer ones', async () => {
  const api = scripted(msg(1, { sender_id: 'u-2', text: 'Первое' }), msg(2, { sender_id: 'u-2', text: 'Второе' }));
  const { $, workspace } = await openRoom(api);
  await workspace.handleEvent(changed(edit(1, 'Последняя правка', 2, { sender_id: 'u-2' })));
  // The reread page was read before the second edit of the first message.
  api.on(REREAD, { messages: [edit(1, 'Промежуточная', 1, { sender_id: 'u-2' }), tombstone(2, { sender_id: 'u-2' })], next_cursor: '' });

  await workspace.refresh();

  assert.equal(textOf($, 0), 'Последняя правка');
  assert.equal(deletedNote($, 1), 'Сообщение удалено');
});

test('a live edit for a room whose first page is loading is applied after it', async () => {
  const late = deferred();
  const api = scripted()
    .on(HISTORY, () => late.promise)
    .on(REREAD, { messages: [edit(1, 'После', 1, { sender_id: 'u-2' })], next_cursor: '' });
  const { $, workspace } = await openRoom(api);

  await workspace.handleEvent(changed(edit(1, 'После', 1, { sender_id: 'u-2' })));
  late.resolve(page(msg(1, { sender_id: 'u-2', text: 'До' })));
  await settle();
  await settle();

  assert.equal(textOf($, 0), 'После');
});

test('an edit answer overtaken by a newer live change does not undo it', async () => {
  const late = deferred();
  const api = scripted(msg(1, { text: 'A' })).on(PATCH(), () => late.promise);
  const { $, workspace } = await openRoom(api);
  await startEditing($, 0, 'B');
  await submit(editor($, 0));

  // The user's own edit comes back as an event too, then one from elsewhere.
  await workspace.handleEvent(changed(edit(1, 'B', 1)));
  await workspace.handleEvent(changed(edit(1, 'C', 2)));
  late.resolve(edit(1, 'B', 1));
  await settle();
  await settle();

  assert.equal(editor($, 0), null);
  assert.equal(textOf($, 0), 'C');
});

test('an edit answered after sign-out is not shown to the next user', async () => {
  const late = deferred();
  const api = scripted(msg(1, { text: 'A' })).on(PATCH(), () => late.promise);
  const { $, workspace } = await openRoom(api);
  await startEditing($, 0, 'B');
  await submit(editor($, 0));

  workspace.reset();
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  late.resolve(edit(1, 'B', 1));
  await settle();
  await settle();

  assert.equal(textOf($, 0), 'A');
  assert.equal(editor($, 0), null);
});

test('an edit being sent cannot be cancelled, and its refusal keeps the draft', async () => {
  const late = deferred();
  const api = scripted(msg(1, { text: 'Было' }))
    .on(PATCH(), async () => {
      await late.promise;
      throw new ApiError(409, 'conflict', 'message changed since the given revision');
    })
    .on(READ(1), page(edit(1, 'С телефона', 1)));
  const { $ } = await openRoom(api);
  await startEditing($, 0, 'Важный черновик');

  // Escape right after Enter, before the edit is even sent.
  const form = editor($, 0);
  await Promise.all([press(editorText($, 0), 'Enter'), press(form, 'Escape')]);

  assert.deepEqual(changes(api), [[PATCH(), { text: 'Важный черновик', revision: 0 }]]);
  assert.equal(editorText($, 0)?.value, 'Важный черновик', 'the editor stays while the edit is sent');
  assert.equal(action($, 0, 'cancel-edit').disabled, true, 'the edit cannot be cancelled meanwhile');
  await press(editor($, 0), 'Escape');
  assert.equal(editorText($, 0)?.value, 'Важный черновик', 'nor with Escape');

  late.resolve();
  await settle();
  await settle();

  assert.match($('room-error').textContent, /другом устройстве/);
  assert.equal(editorText($, 0)?.value, 'Важный черновик', 'the draft is there to save again');
  assert.equal(action($, 0, 'cancel-edit').disabled, false);
});

// collectUnhandled runs scenario and returns the failures nobody handled
// meanwhile: rejections, and those of listeners, which Node's EventTarget
// rethrows. In a browser they only reach the console; node:test would count
// them as a failure of the test before its assertions could explain it.
async function collectUnhandled(scenario) {
  const reasons = [];
  const collect = (reason) => reasons.push(reason);
  const saved = ['unhandledRejection', 'uncaughtException'].map((name) => {
    const listeners = process.listeners(name);
    process.removeAllListeners(name);
    process.on(name, collect);
    return { name, listeners };
  });
  try {
    await scenario();
    await settle();
  } finally {
    for (const { name, listeners } of saved) {
      process.off(name, collect);
      for (const listener of listeners) process.on(name, listener);
    }
  }
  return reasons;
}

// withProfilesDown scripts a profile that cannot be loaded until restored,
// as while Auth is unavailable; a render of its sender's message fails.
function withProfilesDown(api) {
  const profiles = { down: true };
  api.on('GET /api/v1/users/u-3', () => {
    if (profiles.down) throw new ApiError(503, 'unavailable', 'upstream service unavailable');
    return { user_id: 'u-3', username: 'carol' };
  });
  return profiles;
}

test('an edit that a failed render keeps from being sent is reported and can be saved later', async () => {
  const api = scripted(msg(1, { text: 'Было' })).on(PATCH(), ({ body }) => edit(1, body.text, 1));
  const profiles = withProfilesDown(api);
  const { $, workspace } = await openRoom(api);
  await startEditing($, 0, 'Стало');
  await workspace.handleEvent(created(msg(2, { sender_id: 'u-3' }))).catch(() => {});

  const unhandled = await collectUnhandled(async () => {
    await submit(editor($, 0));
    assert.deepEqual(changes(api), []);
    assert.match($('room-error').textContent, /недоступ/, 'the user is told why nothing happened');

    profiles.down = false;
    await submit(editor($, 0));
  });

  assert.deepEqual(changes(api), [[PATCH(), { text: 'Стало', revision: 0 }]], 'the edit is not left busy');
  assert.equal(textOf($, 0), 'Стало');
  assert.deepEqual(unhandled, []);
});

test('a deletion that a failed render keeps from being sent is reported and can be repeated', async () => {
  const api = scripted(msg(1, { text: 'Лишнее' })).on(DELETE(), tombstone(1));
  const profiles = withProfilesDown(api);
  const { $, workspace } = await openRoom(api);
  await click(action($, 0, 'delete'));
  await workspace.handleEvent(created(msg(2, { sender_id: 'u-3' }))).catch(() => {});

  const unhandled = await collectUnhandled(async () => {
    await click(action($, 0, 'confirm-delete'));
    assert.deepEqual(changes(api), []);
    assert.match($('room-error').textContent, /недоступ/, 'the user is told why nothing happened');

    profiles.down = false;
    await click(action($, 0, 'confirm-delete'));
  });

  assert.deepEqual(changes(api), [[DELETE()]], 'the deletion is not left busy');
  assert.equal(deletedNote($, 0), 'Сообщение удалено');
  assert.deepEqual(unhandled, []);
});

// withSlowRender scripts a message file that is not found. Every render
// asks for it again, and the third waits until released: a slow render
// between a decision and its request.
function withSlowRender(api, fileId) {
  const slow = deferred();
  let reads = 0;
  api.on(`GET /api/v1/files/${fileId}`, () => {
    reads++;
    if (reads < 3) throw new ApiError(404, 'not_found', 'file not found');
    return slow.promise.then(() => {
      throw new ApiError(404, 'not_found', 'file not found');
    });
  });
  return () => slow.resolve();
}

test('a deletion confirmed before sign-out is not sent after it', async () => {
  const api = scripted(msg(1, { text: 'A', attachment_ids: ['f-gone'] })).on(DELETE(), () => tombstone(1));
  const release = withSlowRender(api, 'f-gone');
  const { $, workspace } = await openRoom(api);
  await click(action($, 0, 'delete'));
  click(action($, 0, 'confirm-delete'));
  await settle();
  const decided = changes(api).length;

  workspace.reset();
  release();
  await settle();
  await settle();

  assert.deepEqual(changes(api).slice(decided), [], 'nothing goes out with the next session');
});

test('an edit is not sent once another user is signed in', async () => {
  const api = scripted(msg(1, { text: 'A', attachment_ids: ['f-gone'] }))
    .on('GET /api/v1/users/u-1', { user_id: 'u-1', username: 'alice' })
    .on(PATCH(), ({ body }) => edit(1, body.text, 1));
  const release = withSlowRender(api, 'f-gone');
  const session = signedIn('u-1', 'alice');
  api.on(ROOMS, { rooms: [team], next_cursor: '' });
  const document = loadPage();
  const $ = (id) => document.getElementById(id);
  const workspace = new Workspace({ api, session, searchDelayMs: 0 });
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  await startEditing($, 0, 'B');
  submit(editor($, 0));
  await settle();
  const decided = changes(api).length;

  session.user = { id: 'u-2', username: 'bob' };
  release();
  await settle();
  await settle();

  assert.deepEqual(changes(api).slice(decided), [], 'nothing goes out for the other user');
});

test('a reaction chosen before sign-out is not sent after it', async () => {
  const api = scripted(msg(1, { sender_id: 'u-2', attachment_ids: ['f-gone'] }))
    .on('PUT /api/v1/rooms/r-team/messages/m-1/reactions/heart', { reactions: [{ reaction: 'heart', count: 1, me: true }], reactions_version: 1 });
  const release = withSlowRender(api, 'f-gone');
  const { $, workspace } = await openRoom(api);
  await click(item($, 0).querySelector('button.reaction-add'));
  click(item($, 0).querySelector('button[data-reaction="heart"]'));
  await settle();
  const decided = api.calls.filter((call) => call.key.startsWith('PUT ')).length;

  workspace.reset();
  release();
  await settle();
  await settle();

  assert.equal(api.calls.filter((call) => call.key.startsWith('PUT ')).length, decided, 'nothing goes out with the next session');
});

test('a live message keeps an open editor and confirmation with their focus', async () => {
  const api = scripted(msg(1, { text: 'Первое' }), msg(2, { text: 'Второе' }));
  const { $, document, workspace } = await openRoom(api);
  await startEditing($, 0, 'Черновик');

  await workspace.handleEvent({ type: 'message.created', room_id: 'r-team', message: msg(3, { sender_id: 'u-2' }) });

  assert.equal(editorText($, 0)?.value, 'Черновик');
  assert.equal(document.activeElement, editorText($, 0));

  await click(action($, 1, 'delete'));
  await workspace.handleEvent({ type: 'message.created', room_id: 'r-team', message: msg(4, { sender_id: 'u-2' }) });

  assert.ok(confirmation($, 1));
  assert.equal(document.activeElement, action($, 1, 'cancel-delete'));
  assert.equal(editorText($, 0)?.value, 'Черновик');
});

test('the focus moves to the tombstone when the message being changed is deleted elsewhere', async () => {
  const api = scripted(msg(1, { text: 'Было' }), msg(2));
  const { $, document, workspace } = await openRoom(api);
  await startEditing($, 0, 'Черновик');

  await workspace.handleEvent(changed(tombstone(1)));

  assert.match($('room-error').textContent, /удалено/);
  assert.equal(document.activeElement, item($, 0), 'the focus stays with the message, now a tombstone');
  assert.equal(item($, 0).getAttribute('tabindex'), '-1', 'a tombstone takes the focus but not a Tab stop');

  await click(action($, 1, 'delete'));
  assert.equal(document.activeElement, action($, 1, 'cancel-delete'));
  await workspace.handleEvent(changed(tombstone(2)));

  assert.equal(confirmation($, 1), null);
  assert.equal(document.activeElement, item($, 1), 'the focus stays with the message, now a tombstone');

  // A render that follows keeps it there.
  await workspace.handleEvent(created(msg(3, { sender_id: 'u-2' })));
  assert.equal(document.activeElement, item($, 1));
});

// sentTexts lists the texts of the messages sent to the room.
const sentTexts = (api) => api.calls.filter((call) => call.key === SEND).map((call) => call.body.text);

test('typing meant for an edit deleted elsewhere is not sent to the room', async () => {
  // The channel owner deletes the message while its author is editing it.
  const api = scripted(msg(1, { text: 'Встреча в 15:00' }))
    .on(SEND, ({ body }) => msg(2, { text: body.text, client_message_id: body.client_message_id }));
  const { $, document, workspace } = await openRoom(api, { ...team, owner_id: 'u-3' });
  await startEditing($, 0, 'Встреча в 16:00, ');

  await workspace.handleEvent(changed(tombstone(1)));
  // The rest of the edit, and the Enter meant to save it, go wherever the
  // focus is now.
  const focused = document.activeElement;
  if (focused?.tagName === 'TEXTAREA') await type(focused, `${focused.value}переговорка 2`);
  await press(focused, 'Enter');

  assert.deepEqual(sentTexts(api), [], 'nothing typed for the edit becomes a message');
});

test('Enter meant for a confirmation of a deletion elsewhere does not send the composer draft', async () => {
  const api = scripted(msg(1, { text: 'Лишнее' }))
    .on(SEND, ({ body }) => msg(2, { text: body.text, client_message_id: body.client_message_id }));
  const { $, document, workspace } = await openRoom(api);
  $('message-text').value = 'Недописанный черновик';
  await click(action($, 0, 'delete'));

  await workspace.handleEvent(changed(tombstone(1)));
  await press(document.activeElement, 'Enter');

  assert.deepEqual(sentTexts(api), [], 'the draft stays unsent');
  assert.equal($('message-text').value, 'Недописанный черновик');
});

test('a deletion elsewhere does not take the focus from where the user went', async () => {
  const api = scripted(msg(1, { text: 'Было' }));
  const { $, document, workspace } = await openRoom(api);
  await startEditing($, 0, 'Черновик');
  await click($('toggle-message-search'));
  $('message-search-query').focus();

  await workspace.handleEvent(changed(tombstone(1)));

  assert.equal(editor($, 0), null);
  assert.equal(document.activeElement, $('message-search-query'));
});

test('open search results follow edits and drop deleted messages', async () => {
  const api = scripted().on(SEARCH, {
    messages: [msg(5, { sender_id: 'u-2', text: 'план встречи' }), msg(4, { sender_id: 'u-2', text: 'план релиза' })],
    next_cursor: '',
  });
  const { $, workspace } = await openRoom(api);
  await click($('toggle-message-search'));
  $('message-search-query').value = 'план';
  await submit($('message-search-form'));
  assert.equal($('message-search-results').children.length, 2);

  await workspace.handleEvent(changed(edit(5, 'план встречи в 15:00', 1, { sender_id: 'u-2' })));
  await workspace.handleEvent(changed(tombstone(4, { sender_id: 'u-2' })));
  await workspace.handleEvent(changed(edit(5, 'устаревшая копия', 1, { sender_id: 'u-2' })));

  assert.deepEqual(
    $('message-search-results').children.map((result) => result.querySelector('span.search-result-text')?.textContent),
    ['план встречи в 15:00'],
  );
});

const resultTexts = ($) => $('message-search-results').children
  .map((result) => result.querySelector('span.search-result-text')?.textContent);

test('a search answer older than a live change shows the change', async () => {
  const answer = deferred();
  const api = scripted().on(SEARCH, () => answer.promise);
  const { $, workspace } = await openRoom(api);
  await click($('toggle-message-search'));
  $('message-search-query').value = 'пароль';
  const searching = submit($('message-search-form'));
  await settle();

  // Announced while the search is answered: the answer predates them.
  await workspace.handleEvent(changed(tombstone(4, { sender_id: 'u-2' })));
  await workspace.handleEvent(changed(edit(5, 'пароль сменили', 1, { sender_id: 'u-2' })));
  answer.resolve({
    messages: [msg(5, { sender_id: 'u-2', text: 'пароль: hunter2' }), msg(4, { sender_id: 'u-2', text: 'пароль от wifi: hunter2' })],
    next_cursor: 'c-1',
  });
  await searching;
  await settle();

  assert.deepEqual(resultTexts($), ['пароль сменили']);

  const more = deferred();
  api.on(SEARCH, () => more.promise);
  const searchingMore = click($('message-search-more'));
  await settle();
  await workspace.handleEvent(changed(tombstone(3, { sender_id: 'u-2' })));
  more.resolve({ messages: [msg(3, { sender_id: 'u-2', text: 'пароль от почты' })], next_cursor: '' });
  await searchingMore;
  await settle();

  assert.deepEqual(resultTexts($), ['пароль сменили'], 'the next page shows no deleted message either');
});

test('search results follow what a reconnect rereads', async () => {
  const api = scripted(msg(4, { sender_id: 'u-2', text: 'пароль от wifi' }), msg(5, { sender_id: 'u-2', text: 'пароль: старый' }))
    .on(SEARCH, {
      messages: [msg(5, { sender_id: 'u-2', text: 'пароль: старый' }), msg(4, { sender_id: 'u-2', text: 'пароль от wifi' })],
      next_cursor: '',
    });
  const { $, workspace } = await openRoom(api);
  await click($('toggle-message-search'));
  $('message-search-query').value = 'пароль';
  await submit($('message-search-form'));
  assert.equal($('message-search-results').children.length, 2);

  // The events were lost offline; the reconnect rereads the loaded messages.
  api.on('GET /api/v1/rooms/r-team/messages?limit=100&after=3', page(
    tombstone(4, { sender_id: 'u-2' }),
    edit(5, 'пароль: новый', 1, { sender_id: 'u-2' }),
  ));
  await workspace.refresh();

  assert.equal(deletedNote($, 0), 'Сообщение удалено');
  assert.deepEqual(resultTexts($), ['пароль: новый']);
});

test('an answer does not take the focus from where the user went meanwhile', async () => {
  const saved = deferred();
  const removed = deferred();
  const api = scripted(msg(1, { text: 'A' }), msg(2))
    .on(PATCH(), () => saved.promise)
    .on(DELETE('m-2'), () => removed.promise);
  const { $, document } = await openRoom(api);
  await startEditing($, 0, 'B');
  await submit(editor($, 0));
  await click(action($, 1, 'delete'));
  await click(action($, 1, 'confirm-delete'));

  await click($('toggle-message-search'));
  $('message-search-query').focus();
  saved.resolve(edit(1, 'B', 1));
  removed.resolve(tombstone(2));
  await settle();
  await settle();

  assert.equal(textOf($, 0), 'B');
  assert.equal(deletedNote($, 1), 'Сообщение удалено');
  assert.equal(document.activeElement, $('message-search-query'));
});

test('a reaction to a message deleted meanwhile is explained and shows the tombstone', async () => {
  // The deletion event may be late or lost; the refusal is the first news.
  const api = scripted(msg(1, { sender_id: 'u-2', reactions: [{ reaction: 'heart', count: 1, me: false }], reactions_version: 1 }))
    .on('PUT /api/v1/rooms/r-team/messages/m-1/reactions/heart', refuse(409, 'failed_precondition', 'message is deleted'))
    .on(READ(1), page(tombstone(1, { sender_id: 'u-2' })));
  const { $ } = await openRoom(api);

  await click(item($, 0).querySelector('button.reaction'));

  assert.equal($('room-error').textContent, 'Сообщение уже удалено.');
  assert.equal(deletedNote($, 0), 'Сообщение удалено');
});
