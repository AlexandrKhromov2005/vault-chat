import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ApiError } from '../static/app/http.mjs';
import { Workspace } from '../static/app/workspace.mjs';
import { deferred } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';
import { click, notFound, scriptedApi, signedIn } from './ui.mjs';

const ROOMS = 'GET /api/v1/rooms?limit=100';
const HISTORY = 'GET /api/v1/rooms/r-team/messages?limit=50';
const REREAD = 'GET /api/v1/rooms/r-team/messages?limit=100&after=0';
const reactionPath = (method, key, messageId = 'm-1') => `${method} /api/v1/rooms/r-team/messages/${messageId}/reactions/${key}`;
const team = { room_id: 'r-team', kind: 'channel', name: 'Проект', owner_id: 'u-1', private: true, created_at: '2026-10-18T09:00:00Z' };

const msg = (sequence, fields = {}) => ({
  message_id: `m-${sequence}`, room_id: 'r-team', sender_id: 'u-2', client_message_id: `c-${sequence}`,
  text: `#${sequence}`, sequence, created_at: '2026-10-18T12:00:00Z', ...fields,
});
const page = (...messages) => ({ messages: [...messages].reverse(), next_cursor: '' });
const aggregate = (reactions, version, messageId = 'm-1') => ({ message_id: messageId, reactions, reactions_version: version });
const updated = (fields) => ({
  type: 'reaction.updated', room_id: 'r-team', message_id: 'm-1', user_id: 'u-3', reaction: 'heart', reacted: true, ...fields,
});

function scripted(history = page(msg(1))) {
  return scriptedApi()
    .on(ROOMS, { rooms: [team], next_cursor: '' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' })
    .on(HISTORY, history);
}

async function openTeam(api, rooms = [team]) {
  api.on(ROOMS, { rooms, next_cursor: '' });
  const document = loadPage();
  const $ = (id) => document.getElementById(id);
  const workspace = new Workspace({ api, session: signedIn('u-1', 'alice'), searchDelayMs: 0 });
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  return { $, workspace };
}

// chips lists the reactions shown under message `index`: glyph and count,
// and whether the user's own reaction is among them.
const chips = ($, index = 0) => $('message-list').children[index].querySelectorAll('button.reaction')
  .map((chip) => [chip.dataset.reaction, chip.textContent, chip.getAttribute('aria-pressed')]);
const chip = ($, key, index = 0) => $('message-list').children[index].querySelector(`button[data-reaction="${key}"]`);
const reactionCalls = (api) => api.calls.filter((call) => call.key.includes('/reactions/')).map((call) => call.key);

test('a message shows its reactions with counts and the user\'s own pressed', async () => {
  const api = scripted(page(msg(1, {
    reactions: [{ reaction: 'heart', count: 2, me: true }, { reaction: 'thumbs_up', count: 1, me: false }, { reaction: 'rocket', count: 9 }],
    reactions_version: 3,
  })));
  const { $ } = await openTeam(api);

  // Unknown keys are skipped; the set's order is kept.
  assert.deepEqual(chips($), [['thumbs_up', '👍 1', 'false'], ['heart', '❤️ 2', 'true']]);
  assert.match(chip($, 'heart').getAttribute('title'), /снять/);
  assert.match(chip($, 'thumbs_up').getAttribute('title'), /поставить/);
});

test('a message without reactions shows only the button to add one', async () => {
  const { $ } = await openTeam(scripted());

  assert.deepEqual(chips($), []);
  assert.ok($('message-list').querySelector('button.reaction-add'));
  assert.equal($('message-list').querySelector('div.reaction-picker'), null);
});

test('opening and closing a picker retains focus on its own add button', async () => {
  const api = scripted(page(msg(1), msg(2)));
  const { $ } = await openTeam(api);
  const target = () => $('message-list').children[1].querySelector('button.reaction-add');
  const first = target();
  first.focus();
  await click(first);
  assert.notEqual(target(), first, 'render actually replaces the button');
  assert.equal(document.activeElement, target());
  assert.equal(target().getAttribute('aria-expanded'), 'true');
  await click(target());
  assert.equal(target().getAttribute('aria-expanded'), 'false');
  assert.equal(document.activeElement, target());
  assert.deepEqual(reactionCalls(api), []);
});

test('a focused chip survives a live update and returns to the same message when removed', async () => {
  const api = scripted(page(msg(1, {
    reactions: [{ reaction: 'heart', count: 1, me: true }], reactions_version: 1,
  }), msg(2)));
  const { $, workspace } = await openTeam(api);
  const first = chip($, 'heart');
  first.focus();
  await workspace.handleEvent(updated({ reactions_version: 2, reactions: [{ reaction: 'heart', count: 2 }] }));
  assert.notEqual(chip($, 'heart'), first);
  assert.equal(document.activeElement, chip($, 'heart'));

  await workspace.handleEvent(updated({ reactions_version: 3, reactions: [] }));
  assert.equal(chip($, 'heart'), null);
  assert.equal(document.activeElement, $('message-list').children[0].querySelector('button.reaction-add'));
  assert.deepEqual(reactionCalls(api), []);
});

test('choosing a focused option returns focus without stealing it after a later answer', async () => {
  const late = deferred();
  const api = scripted().on(reactionPath('PUT', 'heart'), () => late.promise);
  const { $ } = await openTeam(api);
  await click($('message-list').querySelector('button.reaction-add'));
  const option = $('message-list').querySelector('div.reaction-picker').querySelector('button[data-reaction="heart"]');
  option.focus();
  await click(option);
  assert.equal($('message-list').querySelector('div.reaction-picker'), null);
  assert.equal(document.activeElement, $('message-list').querySelector('button.reaction-add'));
  assert.deepEqual(reactionCalls(api), [reactionPath('PUT', 'heart')]);

  $('message-text').focus();
  late.resolve(aggregate([{ reaction: 'heart', count: 1, me: true }], 1));
  await settle();
  await settle();
  assert.equal(document.activeElement, $('message-text'));
  assert.deepEqual(chips($), [['heart', '❤️ 1', 'true']]);
  assert.deepEqual(reactionCalls(api), [reactionPath('PUT', 'heart')]);
});

test('pressing another\'s reaction puts it and shows the answer', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'fire', count: 1, me: false }], reactions_version: 1 })))
    .on(reactionPath('PUT', 'fire'), aggregate([{ reaction: 'fire', count: 2, me: true }], 2));
  const { $ } = await openTeam(api);

  await click(chip($, 'fire'));

  assert.deepEqual(reactionCalls(api), [reactionPath('PUT', 'fire')]);
  assert.deepEqual(chips($), [['fire', '🔥 2', 'true']]);
});

test('pressing the user\'s own reaction removes it', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 1, me: true }], reactions_version: 4 })))
    .on(reactionPath('DELETE', 'heart'), aggregate([], 5));
  const { $ } = await openTeam(api);

  await click(chip($, 'heart'));

  assert.deepEqual(reactionCalls(api), [reactionPath('DELETE', 'heart')]);
  assert.deepEqual(chips($), []);
});

test('the picker offers the whole set and closes after a choice', async () => {
  const api = scripted().on(reactionPath('PUT', 'party'), aggregate([{ reaction: 'party', count: 1, me: true }], 1));
  const { $ } = await openTeam(api);

  await click($('message-list').querySelector('button.reaction-add'));
  const picker = $('message-list').querySelector('div.reaction-picker');
  assert.deepEqual(picker.querySelectorAll('button').map((option) => option.textContent), ['👍', '👎', '❤️', '😂', '😮', '😢', '🔥', '🎉']);
  assert.equal($('message-list').querySelector('button.reaction-add').getAttribute('aria-expanded'), 'true');

  await click(picker.querySelector('button[data-reaction="party"]'));

  assert.deepEqual(reactionCalls(api), [reactionPath('PUT', 'party')]);
  assert.equal($('message-list').querySelector('div.reaction-picker'), null);
  assert.deepEqual(chips($), [['party', '🎉 1', 'true']]);
});

test('choosing the user\'s own reaction in the picker removes it', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'sad', count: 1, me: true }], reactions_version: 1 })))
    .on(reactionPath('DELETE', 'sad'), aggregate([], 2));
  const { $ } = await openTeam(api);

  await click($('message-list').querySelector('button.reaction-add'));
  const option = $('message-list').querySelector('div.reaction-picker').querySelector('button[data-reaction="sad"]');
  assert.equal(option.getAttribute('aria-pressed'), 'true');
  await click(option);

  assert.deepEqual(reactionCalls(api), [reactionPath('DELETE', 'sad')]);
});

test('the add button closes an open picker', async () => {
  const { $ } = await openTeam(scripted());

  await click($('message-list').querySelector('button.reaction-add'));
  await click($('message-list').querySelector('button.reaction-add'));

  assert.equal($('message-list').querySelector('div.reaction-picker'), null);
});

test('a live reaction change updates the counts and keeps the user\'s own', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 1, me: true }], reactions_version: 1 })));
  const { $, workspace } = await openTeam(api);

  await workspace.handleEvent(updated({ reactions_version: 2, reactions: [{ reaction: 'heart', count: 2 }, { reaction: 'laugh', count: 1 }] }));

  assert.deepEqual(chips($), [['heart', '❤️ 2', 'true'], ['laugh', '😂 1', 'false']]);
});

test('a live change of the user\'s other device marks the reaction as theirs', async () => {
  const { $, workspace } = await openTeam(scripted());

  await workspace.handleEvent(updated({ user_id: 'u-1', reaction: 'surprised', reactions_version: 1, reactions: [{ reaction: 'surprised', count: 1 }] }));

  assert.deepEqual(chips($), [['surprised', '😮 1', 'true']]);
});

test('an older or repeated live change is dropped', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 3 }], reactions_version: 5 })));
  const { $, workspace } = await openTeam(api);

  await workspace.handleEvent(updated({ reactions_version: 4, reactions: [{ reaction: 'heart', count: 1 }] }));
  await workspace.handleEvent(updated({ reactions_version: 5, reactions: [] }));

  assert.deepEqual(chips($), [['heart', '❤️ 3', 'false']]);
});

test('an answer overtaken by a newer live change does not undo it', async () => {
  const late = deferred();
  const api = scripted().on(reactionPath('PUT', 'heart'), () => late.promise);
  const { $, workspace } = await openTeam(api);
  await click($('message-list').querySelector('button.reaction-add'));
  await click($('message-list').querySelector('div.reaction-picker').querySelector('button[data-reaction="heart"]'));

  await workspace.handleEvent(updated({ user_id: 'u-1', reactions_version: 1, reactions: [{ reaction: 'heart', count: 1 }] }));
  await workspace.handleEvent(updated({ reactions_version: 2, reactions: [{ reaction: 'heart', count: 2 }] }));
  late.resolve(aggregate([{ reaction: 'heart', count: 1, me: true }], 1));
  await settle();
  await settle();

  assert.deepEqual(chips($), [['heart', '❤️ 2', 'true']]);
});

test('a live change for a message of a room not loaded yet is applied after its first page', async () => {
  // The first page may have been read before the change; the client rereads
  // what it loaded once the page is in.
  const late = deferred();
  const api = scripted()
    .on(HISTORY, () => late.promise)
    .on(REREAD, { messages: [msg(1, { reactions: [{ reaction: 'fire', count: 1, me: false }], reactions_version: 1 })], next_cursor: '' });
  const { $, workspace } = await openTeam(api);

  await workspace.handleEvent(updated({ reaction: 'fire', reactions_version: 1, reactions: [{ reaction: 'fire', count: 1 }] }));
  late.resolve(page(msg(1)));
  await settle();
  await settle();

  assert.deepEqual(chips($), [['fire', '🔥 1', 'false']]);
});

test('a reconnect rereads the shown messages for reactions missed meanwhile', async () => {
  const api = scripted(page(msg(1), msg(2)));
  const { $, workspace } = await openTeam(api);
  api.on(REREAD, {
    messages: [msg(1, { reactions: [{ reaction: 'thumbs_down', count: 1, me: true }], reactions_version: 1 }), msg(2)],
    next_cursor: '',
  });

  await workspace.refresh();

  assert.deepEqual(chips($, 0), [['thumbs_down', '👎 1', 'true']]);
  assert.deepEqual(chips($, 1), []);
});

test('a failed reaction is reported and changes nothing', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 1, me: false }], reactions_version: 1 })))
    .on(reactionPath('PUT', 'heart'), () => {
      throw new ApiError(0, 'network', 'offline');
    });
  const { $ } = await openTeam(api);

  await click(chip($, 'heart'));

  assert.match($('room-error').textContent, /Нет связи/);
  assert.deepEqual(chips($), [['heart', '❤️ 1', 'false']]);
});

test('a reaction answered 404 drops the room', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 1, me: false }], reactions_version: 1 })))
    .on(reactionPath('PUT', 'heart'), notFound);
  const { $ } = await openTeam(api);

  await click(chip($, 'heart'));

  assert.equal($('room').hidden, true);
  assert.match($('sidebar-error').textContent, /больше недоступна/);
});

test('a reaction answered after sign-out is not shown to the next user', async () => {
  const late = deferred();
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 1, me: false }], reactions_version: 1 })))
    .on(reactionPath('PUT', 'heart'), () => late.promise);
  const { $, workspace } = await openTeam(api);
  await click(chip($, 'heart'));

  workspace.reset();
  api.on(HISTORY, page(msg(1)));
  await workspace.refresh();
  await click($('room-list').querySelector('button'));
  late.resolve(aggregate([{ reaction: 'heart', count: 2, me: true }], 2));
  await settle();
  await settle();

  assert.deepEqual(chips($), []);
});

test('encrypted rooms offer no reactions', async () => {
  const api = scripted(page(msg(1, { reactions: [{ reaction: 'heart', count: 1 }], reactions_version: 1 })));
  const { $, workspace } = await openTeam(api, [{ ...team, encryption_mode: 'e2ee_v1' }]);

  await workspace.handleEvent(updated({ reactions_version: 2, reactions: [{ reaction: 'heart', count: 2 }] }));

  assert.equal($('message-list').querySelector('div.reactions'), null);
  assert.equal($('message-list').querySelector('button.reaction-add'), null);
  assert.deepEqual(reactionCalls(api), []);
});
