import { test } from 'node:test';
import assert from 'node:assert/strict';

import { REACTIONS, keepNewerReactions, shownReactions, withAggregate, withEvent } from '../static/app/reactions.mjs';

const ME = 'u-1';
const message = (reactions, version) => ({ message_id: 'm-1', sequence: 1, text: 'hi', reactions, reactions_version: version });
const event = (fields) => ({
  type: 'reaction.updated', room_id: 'r-1', message_id: 'm-1', user_id: 'u-2', reaction: 'heart', reacted: true, ...fields,
});

test('the set is the eight keys of ADR 0015 in their display order', () => {
  assert.deepEqual(REACTIONS.map((r) => r.key), ['thumbs_up', 'thumbs_down', 'heart', 'laugh', 'surprised', 'sad', 'fire', 'party']);
  for (const r of REACTIONS) {
    assert.ok(r.glyph, r.key);
    assert.ok(r.label, r.key);
  }
});

test('only known reactions with a positive count are shown, in the order of the set', () => {
  const shown = shownReactions(message([
    { reaction: 'party', count: 1 },
    { reaction: 'rocket', count: 4 }, // a future key this client does not know
    { reaction: 'heart', count: 0 },
    { reaction: 'thumbs_up', count: 2, me: true },
    { reaction: '__proto__', count: 1 },
  ], 3));

  assert.deepEqual(shown, [{ reaction: 'thumbs_up', count: 2, me: true }, { reaction: 'party', count: 1, me: false }]);
});

test('a message without reactions shows none', () => {
  assert.deepEqual(shownReactions({ message_id: 'm-1' }), []);
});

test('an aggregate read from the server replaces an older one, own reactions included', () => {
  const loaded = message([{ reaction: 'heart', count: 1, me: true }], 4);

  const next = withAggregate(loaded, { message_id: 'm-1', reactions: [{ reaction: 'heart', count: 2 }], reactions_version: 6 });

  assert.deepEqual(next.reactions, [{ reaction: 'heart', count: 2 }]);
  assert.equal(next.reactions_version, 6);
  assert.equal(next.text, 'hi');
  assert.equal(loaded.reactions_version, 4, 'the loaded message is not changed in place');
});

test('an older aggregate is dropped', () => {
  const loaded = message([{ reaction: 'heart', count: 2 }], 6);

  assert.equal(withAggregate(loaded, { reactions: [{ reaction: 'heart', count: 1, me: true }], reactions_version: 5 }), null);
});

test('an aggregate of the same version corrects a stale own reaction but an identical one changes nothing', () => {
  // A lost event of another of the user's devices leaves `me` wrong at the
  // same version; only a server read carries the user's own reactions.
  const stale = message([{ reaction: 'fire', count: 1, me: false }], 7);
  const read = { reactions: [{ reaction: 'fire', count: 1, me: true }], reactions_version: 7 };

  assert.deepEqual(withAggregate(stale, read).reactions, [{ reaction: 'fire', count: 1, me: true }]);
  assert.equal(withAggregate(message([{ reaction: 'fire', count: 1, me: true }], 7), read), null);
});

test('a message that lost all its reactions reads as an empty aggregate', () => {
  const loaded = message([{ reaction: 'sad', count: 1, me: true }], 1);

  // History omits empty reactions; the version stays.
  const next = withAggregate(loaded, { message_id: 'm-1', reactions_version: 2 });

  assert.deepEqual(next.reactions, []);
  assert.equal(next.reactions_version, 2);
});

test('a history copy never brings back reactions older than the loaded ones', () => {
  const loaded = message([{ reaction: 'heart', count: 3 }], 9);
  const read = { ...message([{ reaction: 'heart', count: 1 }], 8), text: 'hi' };

  assert.deepEqual(keepNewerReactions(loaded, read), loaded);
  const newer = { ...message([], 10) };
  assert.equal(keepNewerReactions(loaded, newer), newer);
  assert.equal(keepNewerReactions(undefined, read), read);
});

test('an event of another user keeps the user\'s own reactions', () => {
  const loaded = message([{ reaction: 'heart', count: 1, me: true }, { reaction: 'fire', count: 1, me: false }], 2);

  const next = withEvent(loaded, event({ reactions_version: 3, reactions: [{ reaction: 'heart', count: 2 }, { reaction: 'fire', count: 1 }] }), ME);

  assert.deepEqual(next.reactions, [{ reaction: 'heart', count: 2, me: true }, { reaction: 'fire', count: 1, me: false }]);
  assert.equal(next.reactions_version, 3);
});

test('an event of the user\'s other device sets or clears that reaction', () => {
  const loaded = message([{ reaction: 'heart', count: 1, me: false }], 2);

  const put = withEvent(loaded, event({ user_id: ME, reactions_version: 3, reactions: [{ reaction: 'heart', count: 2 }] }), ME);
  assert.deepEqual(put.reactions, [{ reaction: 'heart', count: 2, me: true }]);

  const removed = withEvent(put, event({ user_id: ME, reacted: false, reactions_version: 4, reactions: [{ reaction: 'heart', count: 1 }] }), ME);
  assert.deepEqual(removed.reactions, [{ reaction: 'heart', count: 1, me: false }]);
});

test('a reaction that nobody has any more is not the user\'s', () => {
  const loaded = message([{ reaction: 'party', count: 1, me: true }], 5);

  // Another device of the user removed it; the event says the count is gone.
  const next = withEvent(loaded, event({ user_id: 'u-3', reaction: 'fire', reactions_version: 7, reactions: [{ reaction: 'fire', count: 1 }] }), ME);

  assert.deepEqual(next.reactions, [{ reaction: 'fire', count: 1, me: false }]);
});

test('an older or repeated event is dropped', () => {
  const loaded = message([{ reaction: 'heart', count: 2 }], 5);

  assert.equal(withEvent(loaded, event({ reactions_version: 5, reactions: [] }), ME), null);
  assert.equal(withEvent(loaded, event({ reactions_version: 4, reactions: [] }), ME), null);
  assert.equal(withEvent(loaded, event({ reactions: [] }), ME), null);
});

test('a message never reacted to takes the first event', () => {
  const next = withEvent({ message_id: 'm-1', sequence: 1 }, event({ reactions_version: 1, reactions: [{ reaction: 'heart', count: 1 }] }), ME);

  assert.deepEqual(next.reactions, [{ reaction: 'heart', count: 1, me: false }]);
});

test('a deleted message takes no reactions from events, answers or reads', () => {
  // Deletion erases reactions for good; a reaction committed before it may
  // be announced after it (ADR 0016).
  const tombstone = { message_id: 'm-1', sequence: 1, text: '', revision: 1, deleted_at: '2026-10-18T13:00:00Z' };

  assert.equal(withEvent(tombstone, event({ reactions_version: 3, reactions: [{ reaction: 'heart', count: 1 }] }), ME), null);
  assert.equal(withAggregate(tombstone, { reactions: [{ reaction: 'heart', count: 1, me: true }], reactions_version: 3 }), null);
  assert.equal(keepNewerReactions(message([{ reaction: 'heart', count: 1 }], 3), tombstone), tombstone);
});
