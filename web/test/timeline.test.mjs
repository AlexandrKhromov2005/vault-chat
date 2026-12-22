import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Timeline } from '../static/app/timeline.mjs';

function msg(sequence) {
  return { message_id: `m-${sequence}`, room_id: 'r-1', sequence, text: `#${sequence}` };
}

// page builds a history page: newest first, as the Gateway returns it.
function latestPage(from, to, nextCursor = '') {
  const messages = [];
  for (let s = to; s >= from; s--) messages.push(msg(s));
  return { messages, next_cursor: nextCursor };
}

const sequences = (timeline) => timeline.messages.map((m) => m.sequence);

test('a new timeline is empty and not loaded', () => {
  const timeline = new Timeline();

  assert.equal(timeline.loaded, false);
  assert.equal(timeline.newest, 0);
  assert.deepEqual(timeline.messages, []);
});

test('the latest page is shown oldest first', () => {
  const timeline = new Timeline();

  timeline.setLatest(latestPage(41, 90, '41'));

  assert.equal(timeline.loaded, true);
  assert.equal(timeline.newest, 90);
  assert.equal(timeline.olderCursor, '41');
  assert.deepEqual(sequences(timeline).slice(0, 2), [41, 42]);
  assert.equal(timeline.messages.at(-1).sequence, 90);
});

test('an empty room has nothing older', () => {
  const timeline = new Timeline();

  timeline.setLatest({ messages: [], next_cursor: '' });

  assert.equal(timeline.loaded, true);
  assert.equal(timeline.newest, 0);
  assert.equal(timeline.olderCursor, '');
});

test('older pages extend the history downwards', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(3, 4, '3'));

  timeline.addOlder(latestPage(1, 2, ''));

  assert.deepEqual(sequences(timeline), [1, 2, 3, 4]);
  assert.equal(timeline.olderCursor, '');
  assert.equal(timeline.newest, 4);
});

test('apply appends the next message', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 2));

  assert.equal(timeline.apply(msg(3)), 'appended');

  assert.deepEqual(sequences(timeline), [1, 2, 3]);
  assert.equal(timeline.newest, 3);
});

test('apply recognizes duplicates', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 2));

  assert.equal(timeline.apply(msg(2)), 'duplicate');
  assert.equal(timeline.apply(msg(3)), 'appended');
  assert.equal(timeline.apply(msg(3)), 'duplicate');

  assert.deepEqual(sequences(timeline), [1, 2, 3]);
});

test('apply reports a gap without accepting the message', () => {
  // A lost event leaves a hole; the caller fills it with catch-up after
  // newest, which also brings this message again.
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 2));

  assert.equal(timeline.apply(msg(5)), 'gap');

  assert.deepEqual(sequences(timeline), [1, 2]);
  assert.equal(timeline.newest, 2);
});

test('a message older than the loaded window is stale', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(41, 90, '41'));

  assert.equal(timeline.apply(msg(10)), 'stale');

  assert.equal(timeline.messages.length, 50);
});

test('an unloaded timeline treats every message as a gap', () => {
  // The room has not been opened: only catch-up after 0 is complete.
  const timeline = new Timeline();

  assert.equal(timeline.apply(msg(1)), 'gap');
  assert.deepEqual(timeline.messages, []);
});

test('catch-up after the newest message fills a gap', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 2));
  timeline.apply(msg(5));

  // Catch-up pages are oldest first.
  const results = [msg(3), msg(4), msg(5)].map((m) => timeline.apply(m));

  assert.deepEqual(results, ['appended', 'appended', 'appended']);
  assert.deepEqual(sequences(timeline), [1, 2, 3, 4, 5]);
});

test('messages are returned as a copy', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 1));

  timeline.messages.pop();

  assert.equal(timeline.messages.length, 1);
});

const reacted = (sequence, version, count = 1) => ({ ...msg(sequence), reactions: [{ reaction: 'heart', count, me: false }], reactions_version: version });

test('oldest is the first loaded sequence', () => {
  const timeline = new Timeline();
  assert.equal(timeline.oldest, 0);

  timeline.setLatest(latestPage(41, 90, '41'));
  assert.equal(timeline.oldest, 41);

  timeline.addOlder(latestPage(1, 40));
  assert.equal(timeline.oldest, 1);
});

test('a copy with newer reactions updates a loaded message', () => {
  // Reactions change without a new sequence; rereading the loaded block
  // after a reconnect is how a client learns of missed changes.
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 2));

  assert.equal(timeline.apply(reacted(2, 1)), 'updated');
  assert.equal(timeline.apply(reacted(2, 1)), 'duplicate');
  assert.equal(timeline.apply(msg(2)), 'duplicate');

  assert.deepEqual(timeline.messages[1].reactions, [{ reaction: 'heart', count: 1, me: false }]);
  assert.equal(timeline.newest, 2);
});

test('a page read before a newer reaction keeps the newer reaction', () => {
  // A live event applied while a page was in flight must not be undone by
  // the older copy in that page.
  const timeline = new Timeline();
  timeline.setLatest({ messages: [reacted(2, 1), msg(1)], next_cursor: '' });
  timeline.update('m-2', (m) => ({ ...m, reactions: [{ reaction: 'heart', count: 2, me: true }], reactions_version: 2 }));

  timeline.setLatest({ messages: [reacted(2, 1), msg(1)], next_cursor: '' });

  assert.equal(timeline.messages[1].reactions_version, 2);
  assert.equal(timeline.messages[1].reactions[0].count, 2);
});

test('update changes one loaded message when the change returns one', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(1, 2));

  assert.equal(timeline.update('m-1', (m) => ({ ...m, reactions_version: 1 })), true);
  assert.equal(timeline.update('m-2', () => null), false);
  assert.equal(timeline.update('m-9', () => assert.fail('not loaded')), false);

  assert.equal(timeline.messages[0].reactions_version, 1);
  assert.equal(timeline.messages[1].reactions_version, undefined);
});

// Edits and deletion change a loaded message without a new sequence; its
// revision decides which content is current (ADR 0016).
const edited = (sequence, revision, text) => ({ ...msg(sequence), text, revision, edited_at: '2026-10-18T12:30:00Z' });
const deleted = (sequence, revision) => ({ ...msg(sequence), text: '', revision, deleted_at: '2026-10-18T13:00:00Z' });

test('a copy with a greater revision replaces the content of a loaded message and keeps its reactions', () => {
  const timeline = new Timeline();
  timeline.setLatest({ messages: [reacted(2, 3), msg(1)], next_cursor: '' });

  assert.equal(timeline.apply(edited(2, 1, 'поправлено')), 'updated');

  const second = timeline.messages[1];
  assert.equal(second.text, 'поправлено');
  assert.equal(second.revision, 1);
  assert.equal(second.edited_at, '2026-10-18T12:30:00Z');
  assert.deepEqual(second.reactions, [{ reaction: 'heart', count: 1, me: false }]);
  assert.equal(second.reactions_version, 3);
  assert.equal(timeline.newest, 2);
});

test('a copy with the same or a smaller revision does not undo an edit', () => {
  const timeline = new Timeline();
  timeline.setLatest({ messages: [edited(1, 2, 'последняя')], next_cursor: '' });

  assert.equal(timeline.apply(edited(1, 2, 'та же ревизия')), 'duplicate');
  assert.equal(timeline.apply(edited(1, 1, 'старая')), 'duplicate');
  assert.equal(timeline.apply(msg(1)), 'duplicate');
  assert.equal(timeline.apply({ ...edited(1, 'x', 'неверная ревизия') }), 'duplicate');

  assert.equal(timeline.messages[0].text, 'последняя');
});

test('a page read before a newer edit or deletion keeps it', () => {
  // A live change applied while a page was in flight must not be undone by
  // the older copy in that page.
  const timeline = new Timeline();
  timeline.setLatest({ messages: [msg(3), msg(2)], next_cursor: '2' });
  timeline.apply(edited(3, 2, 'живая правка'));
  timeline.apply(deleted(2, 1));

  timeline.setLatest({ messages: [edited(3, 1, 'старая правка'), msg(2)], next_cursor: '2' });
  timeline.addOlder({ messages: [msg(2), msg(1)], next_cursor: '' });

  assert.deepEqual(timeline.messages.map((m) => [m.sequence, m.text, m.revision ?? 0, Boolean(m.deleted_at)]), [
    [1, '#1', 0, false],
    [2, '', 1, true],
    [3, 'живая правка', 2, false],
  ]);
});

test('a deleted message keeps no reactions, whatever copy comes later', () => {
  const timeline = new Timeline();
  timeline.setLatest({ messages: [reacted(1, 2)], next_cursor: '' });

  assert.equal(timeline.apply(deleted(1, 1)), 'updated');
  assert.equal(timeline.messages[0].text, '');
  assert.deepEqual(timeline.messages[0].reactions ?? [], []);

  // A page read before the deletion carries reactions of a newer version
  // than the tombstone knows of.
  assert.equal(timeline.apply(reacted(1, 5)), 'duplicate');
  timeline.setLatest({ messages: [reacted(1, 5)], next_cursor: '' });

  assert.equal(timeline.messages[0].deleted_at, '2026-10-18T13:00:00Z');
  assert.deepEqual(timeline.messages[0].reactions ?? [], []);
});

test('sparse replies never change catch-up, ambiguous pages are rejected atomically', () => {
  const timeline = new Timeline();
  timeline.setLatest(latestPage(8, 10, '8'));
  const root = msg(1);
  const reply = { ...msg(3), thread_root_id: root.message_id };
  for (const invalid of [{ ...reply, sequence: 4 }, { ...reply, message_id: 'other' },
    { ...reply, room_id: 'foreign' }, { ...reply, thread_root_id: 'other' }]) {
    assert.throws(() => timeline.rememberThread('r-1', 'm-1', { root, messages: [invalid, reply], next_cursor: '' }));
    assert.deepEqual(timeline.known, timeline.messages);
  }
  timeline.rememberThread('r-1', 'm-1', { root, messages: [reply], next_cursor: '' });
  assert.equal(timeline.newest, 10);
  assert.equal(timeline.oldest, 8);
  assert.equal(timeline.olderCursor, '8');
  assert.equal(timeline.merge({ ...reply, revision: 1, text: 'edited' }), true);
  timeline.addOlder(latestPage(1, 7));
  assert.equal(timeline.known.length, 10);
  assert.equal(timeline.messages[2].text, 'edited');
});
