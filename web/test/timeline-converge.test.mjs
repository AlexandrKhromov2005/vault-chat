// Whatever order the copies of one message arrive in (history pages,
// catch-up, answers, message.updated and reaction.updated), the loaded
// message ends equal to the newest server state. The orders are drawn from a
// seeded generator, so every run checks the same ones.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { withEvent } from '../static/app/reactions.mjs';
import { Timeline } from '../static/app/timeline.mjs';

const SEEDS = 3000;

// random is a linear congruential generator: deterministic per seed.
function random(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 2 ** 32;
  };
}

// history returns the server states of message 1 after each of a few edits,
// reaction changes and possibly its deletion, and the copies of it that the
// client receives for them.
function history(next) {
  const state = { message_id: 'm-1', room_id: 'r-1', sender_id: 'u-2', text: 't0', sequence: 1, created_at: 'c' };
  const snapshot = () => structuredClone(state);
  // An event of an edit or deletion carries no reactions (ADR 0016).
  const event = () => {
    const copy = snapshot();
    delete copy.reactions;
    delete copy.reactions_version;
    return copy;
  };
  const states = [snapshot()];
  const deliveries = [];
  const count = 3 + Math.floor(next() * 8);
  for (let i = 0; i < count && !state.deleted_at; i++) {
    const kind = next();
    if (kind < 0.4) {
      state.revision = (state.revision ?? 0) + 1;
      state.text = `t${state.revision}`;
      state.edited_at = `e${state.revision}`;
      deliveries.push({ kind: 'updated', copy: event() });
    } else if (kind < 0.85) {
      state.reactions_version = (state.reactions_version ?? 0) + 1;
      const people = Math.floor(next() * 3);
      state.reactions = people ? [{ reaction: 'heart', count: people, me: false }] : [];
      deliveries.push({
        kind: 'reaction',
        event: {
          message_id: 'm-1', user_id: 'u-3', reaction: 'heart', reacted: people > 0,
          reactions: state.reactions, reactions_version: state.reactions_version,
        },
      });
    } else {
      // Deleting a message with reactions removes them in a new version.
      if (state.reactions?.length) state.reactions_version += 1;
      state.reactions = [];
      state.revision = (state.revision ?? 0) + 1;
      state.text = '';
      state.deleted_at = 'd';
      deliveries.push({ kind: 'updated', copy: event() });
    }
    states.push(snapshot());
  }
  // Pages read at any moment: history, catch-up, resynchronization, answers.
  for (const copy of states) {
    if (next() < 0.5) deliveries.push({ kind: next() < 0.5 ? 'page' : 'apply', copy: structuredClone(copy) });
  }
  return { states, deliveries };
}

// shown is what the client keeps of a message; a deleted one keeps no
// reactions at all.
const shown = (message) => ({
  text: message.text,
  revision: message.revision ?? 0,
  deleted: Boolean(message.deleted_at),
  reactions: (message.reactions ?? []).filter((r) => r.count > 0).map((r) => `${r.reaction}:${r.count}`),
});

test('copies of a message converge to its newest state in any order', () => {
  for (let seed = 1; seed <= SEEDS; seed++) {
    const next = random(seed);
    const { states, deliveries } = history(next);
    const timeline = new Timeline();
    timeline.setLatest({ messages: [structuredClone(states[0])], next_cursor: '' });
    for (let i = deliveries.length - 1; i > 0; i--) {
      const j = Math.floor(next() * (i + 1));
      [deliveries[i], deliveries[j]] = [deliveries[j], deliveries[i]];
    }
    for (const delivery of deliveries) {
      if (delivery.kind === 'updated') timeline.merge(delivery.copy);
      else if (delivery.kind === 'apply') timeline.apply(delivery.copy);
      else if (delivery.kind === 'page') timeline.setLatest({ messages: [delivery.copy], next_cursor: '' });
      else timeline.update('m-1', (message) => withEvent(message, delivery.event, 'u-1'));
    }
    // Every change was announced, so the newest state is known.
    assert.deepEqual(shown(timeline.messages[0]), shown(states.at(-1)), `seed ${seed}: ${JSON.stringify(deliveries)}`);
  }
});
