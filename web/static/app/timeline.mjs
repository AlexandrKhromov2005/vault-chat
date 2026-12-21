// The loaded messages of one room.
//
// Messages are numbered per room 1, 2, 3, ... without gaps (see
// docs/chat/messages.md). The timeline holds a contiguous block of them,
// ending at `newest`, and classifies every incoming message against it, so
// that live events, sends and catch-up pages can all go through apply().
//
// Reactions, edits and deletion change a loaded message without a new
// sequence. Reactions have their own version and the content a revision, and
// a copy of a message never replaces either with an older one (reactions.mjs,
// edits.mjs).

import { withRevision } from './edits.mjs';
import { keepNewerReactions, withAggregate } from './reactions.mjs';

// The server snapshot covers every reply through last_reply_sequence.
// A later edit may contain an older snapshot, and vice versa.
function aggregate(message, copy) {
  if (!(copy.reply_count > (message.reply_count ?? 0))) return null;
  const { reply_count, last_reply_sequence, last_reply_at } = copy;
  return { ...message, reply_count, last_reply_sequence, last_reply_at };
}

export function replyCounts(messages) {
  const roots = new Map(messages.filter(m => !m.thread_root_id).map(m => [m.message_id, m]));
  const counts = new Map();
  const seen = new Set();
  for (const m of messages) {
    const id = m.thread_root_id;
    if (!id || seen.has(m.message_id)) continue;
    seen.add(m.message_id);
    const root = roots.get(id);
    if (m.sequence > (root?.last_reply_sequence ?? 0)) {
      counts.set(id, (counts.get(id) ?? root?.reply_count ?? 0) + 1);
    }
  }
  return counts;
}

// newer returns the loaded message brought up to date by another copy of
// it, or null when that copy has nothing newer: the content goes by revision,
// the reactions by their version, and a deleted message has none.
function newer(loaded, copy) {
  const edited = withRevision(loaded, copy);
  const changed = withAggregate(edited ?? loaded, copy) ?? edited;
  return aggregate(changed ?? loaded, copy) ?? changed;
}

// keepNewer returns the copy of a message read from history, with the
// content and reactions of the loaded copy where those are newer: a page
// read before a live change must not undo it.
function keepNewer(loaded, read) {
  if (!loaded) return read;
  const current = keepNewerReactions(loaded, withRevision(read, loaded) ?? read);
  return aggregate(current, loaded) ?? current;
}

export class Timeline {
  #bySequence = new Map();
  // Sparse thread pages must never move either room history cursor.
  #extra = new Map();

  rememberThread(roomId, rootId, page) {
    const { root, messages, next_cursor: cursor } = page;
    if (root?.message_id !== rootId || root.thread_root_id || !Array.isArray(messages) ||
        messages.length > 50 || messages.some(m => m.thread_root_id !== rootId || m.sequence <= root.sequence) ||
        (typeof cursor !== 'string' || (cursor && !/^[1-9][0-9]{0,18}$/.test(cursor)))) throw new Error('Invalid thread');
    const ids = new Set();
    const positions = new Set();
    for (const m of [root, ...messages]) {
      const known = this.#bySequence.get(m.sequence) ?? this.#extra.get(m.sequence);
      if (m.room_id !== roomId || typeof m.message_id !== 'string' || !m.message_id ||
          !Number.isSafeInteger(m.sequence) || m.sequence < 1 || ids.has(m.message_id) || positions.has(m.sequence) ||
          (known && (known.message_id !== m.message_id || known.thread_root_id !== m.thread_root_id))) {
        throw new Error('Invalid thread message');
      }
      ids.add(m.message_id);
      positions.add(m.sequence);
    }
    for (const m of [root, ...messages]) {
      if (this.#bySequence.has(m.sequence)) this.merge(m);
      else this.#extra.set(m.sequence, keepNewer(this.#extra.get(m.sequence), m));
    }
  }

  forgetThread() {
    this.#extra.clear();
  }

  get known() {
    return [...this.#extra.values(), ...this.#bySequence.values()].sort((a, b) => a.sequence - b.sequence);
  }

  thread(id) {
    return this.known.filter(m => m.message_id === id || m.thread_root_id === id);
  }

  #newest = 0;
  #loaded = false;
  // olderCursor is the history cursor of the next older page; empty when
  // the first message of the room is loaded.
  olderCursor = '';

  // loaded reports whether the latest page has been read.
  get loaded() {
    return this.#loaded;
  }

  // newest is the highest sequence up to which the block is complete; it is
  // the `after` position for catch-up.
  get newest() {
    return this.#newest;
  }

  // oldest is the lowest loaded sequence, 0 while none is loaded.
  get oldest() {
    return this.#bySequence.size ? Math.min(...this.#bySequence.keys()) : 0;
  }

  // messages are the loaded messages, oldest first.
  get messages() {
    return [...this.#bySequence.values()].sort((a, b) => a.sequence - b.sequence);
  }

  // setLatest replaces the timeline with the newest history page.
  setLatest(page) {
    const previous = this.#bySequence;
    this.#bySequence = new Map();
    this.#newest = 0;
    this.#addPage(page, previous);
    this.#newest = Math.max(0, ...page.messages.map((m) => m.sequence));
    this.#loaded = true;
  }

  // addOlder adds the next older history page.
  addOlder(page) {
    this.#addPage(page, this.#bySequence);
  }

  // apply adds a message that arrived after the latest page was read: from a
  // send, a live event or a catch-up page. It returns
  //   'appended'  the message directly follows the newest one;
  //   'updated'   the message is loaded, and this copy has a newer revision
  //               or newer reactions;
  //   'duplicate' the message is already loaded as it is;
  //   'gap'       messages before it are missing; it is not added, and the
  //               caller should catch up after `newest`, which returns it too;
  //   'stale'     it is older than the loaded block and not shown.
  apply(message) {
    const { sequence } = message;
    const loaded = this.#bySequence.get(sequence);
    if (loaded) {
      const next = newer(loaded, message);
      if (!next) return 'duplicate';
      (this.#bySequence.has(sequence) ? this.#bySequence : this.#extra).set(sequence, next);
      return 'updated';
    }
    if (!this.#loaded || sequence > this.#newest + 1) return 'gap';
    if (sequence <= this.#newest) return 'stale';
    this.#bySequence.set(sequence, keepNewer(this.#extra.get(sequence), message));
    this.#extra.delete(sequence);
    this.#newest = sequence;
    return 'appended';
  }

  // merge brings a loaded message up to date with another copy of it, such
  // as an answer to an edit or a message.updated event, and reports whether
  // it changed. A copy of a message that is not loaded is dropped: loading
  // it reads its current state.
  merge(copy) {
    const source = this.#bySequence.has(copy?.sequence) ? this.#bySequence : this.#extra;
    const loaded = source.get(copy?.sequence);
    if (!loaded || loaded.message_id !== copy.message_id) return false;
    const next = newer(loaded, copy);
    if (!next) return false;
    source.set(copy.sequence, next);
    return true;
  }

  // update replaces the loaded message messageId with change(message) when
  // that returns one, and reports whether it did.
  update(messageId, change) {
    for (const source of [this.#bySequence, this.#extra]) {
      for (const [sequence, message] of source) {
        if (message.message_id !== messageId) continue;
        const next = change(message);
        if (!next) return false;
        source.set(sequence, next);
        return true;
      }
    }
    return false;
  }

  #addPage(page, previous) {
    for (const message of page.messages) {
      this.#bySequence.set(message.sequence, keepNewer(previous.get(message.sequence) ?? this.#extra.get(message.sequence), message));
      this.#extra.delete(message.sequence);
    }
    this.olderCursor = page.next_cursor ?? '';
  }
}
