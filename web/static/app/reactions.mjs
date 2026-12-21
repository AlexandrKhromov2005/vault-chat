// Reactions to messages (docs/chat/messages.md, ADR 0015).
//
// A message carries the aggregate of its reactions and a version that grows
// with every change. Copies of a message reach the client from history, from
// a reaction answer and from reaction.updated events in any order; the
// version decides which copy is current. Deletion erases reactions for good
// (ADR 0016): a deleted message takes none, whatever their version.

import { isDeleted } from './edits.mjs';

// REACTIONS is the fixed set in display order. The server knows only keys;
// glyphs and names are the client's.
export const REACTIONS = Object.freeze([
  { key: 'thumbs_up', glyph: '👍', label: 'Нравится' },
  { key: 'thumbs_down', glyph: '👎', label: 'Не нравится' },
  { key: 'heart', glyph: '❤️', label: 'Сердце' },
  { key: 'laugh', glyph: '😂', label: 'Смешно' },
  { key: 'surprised', glyph: '😮', label: 'Удивительно' },
  { key: 'sad', glyph: '😢', label: 'Грустно' },
  { key: 'fire', glyph: '🔥', label: 'Огонь' },
  { key: 'party', glyph: '🎉', label: 'Праздник' },
].map(Object.freeze));

const ORDER = new Map(REACTIONS.map((reaction, index) => [reaction.key, index]));

export const reactionInfo = (key) => REACTIONS[ORDER.get(key)];

const versionOf = (copy) => Number(copy?.reactions_version ?? 0);

// shownReactions returns a message's reactions to show: known keys with a
// positive count in the order of the set. Keys added by a newer server are
// skipped.
export function shownReactions(message) {
  return (message.reactions ?? [])
    .filter((r) => ORDER.has(r.reaction) && r.count > 0)
    .sort((a, b) => ORDER.get(a.reaction) - ORDER.get(b.reaction))
    .map((r) => ({ reaction: r.reaction, count: r.count, me: Boolean(r.me) }));
}

const sameReactions = (a, b) => JSON.stringify(shownReactions(a)) === JSON.stringify(shownReactions(b));

// withAggregate returns message with the aggregate read from the server: a
// reaction answer or a history copy. Both carry the user's own reactions, so
// one of the same version still corrects them. It returns null when the
// message already has a newer aggregate or the same one.
export function withAggregate(message, aggregate) {
  if (isDeleted(message)) return null;
  const version = versionOf(aggregate);
  if (version < versionOf(message)) return null;
  const next = { ...message, reactions: aggregate.reactions ?? [], reactions_version: version };
  if (version === versionOf(message) && sameReactions(message, next)) return null;
  return next;
}

// keepNewerReactions returns the copy of a message read from history, with
// the reactions of the loaded copy when those are newer: a page read before
// a live change must not undo it. A deleted copy keeps none.
export function keepNewerReactions(loaded, read) {
  if (!loaded || isDeleted(read) || versionOf(loaded) <= versionOf(read)) return read;
  return { ...read, reactions: loaded.reactions, reactions_version: loaded.reactions_version };
}

// withEvent returns message with a reaction.updated event applied for user
// me, or null when the event is not newer. One event goes to every member,
// so it has no `me`: the user's own reactions are kept, except the one the
// user changed on another device, and any whose count is gone. A reaction
// committed before a deletion may be announced after it; it is dropped.
export function withEvent(message, event, me) {
  if (isDeleted(message) || !(versionOf(event) > versionOf(message))) return null;
  const mine = new Set((message.reactions ?? []).filter((r) => r.me).map((r) => r.reaction));
  if (event.user_id === me) {
    if (event.reacted) mine.add(event.reaction);
    else mine.delete(event.reaction);
  }
  return {
    ...message,
    reactions: (event.reactions ?? []).map((r) => ({ reaction: r.reaction, count: r.count, me: mine.has(r.reaction) })),
    reactions_version: versionOf(event),
  };
}
