// Edits and deletion of messages (docs/chat/messages.md, ADR 0016).
//
// A message has a revision: 0 as sent, one more with every edit and the
// deletion. Copies of a message reach the client from history, from answers
// and from message.updated events in any order; the revision decides which
// content is current. A deleted message is a tombstone: it keeps its place
// and sender, but no text, files or reactions.

import { describeError } from './errors.mjs';

// revisionOf is the revision of a copy of a message; it is omitted while 0.
// A malformed one is never greater than another.
export const revisionOf = (copy) => Number(copy?.revision ?? 0);

export const isDeleted = (message) => Boolean(message?.deleted_at);

// The fields an edit or deletion changes. A copy leaves out those unset.
const CONTENT = ['text', 'attachment_ids', 'revision', 'edited_at', 'deleted_at'];

// withRevision returns message with the content of copy when copy has a
// greater revision, and null otherwise. Reactions are not part of the
// content: an edit keeps them, a deletion erases them for good.
export function withRevision(message, copy) {
  if (!(revisionOf(copy) > revisionOf(message))) return null;
  const next = { ...message };
  for (const field of CONTENT) {
    if (copy[field] === undefined) delete next[field];
    else next[field] = copy[field];
  }
  if (isDeleted(next)) delete next.reactions;
  return next;
}

// Messages of the Gateway's 409 failed_precondition for changes of messages
// (internal/chat/handler).
const REFUSALS = new Map([
  ['message is deleted', 'Сообщение уже удалено.'],
  ['edit window has closed', 'Изменить сообщение можно только в течение 48 часов после отправки.'],
  ['edits are unavailable for encrypted rooms', 'В зашифрованных комнатах сообщения нельзя изменять и удалять.'],
]);

// REFUSED words a refusal of another or unknown reason.
const REFUSED = {
  edit: 'Это сообщение нельзя изменить.',
  delete: 'Это сообщение нельзя удалить.',
  react: 'На это сообщение нельзя поставить реакцию.',
};

// describeChangeError words a refused or failed change of a message for the
// user: an edit ('edit'), a deletion ('delete') or a reaction ('react').
export function describeChangeError(err, action) {
  switch (err.code) {
    case 'conflict':
      return 'Сообщение изменили на другом устройстве, ваша правка не сохранена. Сверьте текст и сохраните ещё раз или отмените правку.';
    case 'permission_denied':
      if (action === 'edit') return 'Изменять можно только свои сообщения.';
      if (action === 'delete') return 'Удалять чужие сообщения может только владелец канала.';
      return describeError(err);
    case 'failed_precondition':
      return REFUSALS.get(err.message) ?? REFUSED[action] ?? describeError(err);
    case 'invalid_argument':
      if (action === 'edit') return 'Текст не принят: сообщение без вложений не может быть пустым, а текст — длиннее 4096 символов.';
      return describeError(err);
    default:
      return describeError(err);
  }
}
