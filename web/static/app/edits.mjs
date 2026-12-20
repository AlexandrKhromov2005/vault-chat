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

// Messages of the Gateway's 409 failed_precondition for edits
// (internal/chat/handler); any other is worded generally.
const REFUSALS = new Map([
  ['message is deleted', 'Сообщение уже удалено.'],
  ['edit window has closed', 'Изменить сообщение можно только в течение 48 часов после отправки.'],
  ['edits are unavailable for encrypted rooms', 'В зашифрованных комнатах сообщения нельзя изменять и удалять.'],
]);

// describeChangeError words a refused or failed edit ('edit') or deletion
// ('delete') for the user.
export function describeChangeError(err, action) {
  const edit = action === 'edit';
  switch (err.code) {
    case 'conflict':
      return 'Сообщение изменили на другом устройстве, ваша правка не сохранена. Сверьте текст и сохраните ещё раз или отмените правку.';
    case 'permission_denied':
      return edit ? 'Изменять можно только свои сообщения.' : 'Удалять чужие сообщения может только владелец канала.';
    case 'failed_precondition':
      return REFUSALS.get(err.message) ?? (edit ? 'Это сообщение нельзя изменить.' : 'Это сообщение нельзя удалить.');
    case 'invalid_argument':
      if (edit) return 'Текст не принят: сообщение без вложений не может быть пустым, а текст — длиннее 4096 символов.';
      return describeError(err);
    default:
      return describeError(err);
  }
}
