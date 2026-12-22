// Rooms, members and messages through the Gateway's Chat API.

const PAGE_LIMIT = 100;
const HISTORY_LIMIT = 50;
const SEARCH_LIMIT = 20;

const room = (roomId) => `/api/v1/rooms/${encodeURIComponent(roomId)}`;

// pagePath appends query parameters, leaving out empty ones: the Gateway
// rejects an empty cursor.
function pagePath(path, params) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== '' && value !== undefined) query.set(key, String(value));
  }
  return `${path}?${query}`;
}

// listAllRooms returns all of the caller's rooms, most recently active first.
export async function listAllRooms(api) {
  const rooms = [];
  let cursor = '';
  do {
    const page = await api.call('GET', pagePath('/api/v1/rooms', { limit: PAGE_LIMIT, cursor }));
    rooms.push(...page.rooms);
    cursor = page.next_cursor;
  } while (cursor);
  return rooms;
}

// listAllMembers returns the members of a room, ordered by user ID.
export async function listAllMembers(api, roomId) {
  const members = [];
  let cursor = '';
  do {
    const page = await api.call('GET', pagePath(`${room(roomId)}/members`, { limit: PAGE_LIMIT, cursor }));
    members.push(...page.members);
    cursor = page.next_cursor;
  } while (cursor);
  return members;
}

// readPresencePage reads one page of the room's member presence, ordered like
// the member list. The caller bounds polling and pages (docs/presence.md).
export function readPresencePage(api, roomId, cursor = '') {
  return api.call('GET', pagePath(`${room(roomId)}/presence`, { limit: PAGE_LIMIT, cursor }));
}

// loadLatest reads the newest history page into timeline.
export async function loadLatest(api, roomId, timeline) {
  timeline.setLatest(await api.call('GET', pagePath(`${room(roomId)}/messages`, { limit: HISTORY_LIMIT })));
}

// loadOlder reads the next older history page into timeline.
export async function loadOlder(api, roomId, timeline) {
  const cursor = timeline.olderCursor;
  if (!cursor) return;
  timeline.addOlder(await api.call('GET', pagePath(`${room(roomId)}/messages`, { limit: HISTORY_LIMIT, cursor })));
}

// searchMessages finds matching text in a plain room, newest first. The
// empty cursor is explicit so callers always send the full search request.
export function searchMessages(api, roomId, { query, mode, cursor = '' }) {
  return api.call('POST', `${room(roomId)}/messages/search`, {
    body: { query, mode, cursor, limit: SEARCH_LIMIT },
  });
}

// fetchContext reads the history page that starts at sequence.
export function fetchContext(api, roomId, sequence) {
  return api.call('GET', pagePath(`${room(roomId)}/messages`, { limit: HISTORY_LIMIT, after: sequence - 1 }));
}

// applyContext replaces timeline with the contiguous block starting at
// sequence. Older history remains reachable just before the target.
export function applyContext(timeline, sequence, page) {
  timeline.setLatest(page);
  timeline.olderCursor = sequence > 1 ? String(sequence) : '';
}

// loadContext reads and applies the history page that starts at sequence.
export async function loadContext(api, roomId, sequence, timeline) {
  const page = await fetchContext(api, roomId, sequence);
  applyContext(timeline, sequence, page);
  return page;
}

// catchUp fetches every message after the timeline's newest one and returns
// how many were appended.
export async function catchUp(api, roomId, timeline) {
  let appended = 0;
  let after = String(timeline.newest);
  do {
    const page = await api.call('GET', pagePath(`${room(roomId)}/messages`, { limit: PAGE_LIMIT, after }));
    // An unloaded timeline only completes itself through catch-up from 0.
    if (!timeline.loaded) timeline.setLatest({ messages: [], next_cursor: '' });
    for (const message of page.messages) {
      if (timeline.apply(message) === 'appended') appended++;
    }
    after = page.next_cursor;
  } while (after);
  return appended;
}

// resync rereads the loaded block of a timeline and catches up after it,
// and returns how many messages it appended or changed. Catch-up alone
// cannot bring reaction changes, edits or deletions to loaded messages:
// they have no sequence (docs/chat/realtime.md). An empty or unloaded
// timeline is caught up from the start of the room.
export async function resync(api, roomId, timeline) {
  const oldest = timeline.loaded ? timeline.oldest : 0;
  if (!oldest) return catchUp(api, roomId, timeline);
  let changed = 0;
  let after = String(oldest - 1);
  do {
    const page = await api.call('GET', pagePath(`${room(roomId)}/messages`, { limit: PAGE_LIMIT, after }));
    for (const message of page.messages) {
      const result = timeline.apply(message);
      if (result === 'appended' || result === 'updated') changed++;
    }
    after = page.next_cursor;
  } while (after);
  return changed;
}

// setReaction puts (reacted) or removes one of the caller's reactions to a
// message. Both are idempotent and answer the message's aggregate.
export const setReaction = (api, roomId, messageId, reaction, reacted) =>
  api.call(reacted ? 'PUT' : 'DELETE',
    `${room(roomId)}/messages/${encodeURIComponent(messageId)}/reactions/${encodeURIComponent(reaction)}`);

const messagePath = (roomId, messageId) => `${room(roomId)}/messages/${encodeURIComponent(messageId)}`;

export function readThread(api, roomId, rootId, cursor = '') {
  return api.call('GET', pagePath(`${messagePath(roomId, rootId)}/replies`, { limit: HISTORY_LIMIT, cursor }));
}

// editMessage replaces the text of the caller's message, starting from the
// revision the client saw (ADR 0016): a change made elsewhere since then is
// refused with 409 conflict. The current text again is answered as it is.
export const editMessage = (api, roomId, messageId, { text, revision }) =>
  api.call('PATCH', messagePath(roomId, messageId), { body: { text, revision } });

// deleteMessage leaves a tombstone of a message; a repeat answers the same.
export const deleteMessage = (api, roomId, messageId) => api.call('DELETE', messagePath(roomId, messageId));

// readMessage rereads the message at sequence, or returns null when there is
// none. No request reads a single message, so it reads the catch-up page
// that starts there.
export async function readMessage(api, roomId, sequence) {
  const page = await api.call('GET', pagePath(`${room(roomId)}/messages`, { limit: 1, after: sequence - 1 }));
  return page.messages.find((message) => message.sequence === sequence) ?? null;
}

// sendMessage stores a message; retrying with the same clientMessageId
// returns the original instead of a copy.
export function sendMessage(api, roomId, { clientMessageId, text, attachmentIds = [], threadRootId }) {
  const body = { client_message_id: clientMessageId, text };
  if (threadRootId) body.thread_root_id = threadRootId;
  if (attachmentIds.length) body.attachment_ids = attachmentIds;
  return api.call('POST', `${room(roomId)}/messages`, { body });
}

// Outbox gives every message a client_message_id and keeps it while the same
// message is retried, so a send whose response was lost is not stored twice.
export class Outbox {
  #newId;
  #pending = null;

  constructor(newId = () => crypto.randomUUID()) {
    this.#newId = newId;
  }

  prepare(text, attachmentIds, threadRootId) {
    const key = JSON.stringify([text, attachmentIds, threadRootId]);
    if (this.#pending?.key !== key) this.#pending = { key, clientMessageId: this.#newId() };
    return { clientMessageId: this.#pending.clientMessageId, text, attachmentIds, ...(threadRootId && { threadRootId }) };
  }

  // sent ends the pending message after the server has stored it.
  sent() {
    this.#pending = null;
  }
}

export const openDirect = (api, peerUserId) =>
  api.call('POST', '/api/v1/rooms/direct', { body: { peer_user_id: peerUserId } });

export const createChannel = (api, name, isPrivate) =>
  api.call('POST', '/api/v1/rooms/channels', { body: { name, private: isPrivate } });

export const addMember = (api, roomId, userId) =>
  api.call('PUT', `${room(roomId)}/members/${encodeURIComponent(userId)}`);

export const removeMember = (api, roomId, userId) =>
  api.call('DELETE', `${room(roomId)}/members/${encodeURIComponent(userId)}`);

export const leaveRoom = (api, roomId) => api.call('DELETE', `${room(roomId)}/members/me`);

// roomTitle is the channel name, or the other participant's username for a
// direct dialog.
export function roomTitle(chatRoom, myUserId, profiles) {
  if (chatRoom.kind !== 'direct') return chatRoom.name;
  const peer = (chatRoom.participant_ids ?? []).find((id) => id !== myUserId);
  return (peer && profiles.name(peer)) || 'Личный диалог';
}

// getRoom reads the metadata of a room the user is a member of.
export const getRoom = (api, roomId) => api.call('GET', room(roomId));
