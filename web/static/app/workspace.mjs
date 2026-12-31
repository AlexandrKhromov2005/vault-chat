// The signed-in part of the client: the room list with user search and
// channel creation, and the open room with its members. A direct dialog can
// be called when calls are given.

import { createChannel, getRoom, listAllRooms, openDirect, roomTitle } from './chat.mjs';
import { Conversation } from './conversation.mjs';
import { el, formatTime } from './dom.mjs';
import { describeError } from './errors.mjs';
import { Members } from './members.mjs';
import { Scope } from './scope.mjs';
import { bindUserSearch } from './search.mjs';
import { eventEffect, roomListChanges } from './sync.mjs';

const $ = (id) => document.getElementById(id);

const ROOMS_LOADING = 'Загрузка чатов…';
const ROOMS_UNAVAILABLE = 'Не удалось загрузить список. Нажмите «Обновить».';
const ROOMS_EMPTY = 'Чатов пока нет. Найдите пользователя или создайте канал.';
const ROOMS_NO_MATCH = 'Чаты не найдены. Очистите поиск по списку.';
const roomFilterText = (text) => String(text ?? '').normalize('NFC').trim().toLocaleLowerCase('ru-RU');

const kindName = (room) => (room.kind === 'direct' ? 'личный диалог' : room.private ? 'закрытый канал' : 'канал');
const plaintextRoom = (room) => !room?.encryption_mode || room.encryption_mode === 'plain';

export class Workspace {
  #api;
  #session;
  #scope;
  #rooms = []; // the room list, most recently active first
  #current = null; // room_id of the open room
  #listed = false; // whether the room list was loaded since sign-in
  #conversation;
  #members;
  #calls;

  constructor({ api, session, calls = null, searchDelayMs = 300, presenceTimers }) {
    this.#api = api;
    this.#session = session;
    this.#calls = calls;
    this.#scope = new Scope(api);
    this.#conversation = new Conversation({
      api,
      workspace: {
        scope: () => this.#scope,
        me: () => this.#me,
        lostRoom: (roomId) => this.#lostRoom(roomId),
        touch: (roomId, at) => this.#touch(roomId, at),
      },
    });
    this.#members = new Members({
      api,
      workspace: {
        scope: () => this.#scope,
        me: () => this.#me,
        lostRoom: (roomId) => this.#lostRoom(roomId),
        // Leaving was intended: the missing room needs no explanation.
        leftRoom: (roomId) => this.#lostRoom(roomId, ''),
      },
      searchDelayMs,
      presenceTimers,
    });

    bindUserSearch({
      input: $('user-search'),
      list: $('user-results'),
      errorLine: $('sidebar-error'),
      scope: () => this.#scope,
      pick: (user) => this.#openDirectWith(user),
      delayMs: searchDelayMs,
    });
    $('channel-form').addEventListener('submit', (event) => {
      event.preventDefault();
      this.#createChannel(event.currentTarget);
    });
    $('refresh').addEventListener('click', () => this.refresh());
    $('room-filter').addEventListener('input', () => this.#renderRooms());
    $('close-room').addEventListener('click', () => this.#closeRoom());
    $('call-start').addEventListener('click', () => {
      const room = this.#current ? this.#room(this.#current) : null;
      if (room?.kind === 'direct' && plaintextRoom(room)) this.#calls?.start(this.#current);
    });
    this.#calls?.addEventListener('change', () => this.#renderCallStart());
  }

  // peerName names the other participant of a call for the call bar.
  peerName(view) {
    const room = view.roomId ? this.#room(view.roomId) : null;
    if (room?.kind === 'direct') return roomTitle(room, this.#me, this.#scope.profiles);
    return (view.peerId && this.#scope.profiles.name(view.peerId)) || '';
  }

  get #me() {
    return this.#session.user?.id;
  }

  // refresh resynchronizes the client, as docs/chat/realtime.md asks after
  // every (re)connection: it re-reads the room list, dropping vanished rooms
  // and marking new and active ones, then rereads every room whose messages
  // are loaded and catches it up. Events lost while disconnected are not
  // replayed; this is how they are recovered, reaction changes, edits and
  // deletions included.
  async refresh() {
    const scope = this.#scope;
    $('sidebar-error').textContent = '';
    if (!this.#listed && this.#rooms.length === 0) $('room-list-status').textContent = ROOMS_LOADING;
    try {
      await this.#loadRooms(scope);
    } catch (err) {
      if (scope.alive) {
        $('sidebar-error').textContent = describeError(err);
        if (!this.#listed && this.#rooms.length === 0) $('room-list-status').textContent = ROOMS_UNAVAILABLE;
      }
      return;
    }
    await Promise.all([...scope.timelines.keys()].map((roomId) => this.#conversation.sync(scope, roomId)));
  }

  // handleEvent applies a live event from the WebSocket.
  async handleEvent(frame) {
    const scope = this.#scope;
    const effect = eventEffect(frame, this.#me);
    switch (effect.kind) {
      case 'message':
        return this.#liveMessage(scope, effect.roomId, effect.message);
      case 'joined':
        return this.#joined(scope, effect.roomId);
      case 'left':
        if (this.#room(effect.roomId)) this.#lostRoom(effect.roomId);
        return undefined;
      case 'members':
        return this.#members.changed(effect.roomId);
      case 'updated':
        return this.#conversation.updated(scope, effect.roomId, effect.message);
      case 'reaction':
        return this.#conversation.reaction(scope, effect.roomId, effect.event);
      default:
        return undefined;
    }
  }

  // reconnected refreshes the shown member presence after the event stream
  // reconnects, still within its visible, foreground and interval bounds.
  reconnected() {
    this.#members.reconnected();
  }

  // reset forgets the signed-in user's data after sign-out. Work still under
  // way for that user finds its scope ended and drops its results.
  reset() {
    this.#scope.end();
    this.#scope = new Scope(this.#api);
    this.#rooms = [];
    this.#current = null;
    this.#listed = false;
    this.#conversation.close();
    this.#members.close({ reset: true });
    $('room-list').replaceChildren();
    $('room-filter').value = '';
    $('room-list-status').textContent = ROOMS_LOADING;
    $('user-results').replaceChildren();
    $('sidebar-error').textContent = '';
    $('user-search').value = '';
    this.#showRoom(false);
    this.#renderCallStart();
  }

  // #renderCallStart offers a call in an open direct dialog when the server
  // has calls and no other call is under way.
  #renderCallStart() {
    const room = this.#current ? this.#room(this.#current) : null;
    const view = this.#calls?.view;
    $('call-start').hidden = this.#calls?.available !== true || room?.kind !== 'direct' || !plaintextRoom(room);
    $('call-start').disabled = !plaintextRoom(room) || Boolean(view && view.state !== 'ended');
  }

  // #loadPeers loads the profiles of the other participants of dialogs; the
  // user's own name is known.
  #loadPeers(scope, rooms) {
    const peers = rooms.flatMap((room) => room.participant_ids ?? []).filter((id) => id !== this.#me);
    return scope.profiles.getAll(peers);
  }

  async #loadRooms(scope) {
    const rooms = await listAllRooms(this.#api);
    await this.#loadPeers(scope, rooms);
    if (!scope.alive) return;
    const changes = roomListChanges(this.#rooms, rooms);
    this.#rooms = rooms;
    if (this.#listed) {
      for (const roomId of [...changes.added, ...changes.active]) {
        if (roomId !== this.#current) scope.unread.add(roomId);
      }
    }
    this.#listed = true;
    for (const roomId of changes.removed) {
      scope.unread.delete(roomId);
      if (roomId !== this.#current) scope.timelines.delete(roomId);
    }
    if (this.#current && !this.#room(this.#current)) {
      this.#lostRoom(this.#current);
      return;
    }
    this.#renderRooms();
    this.#renderCallStart();
  }

  #room(roomId) {
    return this.#rooms.find((room) => room.room_id === roomId);
  }

  // #addRoom puts a room returned by a create or open call at the top and
  // reports whether its scope is still alive.
  async #addRoom(scope, room) {
    await this.#loadPeers(scope, [room]);
    if (!scope.alive) return false;
    this.#rooms = [room, ...this.#rooms.filter((r) => r.room_id !== room.room_id)];
    this.#renderRooms();
    return true;
  }

  #renderRooms(returnFocusRoomId = null) {
    const { profiles, unread } = this.#scope;
    const list = $('room-list');
    const filter = $('room-filter');
    const query = roomFilterText(filter.value);
    const shown = query ? this.#rooms.filter((room) =>
      roomFilterText(roomTitle(room, this.#me, profiles)).includes(query)) : this.#rooms;
    // Live updates reorder the list. Preserve keyboard focus by room identity,
    // never by position (which may now point to a different conversation).
    const focused = list.querySelectorAll('button.room-item');
    const focusedRoomId = [...focused].find((button) => button === document.activeElement)?.dataset.roomId;
    const rendered = new Map();
    const renderRoom = (room) => {
      const button = el('button', {
        type: 'button',
        class: ['room-item', room.room_id === this.#current && 'active', unread.has(room.room_id) && 'unread']
          .filter(Boolean).join(' '),
        'data-room-id': room.room_id,
        'aria-current': room.room_id === this.#current && 'true',
        onclick: () => this.#openRoom(room.room_id),
      },
      el('span', { class: `room-name ${room.kind}` },
        roomTitle(room, this.#me, profiles),
        unread.has(room.room_id) ? el('span', { class: 'unread-dot', 'aria-hidden': 'true' }) : null),
      unread.has(room.room_id) ? el('span', { class: 'sr-only' }, 'Новые сообщения') : null,
      el('span', { class: 'hint' }, kindName(room), room.last_message_at ? ` · ${formatTime(room.last_message_at)}` : ''),
      );
      rendered.set(room.room_id, button);
      return el('li', {}, button);
    };
    const renderGroup = (title, rooms) => rooms.length ? [el('section', { class: 'room-group' },
      el('h2', {}, title),
      el('ul', { class: 'list' }, rooms.map(renderRoom)),
    )] : [];
    list.replaceChildren(
      ...renderGroup('Каналы', shown.filter((room) => room.kind !== 'direct')),
      ...renderGroup('Личные сообщения', shown.filter((room) => room.kind === 'direct')),
    );
    const status = $('room-list-status');
    const text = this.#rooms.length > 0
      ? shown.length > 0 ? '' : ROOMS_NO_MATCH
      : this.#listed ? ROOMS_EMPTY : status.textContent;
    if (status.textContent !== text) status.textContent = text;
    const focusId = returnFocusRoomId ?? focusedRoomId;
    if (focusId) {
      const target = rendered.get(focusId) ?? (query ? filter : $('refresh'));
      target.focus({ preventScroll: returnFocusRoomId === null });
    }
  }

  #closeRoom() {
    const previousRoomId = this.#current;
    this.#current = null;
    this.#conversation.close();
    this.#members.close();
    this.#showRoom(false);
    this.#renderRooms(previousRoomId);
  }

  // #lostRoom drops a room the user can no longer access: it was left, the
  // user was removed, or it never was theirs.
  #lostRoom(roomId, notice = 'Комната больше недоступна: вы не её участник.') {
    this.#rooms = this.#rooms.filter((room) => room.room_id !== roomId);
    this.#scope.timelines.delete(roomId);
    this.#scope.unread.delete(roomId);
    if (this.#current === roomId) {
      this.#current = null;
      this.#conversation.close();
      this.#members.close();
      this.#showRoom(false);
      $('sidebar-error').textContent = notice;
    }
    this.#renderRooms();
    this.#renderCallStart();
  }

  // #touch moves a room with a new message to the top of the list.
  #touch(roomId, at) {
    const room = this.#room(roomId);
    if (!room) return;
    room.last_message_at = at;
    this.#rooms = [room, ...this.#rooms.filter((r) => r !== room)];
    this.#renderRooms();
  }

  #markUnread(roomId) {
    const { unread } = this.#scope;
    if (roomId === this.#current || unread.has(roomId)) return;
    unread.add(roomId);
    this.#renderRooms();
  }

  // #liveMessage applies a message.created event.
  async #liveMessage(scope, roomId, message) {
    if (!this.#room(roomId)) {
      // A room this client has not listed yet, e.g. joined in another tab.
      try {
        await this.#loadRooms(scope);
      } catch {
        return; // the next resync settles it
      }
      if (!scope.alive || !this.#room(roomId)) return;
    }
    this.#touch(roomId, message.created_at);
    await this.#conversation.live(scope, roomId, message);
    if (scope.alive && message.sender_id !== this.#me) this.#markUnread(roomId);
  }

  // #joined lists a room the user was just added to.
  async #joined(scope, roomId) {
    if (this.#room(roomId)) return;
    try {
      // The event carries no metadata (docs/chat/realtime.md).
      const room = await getRoom(this.#api, roomId);
      if (await this.#addRoom(scope, room)) this.#markUnread(roomId);
    } catch {
      // Removed again meanwhile, or unreachable: the next resync settles it.
    }
  }

  async #openRoom(roomId) {
    const room = this.#room(roomId);
    if (!room) return;
    this.#current = roomId;
    this.#scope.unread.delete(roomId);
    $('room-title').textContent = roomTitle(room, this.#me, this.#scope.profiles);
    $('room-title').dataset.kind = room.kind === 'direct' ? 'direct' : 'channel';
    $('room-kind').textContent = kindName(room);
    this.#showRoom(true);
    this.#renderRooms();
    this.#renderCallStart();
    this.#members.open(room);
    await this.#conversation.open(room);
  }

  #showRoom(visible) {
    $('workspace').className = visible ? 'workspace room-open' : 'workspace';
    $('room').hidden = !visible;
    $('no-room').hidden = visible;
  }

  async #openDirectWith(user) {
    const scope = this.#scope;
    $('user-search').value = '';
    $('user-results').replaceChildren();
    try {
      const room = await openDirect(this.#api, user.user_id);
      if (await this.#addRoom(scope, room)) {
        $('room-filter').value = '';
        await this.#openRoom(room.room_id);
      }
    } catch (err) {
      if (scope.alive) $('sidebar-error').textContent = describeError(err);
    }
  }

  async #createChannel(form) {
    const scope = this.#scope;
    const name = form.elements.name.value.trim();
    if (!name) return;
    $('sidebar-error').textContent = '';
    try {
      const room = await createChannel(this.#api, name, form.elements.private.checked);
      if (!scope.alive) return;
      form.reset();
      form.closest('details').open = false;
      if (await this.#addRoom(scope, room)) {
        $('room-filter').value = '';
        await this.#openRoom(room.room_id);
      }
    } catch (err) {
      if (scope.alive) $('sidebar-error').textContent = describeError(err);
    }
  }
}
