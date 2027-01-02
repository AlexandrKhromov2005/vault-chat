// The open room: its messages with their attachments and reactions, their
// edits and deletion, and the composer.

import {
  Outbox, applyContext, catchUp, deleteMessage, editMessage, fetchContext, loadLatest, loadOlder, readMessage, resync,
  readThread, searchMessages, sendMessage, setReaction,
} from './chat.mjs';
import { el, formatClock, formatTime } from './dom.mjs';
import { describeChangeError, isDeleted, revisionOf, withRevision } from './edits.mjs';
import { describeError } from './errors.mjs';
import { Attachments, downloadFile, fileProblem, formatSize, uploadFile } from './files.mjs';
import { ApiError } from './http.mjs';
import { REACTIONS, reactionInfo, shownReactions, withAggregate, withEvent } from './reactions.mjs';
import { Timeline, replyCounts } from './timeline.mjs';

const $ = (id) => document.getElementById(id);

// A conversation scrolled to within this distance of its end follows new
// messages; otherwise the reader's position is kept.
const STICK_TO_BOTTOM_PX = 48;

// A render loads the details of messages that changed while it waited at
// most this many times; then it draws them as they are.
const RENDER_ROUNDS = 3;

// sameMessages tells whether two lists hold the same message copies. A
// change of a message replaces its copy in the timeline.
const sameMessages = (a, b) => a.length === b.length && a.every((message, i) => message === b[i]);

// A draft is the message being written in the open room: its outbox, the
// files attached to it and the number of uploads under way. Files belong to
// the room they were uploaded to, so every opened room starts a new draft;
// files never sent stay on the server unreferenced (docs/media/files.md).
const newDraft = () => ({ outbox: new Outbox(), attachments: new Attachments(), uploads: 0, sendError: null });

export class Conversation {
  #api;
  #workspace;
  #roomId = null; // the open room
  #roomMode = null;
  #roomKind = null;
  #ownerId = null; // the owner of the open channel
  #draft = newDraft();
  #thread = null;
  #threadVersion = 0;
  #drafts = new Map();
  #sending = false;
  #downloadUrl = null; // object URL of the latest download
  #previewUrls = new Set();
  #renderVersion = 0;
  #searchVersion = 0;
  #searchQuery = '';
  #searchMode = 'prefix';
  #searchCursor = '';
  // #searchNews collects copies of messages from events, answers and rereads
  // while a search answer is on its way (#updateSearchResult).
  #searchNews = null;
  #highlightedSequence = null;
  #picking = null; // message_id whose reaction picker is open
  // #editing is the edit under way: {messageId, sequence, original, started,
  // revision, input}. The edit is sent from `revision`, which is `started`
  // until a conflict shows the user the current text.
  #editing = null;
  #confirming = null; // message_id whose deletion awaits confirmation
  #changing = new Set(); // message_ids with an edit or deletion under way
  // #behind holds timelines that missed a live event or a resynchronization
  // while their first page was loading; they are reread once it is in.
  #behind = new WeakSet();

  // workspace provides scope(), me(), lostRoom(roomId) and
  // touch(roomId, at), which moves a room with a new message to the top.
  constructor({ api, workspace }) {
    this.#api = api;
    this.#workspace = workspace;

    $('composer').addEventListener('submit', (event) => {
      event.preventDefault();
      this.#send();
    });
    $('message-text').addEventListener('input', () => this.#renderComposerState());
    $('message-text').addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
        event.preventDefault();
        this.#send();
      }
    });
    $('thread-close').addEventListener('click', () => this.#leaveThread());
    $('load-older').addEventListener('click', () => this.#loadOlder());
    const box = $('messages');
    box.addEventListener('scroll', () => this.#updateJumpToBottom());
    $('jump-to-bottom').addEventListener('click', () => {
      if ($('jump-to-bottom').hidden) return;
      box.scrollTop = box.scrollHeight;
      this.#updateJumpToBottom();
    });
    // Responsive reflow, loaded previews and changing composer height can
    // change the available history viewport without a user scroll.
    if (typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(() => this.#updateJumpToBottom());
      observer.observe(box);
      observer.observe($('message-list'));
    }
    $('attach').addEventListener('click', () => $('file-input').click());
    $('file-input').addEventListener('change', (event) => {
      const files = [...event.currentTarget.files];
      event.currentTarget.value = '';
      this.#upload(files);
    });
    $('message-search-mode').value = 'prefix';
    $('toggle-message-search').addEventListener('click', () => this.#setSearchExpanded($('message-search').hidden, true));
    $('message-search').addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !event.isComposing && !$('message-search').hidden) {
        event.preventDefault();
        this.#setSearchExpanded(false, true);
      }
    });
    $('message-search-form').addEventListener('submit', (event) => {
      event.preventDefault();
      this.#search();
    });
    $('message-search-close').addEventListener('click', () => this.#clearSearch());
    $('message-search-more').addEventListener('click', () => this.#searchMore());
  }

  // open shows a room: its loaded messages are caught up, or its latest
  // page is read.
  async open(room) {
    const scope = this.#workspace.scope();
    const roomId = room.room_id;
    this.#roomId = roomId;
    this.#roomMode = room.encryption_mode ?? 'plain';
    this.#roomKind = room.kind ?? null;
    this.#ownerId = room.owner_id ?? null;
    this.#clear();
    const openingFocus = document.activeElement;

    await this.#guard(scope, roomId, async () => {
      const timeline = this.#timeline(scope, roomId);
      if (timeline.loaded) await catchUp(this.#api, roomId, timeline);
      else {
        await loadLatest(this.#api, roomId, timeline);
        // The page may predate a missed message or reaction change.
        if (this.#behind.delete(timeline)) await resync(this.#api, roomId, timeline);
      }
      await this.#render(scope, roomId, { stick: true });
    });
    if (this.#isOpen(scope, roomId) && this.#roomMode !== 'plain') {
      $('room-error').textContent = 'Эта комната зашифрована или использует неподдерживаемый режим. Обновите Vault Chat; отправка plaintext отключена.';
    }
    if (this.#isOpen(scope, roomId) && this.#roomMode === 'plain' &&
      $('message-search').hidden && document.activeElement === openingFocus) $('message-text').focus();
  }

  close() {
    this.#roomId = null;
    this.#roomMode = null;
    this.#roomKind = null;
    this.#ownerId = null;
    this.#clear();
  }

  #clear() {
    this.#renderVersion++;
    this.#highlightedSequence = null;
    this.#picking = null;
    this.#editing = null;
    this.#confirming = null;
    this.#changing = new Set();
    this.#threadVersion++;
    this.#thread?.timeline.forgetThread();
    this.#thread = null;
    this.#drafts.clear();
    $('thread-bar').hidden = true;
    this.#draft = newDraft();
    this.#renderDraft();
    this.#revokeDownload();
    this.#revokePreviews();
    $('message-list').replaceChildren();
    $('jump-to-bottom').hidden = true;
    $('message-text').value = '';
    $('room-error').textContent = '';
    this.#resetSearch();
  }

  // sync rereads a room whose messages are loaded and catches it up. It
  // returns how many messages arrived or changed.
  async sync(scope, roomId) {
    const timeline = scope.timelines.get(roomId);
    if (!this.#ready(timeline)) return 0;
    const changed = await this.#guard(scope, roomId, () => resync(this.#api, roomId, timeline));
    if (changed) await this.#render(scope, roomId);
    return changed ?? 0;
  }

  // reaction applies a reaction.updated event to a room whose messages are
  // loaded. Events for messages not loaded are dropped: loading them reads
  // their current reactions.
  async reaction(scope, roomId, event) {
    const timeline = scope.timelines.get(roomId);
    if (!this.#ready(timeline)) return;
    if (timeline.update(event.message_id, (message) => withEvent(message, event, this.#workspace.me()))) {
      await this.#render(scope, roomId);
    }
  }

  // updated applies a message.updated event, an edit or deletion, to a room
  // whose messages are loaded and to open search results. Only a greater
  // revision changes a message. Events for messages not loaded are dropped:
  // loading them reads their current state.
  async updated(scope, roomId, message) {
    if (this.#isOpen(scope, roomId)) this.#updateSearchResult(message);
    const timeline = scope.timelines.get(roomId);
    if (!this.#ready(timeline)) return;
    if (timeline.merge(message)) await this.#render(scope, roomId);
  }

  // live applies a message from the event stream to a room whose messages
  // are loaded.
  async live(scope, roomId, message) {
    const timeline = scope.timelines.get(roomId);
    if (!this.#ready(timeline)) return;
    const result = timeline.apply(message);
    if (result === 'duplicate' || result === 'stale') return;
    // A lost event left a hole before this message: fill it from history.
    if (result === 'gap') await this.#guard(scope, roomId, () => catchUp(this.#api, roomId, timeline));
    await this.#render(scope, roomId);
  }

  // #ready tells whether a timeline can take news now. One still loading its
  // first page is marked to catch up once loaded instead.
  #ready(timeline) {
    if (timeline && !timeline.loaded) this.#behind.add(timeline);
    return Boolean(timeline?.loaded);
  }

  #isOpen(scope, roomId) {
    return scope.alive && this.#roomId === roomId;
  }

  // #mayAct tells whether a request that the user `me` decided on in a room
  // may still be sent after a wait: the room is open and the same user is
  // signed in. Api sends with the session current when a request starts, so
  // one started after a sign-out would act as the next user.
  #mayAct(scope, roomId, me) {
    return this.#isOpen(scope, roomId) && this.#workspace.me() === me;
  }

  #timeline(scope, roomId) {
    if (!scope.timelines.has(roomId)) scope.timelines.set(roomId, new Timeline());
    return scope.timelines.get(roomId);
  }

  // #guard runs work for a room. A 404 means the user lost access to it;
  // other errors are shown, worded by describe, while the room is open.
  // Nothing happens once the scope has ended.
  async #guard(scope, roomId, action, describe = describeError) {
    try {
      return await action();
    } catch (err) {
      if (!scope.alive) return undefined;
      if (err instanceof ApiError && err.status === 404) this.#workspace.lostRoom(roomId);
      else if (this.#isOpen(scope, roomId)) $('room-error').textContent = describe(err);
      return undefined;
    }
  }

  // #render draws the open room's messages. It waits for their senders'
  // names and their files' metadata first, during which the messages may
  // change and later renders begin and end. It therefore draws the messages
  // as they are when it draws, not as they were when it began: a render
  // that waited longer must not bring back a copy that a later one replaced,
  // such as a deleted message. Messages that changed meanwhile have their
  // details loaded first, for a few rounds at most.
  async #render(scope, roomId, { stick = false, keepOffset = false } = {}) {
    const timeline = this.#timeline(scope, roomId);
    const me = this.#workspace.me();
    if (!this.#isOpen(scope, roomId)) return;
    const visible = () => this.#thread ? timeline.thread(this.#thread.id) : timeline.messages;
    let messages = visible();
    for (let round = 1; ; round++) {
      await this.#loadDetails(scope, messages, me);
      if (!this.#isOpen(scope, roomId)) return;
      const current = visible();
      if (sameMessages(current, messages)) break;
      messages = current;
      if (round === RENDER_ROUNDS) break;
    }

    if (this.#thread) this.#renderDraft();
    const focused = this.#focusedControl();
    const ended = this.#settleChanges(messages);
    this.#renderVersion++;
    this.#revokePreviews();
    const box = $('messages');
    const fromBottom = box.scrollHeight - box.scrollTop;
    const atBottom = fromBottom - box.clientHeight < STICK_TO_BOTTOM_PX;

    const counts = replyCounts(messages);
    const roots = new Set(messages.filter(m => !m.thread_root_id).map(m => m.message_id));
    const items = [];
    for (const message of messages) {
      if (!this.#thread && message.thread_root_id && this.#roomMode === 'plain') {
        // Keep a way into threads whose root predates the loaded room page.
        const id = message.thread_root_id;
        if (!roots.has(id)) items.push(el('li', {}, this.#threadButton(scope, id, 'К обсуждению →')));
        roots.add(id);
        continue;
      }
      const count = counts.get(message.message_id) ?? message.reply_count ?? 0;
      items.push(this.#messageItem(scope, message, me, count));
    }
    $('message-list').replaceChildren(...items);
    // A control removed with the edit or confirmation it belonged to has no
    // successor. The focus stays with its message, now a tombstone, where
    // typing and Enter meant for the change do nothing: in the composer they
    // would send a message.
    if (focused && ended.has(focused.messageId)) this.#focusItem(focused.messageId);
    else this.#restoreFocus(focused);
    $('load-older').hidden = !(this.#thread ? this.#thread.cursor : timeline.olderCursor);
    this.#followLoaded(messages);

    if (keepOffset) box.scrollTop = box.scrollHeight - fromBottom;
    else if (stick || atBottom) box.scrollTop = box.scrollHeight;
    this.#updateJumpToBottom();
  }

  #updateJumpToBottom() {
    const box = $('messages');
    const button = $('jump-to-bottom');
    const shown = this.#roomId && box.clientHeight > 0 && $('message-list').children.length > 0 &&
      box.scrollHeight - box.scrollTop - box.clientHeight >= STICK_TO_BOTTOM_PX;
    if (!shown && !button.hidden && document.activeElement === button && this.#roomId) {
      // The focused control disappears at the end of the list. Keep keyboard
      // focus on the scrollable history rather than losing it to the page.
      box.focus({ preventScroll: true });
    }
    button.hidden = !shown;
  }

  // #loadDetails loads the names of the senders of messages and the
  // metadata of their files.
  async #loadDetails(scope, messages, me) {
    await scope.profiles.getAll(messages.map((m) => m.sender_id).filter((id) => id !== me));
    try {
      await scope.files.getAll(messages.flatMap((m) => m.attachment_ids ?? []));
    } catch {
      // Attachments without metadata are still shown and downloadable.
    }
  }

  #threadButton(scope, id, label) {
    const roomId = this.#roomId;
    return el('button', { type: 'button', class: 'small open-thread',
      onclick: () => this.#openThread(scope, roomId, id) }, label);
  }

  #switchDraft(thread) {
    const key = this.#thread?.id ?? null;
    const draft = this.#draft;
    draft.text = $('message-text').value;
    if (draft.text || draft.attachments.ids.length) this.#drafts.set(key, draft);
    this.#thread = thread;
    const next = thread?.id ?? null;
    this.#draft = this.#drafts.get(next) ?? newDraft();
    this.#drafts.delete(next);
    $('message-text').value = this.#draft.text ?? '';
    $('thread-bar').hidden = !thread;
    this.#renderDraft();
  }

  #canSwitch() {
    return !this.#sending && !this.#draft.uploads && !this.#draftInTheWay();
  }

  async #openThread(scope, roomId, id) {
    if (!this.#isOpen(scope, roomId) || this.#roomMode !== 'plain' || !this.#canSwitch()) return;
    const version = ++this.#threadVersion;
    this.#searchVersion++;
    $('room-error').textContent = '';
    const timeline = this.#timeline(scope, roomId);
    try {
      const page = await readThread(this.#api, roomId, id);
      if (version !== this.#threadVersion || !this.#isOpen(scope, roomId) || !this.#canSwitch()) return;
      timeline.rememberThread(roomId, id, page);
      this.#switchDraft({ id, timeline, cursor: page.next_cursor, loading: false });
      await this.#render(scope, roomId, { stick: true });
    } catch (err) {
      if (version === this.#threadVersion && this.#isOpen(scope, roomId)) $('room-error').textContent = describeError(err);
    }
  }

  async #leaveThread() {
    if (!this.#thread || !this.#canSwitch()) return;
    this.#threadVersion++;
    this.#thread.timeline.forgetThread();
    this.#switchDraft(null);
    await this.#render(this.#workspace.scope(), this.#roomId);
  }

  async #olderReplies(scope, roomId, thread) {
    if (thread.loading || !thread.cursor) return;
    thread.loading = true;
    try {
      const page = await readThread(this.#api, roomId, thread.id, thread.cursor);
      if (this.#thread !== thread || !this.#isOpen(scope, roomId)) return;
      thread.timeline.rememberThread(roomId, thread.id, page);
      thread.cursor = page.next_cursor;
      await this.#render(scope, roomId, { keepOffset: true });
    } catch (err) {
      if (this.#thread === thread && this.#isOpen(scope, roomId)) $('room-error').textContent = describeError(err);
    } finally {
      thread.loading = false;
    }
  }

  #messageItem(scope, message, me, count) {
    const own = message.sender_id === me;
    const author = own ? 'вы' : scope.profiles.name(message.sender_id) ?? 'удалённый пользователь';
    const deleted = isDeleted(message);
    const classes = ['message'];
    if (own) classes.push('own');
    if (deleted) classes.push('deleted');
    if (message.sequence === this.#highlightedSequence) classes.push('highlighted');
    const plain = this.#roomMode === 'plain';
    const intact = plain && !deleted;
    const editing = intact && this.#editing?.messageId === message.message_id;
    return el('li', {
      class: classes.join(' '),
      'data-sequence': message.sequence,
      'data-message-id': message.message_id,
      // A tombstone can hold the focus of a change that ended with it, but
      // is no Tab stop.
      tabindex: deleted ? '-1' : null,
    },
      el('div', { class: 'message-meta' },
        el('span', { class: 'message-author', title: author }, author),
        el('time', { datetime: message.created_at }, formatClock(message.created_at)),
      ),
      this.#messageBody(scope, message, plain, editing),
      intact && message.attachment_ids?.length
        ? el('ul', { class: 'attachments' }, message.attachment_ids.map((id) => el('li', {}, this.#attachmentItem(scope, id))))
        : null,
      plain && !this.#thread && (!deleted || count)
        ? this.#threadButton(scope, message.message_id, count ? `Ответы: ${count}` : 'Ответить') : null,
      deleted ? null : this.#messageFooter(scope, message, me, plain, editing),
      intact && this.#confirming === message.message_id ? this.#deleteConfirmation(scope, message, own) : null,
    );
  }

  #messageBody(scope, message, plain, editing) {
    // A tombstone keeps its place, sender and time; its content is gone.
    if (isDeleted(message)) return el('p', { class: 'message-deleted' }, 'Сообщение удалено');
    if (!plain) return el('p', { class: 'message-encrypted' }, 'Зашифрованное сообщение недоступно. Обновите Vault Chat.');
    if (editing) return this.#editForm(scope, message);
    return message.text ? el('p', { class: 'message-text' }, message.text) : null;
  }

  // #messageFooter shows whether a message was edited, its reactions and
  // what the user may do with it.
  #messageFooter(scope, message, me, plain, editing) {
    const edited = message.edited_at
      ? el('span', { class: 'message-edited', title: `Изменено ${formatTime(message.edited_at)}` }, 'изменено')
      : null;
    // Reactions would disclose what MLS protects; encrypted rooms have none.
    // Their messages cannot be edited or deleted yet either (#197).
    const reactions = plain ? this.#reactionBar(scope, message) : null;
    const actions = plain && !editing ? this.#messageActions(scope, message, me) : null;
    if (!edited && !reactions && !actions) return null;
    return el('div', { class: 'message-footer' }, edited, reactions, actions);
  }

  // #messageActions offers an edit and deletion of the user's own message;
  // in a channel its owner may delete anyone's (ADR 0016). The server
  // decides; the 48-hour edit window is left to it as well, since the
  // user's clock may be wrong.
  #messageActions(scope, message, me) {
    const own = message.sender_id === me;
    const moderator = this.#roomKind === 'channel' && this.#ownerId === me;
    if (!own && !moderator) return null;
    const roomId = this.#roomId;
    const messageId = message.message_id;
    const busy = this.#changing.has(messageId);
    const deleteLabel = own ? 'Удалить сообщение' : 'Удалить сообщение участника';
    return el('div', { class: 'message-actions' },
      own
        ? el('button', {
          type: 'button',
          class: 'message-action',
          'data-action': 'edit',
          title: 'Изменить сообщение',
          'aria-label': 'Изменить сообщение',
          disabled: busy,
          onclick: () => this.#startEdit(scope, roomId, messageId),
        }, 'изменить')
        : null,
      el('button', {
        type: 'button',
        class: 'message-action',
        'data-action': 'delete',
        title: deleteLabel,
        'aria-label': deleteLabel,
        'aria-expanded': String(this.#confirming === messageId),
        disabled: busy,
        onclick: () => this.#askDelete(scope, roomId, messageId),
      }, 'удалить'),
    );
  }

  // #editForm edits a message in place. Its text field lives as long as the
  // edit, so renders meanwhile keep what was typed, the cursor and focus.
  // A change made on another device since the edit began is shown above it.
  #editForm(scope, message) {
    const editing = this.#editing;
    const roomId = this.#roomId;
    const busy = this.#changing.has(message.message_id);
    editing.input.readOnly = busy;
    const elsewhere = revisionOf(message) > editing.started && message.text !== editing.input.value;
    return el('form', {
      class: 'message-edit',
      'aria-label': 'Изменение сообщения',
      onsubmit: (event) => {
        event.preventDefault();
        this.#saveEdit(scope, roomId, editing);
      },
      // Escape cancels anywhere in the editor, its buttons included, unless
      // it ends an input method composition.
      onkeydown: (event) => {
        if (event.key !== 'Escape' || event.isComposing) return;
        event.preventDefault();
        this.#cancelEdit(scope, roomId, editing);
      },
    },
    elsewhere
      ? el('p', { class: 'message-edit-notice' },
        'Сообщение изменили на другом устройстве. Сейчас в нём: ',
        el('q', {}, message.text || 'только вложения'))
      : null,
    editing.input,
    // An edit being sent can no longer be cancelled: its answer decides.
    el('div', { class: 'message-edit-actions' },
      el('button', { type: 'submit', 'data-action': 'save-edit', disabled: busy }, 'Сохранить'),
      el('button', {
        type: 'button',
        'data-action': 'cancel-edit',
        disabled: busy,
        onclick: () => this.#cancelEdit(scope, roomId, editing),
      }, 'Отмена'),
      el('span', { class: 'hint' }, busy ? 'Сохранение…' : 'Enter — сохранить, Esc — отменить'),
    ));
  }

  // #deleteConfirmation asks in the message itself whether to delete it;
  // Escape or the cancel button keep it.
  #deleteConfirmation(scope, message, own) {
    const roomId = this.#roomId;
    const messageId = message.message_id;
    return el('div', {
      class: 'message-confirm',
      role: 'group',
      'aria-label': 'Подтверждение удаления',
      onkeydown: (event) => {
        if (event.key !== 'Escape') return;
        event.preventDefault();
        this.#cancelDelete(scope, roomId, messageId);
      },
    },
    el('span', {}, own
      ? 'Удалить сообщение у всех участников? Это нельзя отменить.'
      : 'Удалить сообщение участника у всех? Это нельзя отменить.'),
    el('button', {
      type: 'button',
      class: 'danger',
      'data-action': 'confirm-delete',
      onclick: () => this.#delete(scope, roomId, messageId),
    }, 'Удалить'),
    el('button', {
      type: 'button',
      'data-action': 'cancel-delete',
      onclick: () => this.#cancelDelete(scope, roomId, messageId),
    }, 'Отмена'),
    );
  }

  // #loaded returns the loaded message messageId of the open room.
  #loaded(scope, roomId, messageId) {
    if (!this.#isOpen(scope, roomId)) return null;
    return scope.timelines.get(roomId)?.known.find((message) => message.message_id === messageId) ?? null;
  }

  // #draftInTheWay tells whether an action would drop the edit under way
  // while its text differs from the message's or it is being sent. Such an
  // edit is not dropped silently: the user is asked to finish it first and
  // taken to it. An unchanged edit gives way.
  #draftInTheWay() {
    const editing = this.#editing;
    if (!editing || (editing.input.value === editing.original && !this.#changing.has(editing.messageId))) return false;
    $('room-error').textContent = 'Сначала сохраните или отмените правку сообщения.';
    editing.input.focus();
    return true;
  }

  // #startEdit turns the user's message into an editor. One message is
  // edited at a time.
  async #startEdit(scope, roomId, messageId) {
    const message = this.#loaded(scope, roomId, messageId);
    if (!message || isDeleted(message) || this.#roomMode !== 'plain' || message.sender_id !== this.#workspace.me()) return;
    if (this.#draftInTheWay()) return;
    const input = el('textarea', { class: 'message-edit-text', rows: '3', 'aria-label': 'Новый текст сообщения' });
    input.value = message.text;
    const revision = revisionOf(message);
    const editing = { messageId, sequence: message.sequence, original: message.text, started: revision, revision, input };
    // Escape is handled by the form (#editForm).
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
        event.preventDefault();
        this.#saveEdit(scope, roomId, editing);
      }
    });
    this.#editing = editing;
    if (this.#confirming === messageId) this.#confirming = null;
    $('room-error').textContent = '';
    await this.#render(scope, roomId);
    if (this.#editing === editing) input.focus();
  }

  async #cancelEdit(scope, roomId, editing) {
    if (this.#editing !== editing || !this.#isOpen(scope, roomId) || this.#changing.has(editing.messageId)) return;
    this.#editing = null;
    $('room-error').textContent = '';
    await this.#render(scope, roomId);
    this.#focusAction(editing.messageId, 'edit');
  }

  // #saveEdit sends the edit from the revision it is based on, so that a
  // change made elsewhere meanwhile is refused with 409 conflict instead of
  // being overwritten. Repeating an applied edit after a lost answer is
  // harmless: the current text is answered as it is.
  async #saveEdit(scope, roomId, editing) {
    if (this.#editing !== editing || this.#changing.has(editing.messageId)) return;
    const message = this.#loaded(scope, roomId, editing.messageId);
    if (!message || isDeleted(message)) return;
    const typed = editing.input.value;
    // As in a send, whitespace-only text is empty, allowed only with files.
    const text = typed.trim() ? typed : '';
    $('room-error').textContent = '';
    const unchanged = text === message.text || (text === editing.original && editing.revision === editing.started);
    if (unchanged) {
      await this.#cancelEdit(scope, roomId, editing);
      return;
    }
    if (!text && !message.attachment_ids?.length) {
      $('room-error').textContent = 'Сообщение без вложений не может быть пустым. Чтобы убрать его, удалите сообщение.';
      return;
    }

    const me = this.#workspace.me();
    const changing = this.#changing;
    changing.add(editing.messageId);
    let shown = false;
    let saved = false;
    await this.#guard(scope, roomId, async () => {
      // The edit is shown as being saved before it is sent. A render that
      // fails is reported, and nothing is sent.
      await this.#render(scope, roomId);
      shown = true;
      if (this.#editing !== editing || !this.#mayAct(scope, roomId, me)) return;
      try {
        const answer = await editMessage(this.#api, roomId, editing.messageId, { text, revision: editing.revision });
        if (!scope.alive) return;
        this.#applyCopy(scope, roomId, answer);
        saved = true;
      } catch (err) {
        await this.#afterRefusal(scope, roomId, editing, err);
        throw err;
      }
    }, (err) => describeChangeError(err, 'edit'));
    changing.delete(editing.messageId);
    // After a failed render the page still shows the edit as it was.
    if (!shown || !this.#isOpen(scope, roomId)) return;
    if (saved && this.#editing === editing) this.#editing = null;
    await this.#render(scope, roomId);
    if (this.#editing !== editing && this.#focusLost()) this.#focusAction(editing.messageId, 'edit');
  }

  // #afterRefusal handles a refused edit. A 409 means the copy shown is
  // outdated or final, so the message is reread. After a conflict the edit
  // goes on from the revision now shown: the other text is in view, and
  // saving again replaces it knowingly. A 403 ends the edit.
  async #afterRefusal(scope, roomId, editing, err) {
    if (!(err instanceof ApiError) || !scope.alive) return;
    if (err.status === 403 && this.#editing === editing) this.#editing = null;
    if (err.status !== 409) return;
    await this.#reread(scope, roomId, editing.sequence);
    const current = this.#loaded(scope, roomId, editing.messageId);
    if (err.code === 'conflict' && current && this.#editing === editing) editing.revision = revisionOf(current);
  }

  // #reread reads the current copy of a message. A failure leaves it to the
  // next event or resynchronization; the refusal itself is reported.
  async #reread(scope, roomId, sequence) {
    try {
      const copy = await readMessage(this.#api, roomId, sequence);
      if (copy && scope.alive) this.#applyCopy(scope, roomId, copy);
    } catch {
      // Shown as it was.
    }
  }

  // #applyCopy brings the loaded message and an open search result up to
  // date with a copy of it from an answer or a reread.
  #applyCopy(scope, roomId, copy) {
    if (this.#isOpen(scope, roomId)) this.#updateSearchResult(copy);
    scope.timelines.get(roomId)?.merge(copy);
  }

  // #askDelete asks for a confirmation of a deletion, or withdraws it.
  async #askDelete(scope, roomId, messageId) {
    if (!this.#isOpen(scope, roomId)) return;
    const asking = this.#confirming !== messageId;
    this.#confirming = asking ? messageId : null;
    await this.#render(scope, roomId);
    this.#focusAction(messageId, asking ? 'cancel-delete' : 'delete');
  }

  async #cancelDelete(scope, roomId, messageId) {
    if (this.#confirming !== messageId || !this.#isOpen(scope, roomId)) return;
    this.#confirming = null;
    await this.#render(scope, roomId);
    this.#focusAction(messageId, 'delete');
  }

  // #delete deletes a message for everyone, leaving a tombstone. Deletion
  // has no revision: it wins over edits, and a repeat answers the same
  // tombstone.
  async #delete(scope, roomId, messageId) {
    if (!this.#isOpen(scope, roomId) || this.#roomMode !== 'plain' || this.#changing.has(messageId)) return;
    const me = this.#workspace.me();
    this.#confirming = null;
    $('room-error').textContent = '';
    const changing = this.#changing;
    changing.add(messageId);
    let shown = false;
    let deleted = false;
    await this.#guard(scope, roomId, async () => {
      // As with an edit, a render that fails is reported, and nothing is
      // sent.
      await this.#render(scope, roomId);
      shown = true;
      if (!this.#mayAct(scope, roomId, me)) return;
      const answer = await deleteMessage(this.#api, roomId, messageId);
      if (!scope.alive) return;
      this.#applyCopy(scope, roomId, answer);
      deleted = true;
    }, (err) => describeChangeError(err, 'delete'));
    changing.delete(messageId);
    if (!this.#isOpen(scope, roomId)) return;
    if (!shown) {
      // The page still asks for the confirmation, which stays valid.
      if (this.#confirming === null) this.#confirming = messageId;
      return;
    }
    await this.#render(scope, roomId);
    if (!this.#focusLost()) return;
    // A tombstone has no controls; the focus goes back to the composer.
    if (deleted) $('message-text').focus();
    else this.#focusAction(messageId, 'delete');
  }

  // #settleChanges ends an edit or a confirmation whose message is no longer
  // loaded or was deleted, here or on another device. It returns the IDs of
  // the messages whose edit or confirmation it ended.
  #settleChanges(messages) {
    const ended = new Set();
    const find = (messageId) => messages.find((message) => message.message_id === messageId);
    if (this.#confirming) {
      const message = find(this.#confirming);
      if (!message || isDeleted(message)) {
        ended.add(this.#confirming);
        this.#confirming = null;
      }
    }
    if (this.#editing) {
      const message = find(this.#editing.messageId);
      if (!message || isDeleted(message)) {
        ended.add(this.#editing.messageId);
        this.#editing = null;
        if (message) $('room-error').textContent = 'Сообщение удалено, правка не сохранена.';
      }
    }
    return ended;
  }

  // #focusedControl notes the focused control of a message, or the focused
  // message itself, which a render replaces, so that its successor can take
  // the focus.
  #focusedControl() {
    const active = document.activeElement;
    if (!active) return null;
    if (active === this.#editing?.input) return { input: active, messageId: this.#editing.messageId };
    if (active.parentNode === $('message-list') && active.dataset?.messageId) {
      return { messageId: active.dataset.messageId, item: true };
    }
    const messageId = active.closest?.('li')?.dataset?.messageId;
    const reaction = active.dataset?.reactionFocus;
    if (messageId && reaction) return { messageId, reaction };
    const action = active.dataset?.action;
    return messageId && action ? { messageId, action } : null;
  }

  #restoreFocus(focused) {
    if (!focused) return;
    if (focused.input) {
      if (focused.input === this.#editing?.input) focused.input.focus({ preventScroll: true });
      return;
    }
    if (focused.reaction) {
      const item = this.#shownItem(focused.messageId);
      // A closed picker or removed chip returns focus only to its own add button.
      const control = item?.querySelector(`button[data-reaction-focus="${focused.reaction}"]`) ??
        item?.querySelector('button[data-reaction-focus="add"]');
      control?.focus({ preventScroll: true });
      return;
    }
    if (focused.item) this.#focusItem(focused.messageId);
    else this.#focusAction(focused.messageId, focused.action);
  }

  // #focusLost tells whether the focus is nowhere, or on a control a render
  // removed: after an answer it is moved only then, not taken from where the
  // user went meanwhile.
  #focusLost() {
    const active = document.activeElement;
    return !active || active === document.body || !active.isConnected;
  }

  // #focusAction focuses a control of a shown message.
  #focusAction(messageId, action) {
    this.#shownItem(messageId)?.querySelector(`button[data-action="${action}"]`)?.focus({ preventScroll: true });
  }

  // #focusItem focuses a shown message; only a tombstone takes it.
  #focusItem(messageId) {
    this.#shownItem(messageId)?.focus({ preventScroll: true });
  }

  #shownItem(messageId) {
    return [...$('message-list').children].find((item) => item.dataset.messageId === messageId) ?? null;
  }

  // #reactionBar shows a message's reactions; pressing one puts it or takes
  // the user's own back. The picker offers the whole set.
  #reactionBar(scope, message) {
    const roomId = this.#roomId;
    const messageId = message.message_id;
    const shown = shownReactions(message);
    const mine = new Set(shown.filter((r) => r.me).map((r) => r.reaction));
    const picking = this.#picking === messageId;
    const press = (key) => () => this.#react(scope, roomId, messageId, key, !mine.has(key));
    return el('div', { class: 'reactions' },
      shown.map(({ reaction, count, me }) => {
        const { glyph, label } = reactionInfo(reaction);
        return el('button', {
          type: 'button',
          class: me ? 'reaction mine' : 'reaction',
          'data-reaction': reaction,
          'data-reaction-focus': `chip-${reaction}`,
          'aria-pressed': String(me),
          title: `${label}: ${me ? 'снять реакцию' : 'поставить реакцию'}`,
          onclick: press(reaction),
        }, `${glyph} ${count}`);
      }),
      el('button', {
        type: 'button',
        class: 'reaction-add',
        'data-reaction-focus': 'add',
        title: 'Добавить реакцию',
        'aria-label': 'Добавить реакцию',
        'aria-expanded': String(picking),
        onclick: () => {
          this.#picking = picking ? null : messageId;
          this.#render(scope, roomId);
        },
      }, '☺+'),
      picking
        ? el('div', { class: 'reaction-picker', role: 'group', 'aria-label': 'Реакции' },
          REACTIONS.map(({ key, glyph, label }) => el('button', {
            type: 'button',
            class: 'reaction-option',
            'data-reaction': key,
            'data-reaction-focus': `option-${key}`,
            'aria-pressed': String(mine.has(key)),
            title: label,
            'aria-label': label,
            onclick: press(key),
          }, glyph)))
        : null,
    );
  }

  // #react puts or removes one of the user's reactions. The answer is shown
  // unless a newer change of the message has already arrived; repeated
  // presses are harmless, since both requests are idempotent. A 409 may mean
  // the message was deleted meanwhile, so it is reread.
  async #react(scope, roomId, messageId, reaction, reacted) {
    if (!this.#isOpen(scope, roomId) || this.#roomMode !== 'plain') return;
    const me = this.#workspace.me();
    $('room-error').textContent = '';
    if (this.#picking !== null) {
      this.#picking = null;
      await this.#render(scope, roomId);
      if (!this.#mayAct(scope, roomId, me)) return;
    }
    let refused = false;
    await this.#guard(scope, roomId, async () => {
      try {
        const aggregate = await setReaction(this.#api, roomId, messageId, reaction, reacted);
        if (!scope.alive) return;
        const timeline = scope.timelines.get(roomId);
        if (timeline?.update(messageId, (message) => withAggregate(message, aggregate))) await this.#render(scope, roomId);
      } catch (err) {
        if (err instanceof ApiError && err.status === 409 && scope.alive) {
          const sequence = this.#loaded(scope, roomId, messageId)?.sequence;
          if (sequence) await this.#reread(scope, roomId, sequence);
          refused = true;
        }
        throw err;
      }
    }, (err) => describeChangeError(err, 'react'));
    if (refused && this.#isOpen(scope, roomId)) await this.#render(scope, roomId);
  }

  #attachmentItem(scope, fileId) {
    const info = scope.files.info(fileId);
    if (info?.unavailable) return el('span', { class: 'attachment unavailable' }, 'файл недоступен');
    const label = info ? `${info.filename} · ${formatSize(info.size)}` : 'вложение';
    const button = el('button', {
      type: 'button',
      class: 'attachment',
      title: 'Скачать',
      onclick: () => this.#download(fileId, info?.filename ?? 'attachment'),
    }, `📎 ${label}`);
    if (!['image/png', 'image/jpeg'].includes(info?.content_type)) return button;
    const image = el('img', { class: 'attachment-preview', alt: 'Превью изображения', hidden: true, loading: 'lazy' });
    const placeholder = el('span', { class: 'attachment preview-placeholder' }, 'Превью загружается…');
    this.#showPreview(scope, fileId, image, placeholder, this.#renderVersion);
    return el('div', { class: 'image-attachment' }, image, placeholder, button);
  }

  async #showPreview(scope, fileId, image, placeholder, version) {
    let blob;
    try {
      blob = await scope.previews.get(fileId);
    } catch {
      blob = null;
    }
    if (!scope.alive || version !== this.#renderVersion) return;
    if (!blob) {
      placeholder.textContent = 'Превью пока недоступно';
      return;
    }
    const url = URL.createObjectURL(blob);
    this.#previewUrls.add(url);
    image.addEventListener('load', () => {
      if (!scope.alive || version !== this.#renderVersion) return;
      image.hidden = false;
      placeholder.hidden = true;
    }, { once: true });
    image.addEventListener('error', () => {
      if (!scope.alive || version !== this.#renderVersion) return;
      image.hidden = true;
      placeholder.textContent = 'Не удалось загрузить превью';
    }, { once: true });
    image.src = url;
    image.hidden = false;
  }

  #revokePreviews() {
    for (const url of this.#previewUrls) URL.revokeObjectURL(url);
    this.#previewUrls.clear();
  }

  // #download saves a file. The content is fetched with the access token and
  // offered as a download; untrusted files are never rendered in the page.
  async #download(fileId, filename) {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    $('room-error').textContent = '';
    await this.#guard(scope, roomId, async () => {
      const blob = await downloadFile(this.#api, fileId);
      if (!this.#isOpen(scope, roomId)) return;
      this.#revokeDownload();
      this.#downloadUrl = URL.createObjectURL(blob);
      const link = el('a', { href: this.#downloadUrl, download: filename, hidden: true });
      document.body.append(link);
      link.click();
      link.remove();
    });
  }

  // #revokeDownload frees the content of the previous download, which the
  // browser has saved by then.
  #revokeDownload() {
    if (this.#downloadUrl) URL.revokeObjectURL(this.#downloadUrl);
    this.#downloadUrl = null;
  }

  // #upload stores the chosen files in the open room one after another and
  // attaches them to its draft. A failed upload is reported, not retried:
  // uploads have no idempotency key.
  async #upload(files) {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    const draft = this.#draft;
    if (!roomId || this.#roomMode !== 'plain') return;
    $('room-error').textContent = '';
    for (const file of files) {
      // The rest is dropped with the draft: the room was closed or the user
      // signed out, and the next user's token must not upload these files.
      if (this.#draft !== draft) return;
      const problem = fileProblem(file);
      if (problem || draft.attachments.full) {
        $('room-error').textContent = problem ?? 'К сообщению можно прикрепить не больше 5 файлов.';
        continue;
      }
      draft.uploads++;
      this.#renderDraft();
      try {
        const info = await uploadFile(this.#api, roomId, file);
        scope.files.remember(info);
        draft.attachments.add(info);
      } catch (err) {
        if (this.#draft === draft) $('room-error').textContent = `«${file.name}»: ${describeError(err)}`;
      } finally {
        draft.uploads--;
        this.#renderDraft();
      }
    }
  }

  // #renderDraft shows the open room's draft. Sending waits for uploads to
  // finish and for the previous send to be answered.
  #renderDraft() {
    const draft = this.#draft;
    const items = draft.attachments.items.map((info, index) =>
      el('li', {},
        el('span', { class: 'pending-file-label' }, `📎 ${info.filename} · ${formatSize(info.size)}`),
        el('button', {
          type: 'button',
          class: 'small pending-file-remove',
          title: `Убрать «${info.filename}»`,
          'aria-label': `Убрать «${info.filename}»`,
          onclick: (event) => {
            const focused = document.activeElement === event.currentTarget;
            draft.attachments.remove(info.file_id);
            this.#renderDraft();
            // Removing a focused control should not send keyboard users to
            // the start of the page. Select the next remaining draft file.
            if (focused) {
              const remaining = $('pending-files').querySelectorAll('button.pending-file-remove');
              (remaining[Math.min(index, remaining.length - 1)] ?? $('message-text')).focus();
            }
          },
        }, '×'),
      ),
    );
    if (draft.uploads) items.push(el('li', { class: 'hint' }, 'Загрузка…'));
    $('pending-files').replaceChildren(...items);
    this.#renderComposerState();
  }

  // Typing only updates controls, not the attachment list. Keep the same
  // send eligibility as #send, including attachment-only drafts, read-only
  // rooms and threads, and typing the next draft while a send is pending.
  #renderComposerState() {
    const draft = this.#draft;
    const readOnly = this.#thread ? isDeleted(this.#thread.timeline.thread(this.#thread.id)[0]) :
      this.#roomMode !== null && this.#roomMode !== 'plain';
    const input = $('message-text');
    const button = $('composer').querySelector('button[type="submit"]');
    const active = Boolean(this.#roomId) && !readOnly;
    const sending = active && this.#sending;
    const uploading = active && draft.uploads > 0;
    button.disabled = !active || sending || uploading || (!input.value.trim() && !draft.attachments.ids.length);
    const label = sending ? 'Отправляем…' : uploading ? 'Загрузка…' : 'Отправить';
    const status = sending ? 'Отправка сообщения…' : uploading ? 'Загрузка файлов…' : '';
    if (button.textContent !== label) button.textContent = label;
    button.setAttribute('aria-busy', String(sending || uploading));
    if ($('composer-status').textContent !== status) $('composer-status').textContent = status;
    input.disabled = readOnly;
    $('attach').disabled = readOnly || draft.attachments.full;
  }

  // Hiding is only presentation: keep the current room's query, results and
  // pending answer. The separate Clear action and account/room reset still
  // discard them. Do not expose a search control for encrypted rooms.
  #setSearchExpanded(expanded, focus = false) {
    const available = Boolean(this.#roomId) && this.#roomMode === 'plain';
    expanded = available && expanded;
    const toggle = $('toggle-message-search');
    const retained = !expanded && available && Boolean(this.#searchQuery || $('message-search-query').value.trim());
    $('message-search').hidden = !expanded;
    toggle.hidden = !available;
    toggle.setAttribute('aria-expanded', String(expanded));
    toggle.setAttribute('data-search-retained', String(retained));
    toggle.textContent = expanded ? 'Скрыть поиск' : 'Поиск';
    toggle.setAttribute('aria-label', expanded ? 'Скрыть поиск по сообщениям' :
      retained ? 'Поиск по сообщениям, сохранённый запрос' : 'Поиск по сообщениям');
    if (focus && available) (expanded ? $('message-search-query') : toggle).focus();
  }

  // #resetSearch clears the room's search panel and drops responses for a
  // previous room, query or signed-in user. Non-plain rooms never expose it.
  #resetSearch() {
    this.#searchVersion++;
    this.#searchNews = null;
    this.#searchQuery = '';
    this.#searchMode = 'prefix';
    this.#searchCursor = '';
    const form = $('message-search-form');
    const available = Boolean(this.#roomId) && this.#roomMode === 'plain';
    $('message-search-query').value = '';
    $('message-search-mode').value = 'prefix';
    $('message-search-query').disabled = !available;
    $('message-search-mode').disabled = !available;
    $('message-search-close').disabled = !available;
    form.querySelector('button[type="submit"]').disabled = !available;
    $('message-search-more').disabled = !available;
    form.hidden = !available;
    $('message-search-status').textContent = '';
    $('message-search-error').textContent = '';
    $('message-search-results').replaceChildren();
    $('message-search-more').hidden = true;
    this.#setSearchExpanded(false);
  }

  #searchCurrent(scope, roomId, version) {
    return scope.alive && this.#roomId === roomId && this.#roomMode === 'plain' && this.#searchVersion === version;
  }

  async #search() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    if (!scope.alive || !roomId || this.#roomMode !== 'plain' || $('message-search').hidden) return;
    const query = $('message-search-query').value.trim();
    if (!query) return;
    const mode = $('message-search-mode').value === 'phrase' ? 'phrase' : 'prefix';
    const version = ++this.#searchVersion;
    this.#searchQuery = query;
    this.#searchMode = mode;
    this.#searchCursor = '';
    const results = $('message-search-results');
    const more = $('message-search-more');
    results.replaceChildren();
    more.hidden = true;
    $('message-search-error').textContent = '';
    $('message-search-status').textContent = 'Поиск…';
    const news = new Map();
    this.#searchNews = news;
    try {
      const page = await searchMessages(this.#api, roomId, { query, mode, cursor: '' });
      if (!this.#searchCurrent(scope, roomId, version)) return;
      const messages = page.messages ?? [];
      if (!messages.length) {
        this.#searchCursor = '';
        $('message-search-status').textContent = 'Ничего не найдено';
        more.hidden = true;
        return;
      }
      const items = await this.#searchItems(scope, roomId, messages, news);
      if (!this.#searchCurrent(scope, roomId, version)) return;
      this.#searchCursor = page.next_cursor ?? '';
      results.replaceChildren(...items);
      $('message-search-status').textContent = items.length || this.#searchCursor ? '' : 'Ничего не найдено';
      more.hidden = !this.#searchCursor;
    } catch (err) {
      if (!this.#searchCurrent(scope, roomId, version)) return;
      $('message-search-status').textContent = '';
      if (err instanceof ApiError && err.status === 404) this.#workspace.lostRoom(roomId);
      else $('message-search-error').textContent = describeError(err);
    } finally {
      if (this.#searchNews === news) this.#searchNews = null;
    }
  }

  async #searchMore() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    if (!scope.alive || !roomId || this.#roomMode !== 'plain' || !this.#searchCursor || $('message-search').hidden) return;
    const query = this.#searchQuery;
    const mode = this.#searchMode;
    const cursor = this.#searchCursor;
    const version = ++this.#searchVersion;
    $('message-search-error').textContent = '';
    $('message-search-status').textContent = 'Поиск…';
    const news = new Map();
    this.#searchNews = news;
    try {
      const page = await searchMessages(this.#api, roomId, { query, mode, cursor });
      if (!this.#searchCurrent(scope, roomId, version)) return;
      const messages = page.messages ?? [];
      const items = messages.length ? await this.#searchItems(scope, roomId, messages, news) : [];
      if (!this.#searchCurrent(scope, roomId, version)) return;
      if (items.length) $('message-search-results').append(...items);
      this.#searchCursor = page.next_cursor ?? '';
      $('message-search-status').textContent = '';
      $('message-search-more').hidden = !this.#searchCursor;
    } catch (err) {
      if (!this.#searchCurrent(scope, roomId, version)) return;
      $('message-search-status').textContent = '';
      if (err instanceof ApiError && err.status === 404) this.#workspace.lostRoom(roomId);
      else $('message-search-error').textContent = describeError(err);
    } finally {
      if (this.#searchNews === news) this.#searchNews = null;
    }
  }

  // #searchItems shows found messages. The answer may predate changes that
  // were announced (news) or loaded while it was on its way, so each
  // message is shown in its newest known copy, and deleted ones not at all.
  async #searchItems(scope, roomId, messages, news) {
    const me = this.#workspace.me();
    await scope.profiles.getAll(messages.map((message) => message.sender_id).filter((id) => id !== me));
    const loaded = new Map((scope.timelines.get(roomId)?.messages ?? []).map((message) => [message.message_id, message]));
    const newest = (message) => [news.get(message.message_id), loaded.get(message.message_id)]
      .reduce((current, copy) => (copy && withRevision(current, copy)) || current, message);
    return messages.map(newest).filter((message) => !isDeleted(message)).map((message) => {
      const own = message.sender_id === me;
      const author = own ? 'вы' : scope.profiles.name(message.sender_id) ?? 'удалённый пользователь';
      return el('li', {
        class: 'search-result',
        'data-sequence': message.sequence,
        'data-message-id': message.message_id,
        'data-revision': revisionOf(message),
      },
        el('button', {
          type: 'button',
          class: 'search-result-button',
          'data-sequence': message.sequence,
          onclick: () => this.#openSearchResult(scope, roomId, message.sequence),
        },
          el('span', { class: 'search-result-meta' },
            el('span', { class: 'search-result-author' }, author),
            el('time', { datetime: message.created_at }, formatClock(message.created_at)),
          ),
          message.text ? el('span', { class: 'search-result-text' }, message.text) : null,
        ),
      );
    });
  }

  // #updateSearchResult keeps search results current with a copy of a
  // message from an event, an answer or a reread: a shown result now, and
  // one in a search answer on its way once it arrives.
  #updateSearchResult(copy) {
    const news = this.#searchNews;
    if (news && revisionOf(copy) > revisionOf(news.get(copy.message_id))) news.set(copy.message_id, copy);
    for (const item of $('message-search-results').children) {
      if (item.dataset.messageId !== copy.message_id) continue;
      this.#refreshResult(item, copy);
      return;
    }
  }

  // #followLoaded keeps shown search results current with the loaded copies
  // of their messages, such as those a reconnect rereads.
  #followLoaded(messages) {
    const items = [...$('message-search-results').children];
    if (!items.length) return;
    const loaded = new Map(messages.map((message) => [message.message_id, message]));
    for (const item of items) {
      const copy = loaded.get(item.dataset.messageId);
      if (copy) this.#refreshResult(item, copy);
    }
  }

  // #refreshResult shows a newer copy of a found message: an edit replaces
  // its text, and a deletion removes it, as a new search would.
  #refreshResult(item, copy) {
    if (!(revisionOf(copy) > Number(item.dataset.revision ?? 0))) return;
    if (isDeleted(copy)) {
      item.remove();
      return;
    }
    item.setAttribute('data-revision', String(revisionOf(copy)));
    const button = item.querySelector('button.search-result-button');
    button?.querySelector('span.search-result-text')?.remove();
    if (copy.text) button?.append(el('span', { class: 'search-result-text' }, copy.text));
  }

  #clearSearch() {
    this.#searchVersion++;
    this.#searchNews = null;
    this.#searchQuery = '';
    this.#searchMode = 'prefix';
    this.#searchCursor = '';
    $('message-search-query').value = '';
    $('message-search-mode').value = 'prefix';
    $('message-search-status').textContent = '';
    $('message-search-error').textContent = '';
    $('message-search-results').replaceChildren();
    $('message-search-more').hidden = true;
    const expanded = !$('message-search').hidden;
    this.#setSearchExpanded(expanded, expanded);
  }

  // #openSearchResult shows the page that starts at a found message. It
  // replaces the loaded ones, which may end an edit (#draftInTheWay).
  async #openSearchResult(scope, roomId, sequence) {
    if (!this.#isOpen(scope, roomId) || this.#roomMode !== 'plain' || this.#draftInTheWay()) return;
    const version = ++this.#searchVersion;
    await this.#guard(scope, roomId, async () => {
      const page = await fetchContext(this.#api, roomId, sequence);
      if (!this.#searchCurrent(scope, roomId, version)) return;
      const timeline = this.#timeline(scope, roomId);
      if (!this.#canSwitch()) return;
      this.#threadVersion++;
      if (this.#thread) {
        timeline.forgetThread();
        this.#switchDraft(null);
      }
      applyContext(timeline, sequence, page);
      this.#highlightedSequence = sequence;
      const root = page.messages.find(m => m.sequence === sequence)?.thread_root_id;
      if (root) {
        await this.#openThread(scope, roomId, root);
        if (this.#thread) return;
      }
      await this.#render(scope, roomId);
    });
  }

  async #loadOlder() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    if (!roomId) return;
    if (this.#thread) return this.#olderReplies(scope, roomId, this.#thread);
    await this.#guard(scope, roomId, async () => {
      await loadOlder(this.#api, roomId, this.#timeline(scope, roomId));
      await this.#render(scope, roomId, { keepOffset: true });
    });
  }

  // #send stores the composer's message. While a send is under way further
  // sends are ignored, but the draft can still change: the answer removes
  // only what was sent. A failed send keeps the draft and its
  // client_message_id, so retrying cannot store the message twice.
  async #send() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    const draft = this.#draft;
    const attachmentIds = draft.attachments.ids;
    const typed = $('message-text').value;
    // The server rejects whitespace-only text; with attachments the text may
    // be empty instead.
    const text = typed.trim() ? typed : '';
    if (!roomId || this.#roomMode !== 'plain' || this.#sending || draft.uploads || (!text && !attachmentIds.length)) return;

    if (this.#thread && isDeleted(this.#thread.timeline.thread(this.#thread.id)[0])) return;
    const prepared = draft.outbox.prepare(text, attachmentIds, this.#thread?.id);
    const sendButton = $('composer').querySelector('button[type="submit"]');
    const input = $('message-text');
    const restoreComposerFocus = document.activeElement === sendButton || document.activeElement === input;
    // Clear only the previous send error of this draft when trying again,
    // not unrelated upload, edit or room warnings.
    if (draft.sendError && $('room-error').textContent === draft.sendError) $('room-error').textContent = '';
    draft.sendError = null;
    this.#setSending(true);
    await this.#guard(scope, roomId, async () => {
      const message = await sendMessage(this.#api, roomId, prepared);
      if (!scope.alive) return;
      draft.outbox.sent();
      draft.attachments.remove(...attachmentIds);
      if (this.#draft === draft) {
        if ($('message-text').value === typed) $('message-text').value = '';
        this.#renderDraft();
      }
      const timeline = this.#timeline(scope, roomId);
      // Someone else wrote meanwhile: fetch what is missing first.
      if (timeline.apply(message) === 'gap') await catchUp(this.#api, roomId, timeline);
      this.#workspace.touch(roomId, message.created_at);
      await this.#render(scope, roomId, { stick: true });
    }, (err) => {
      draft.sendError = describeError(err);
      return draft.sendError;
    });
    this.#setSending(false);
    // A disabled send button can lose focus in a real browser. Restore the
    // composer only if the user did not move to another control or room.
    const focused = document.activeElement;
    if (restoreComposerFocus && this.#isOpen(scope, roomId) && this.#draft === draft && !input.disabled &&
      (!focused || focused === document.body || focused === sendButton)) input.focus();
  }

  #setSending(sending) {
    this.#sending = sending;
    this.#renderDraft();
  }
}
