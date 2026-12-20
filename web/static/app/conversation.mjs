// The open room: its messages with their attachments and reactions, and the
// composer.

import {
  Outbox, applyContext, catchUp, fetchContext, loadLatest, loadOlder, resync, searchMessages, sendMessage, setReaction,
} from './chat.mjs';
import { el, formatClock } from './dom.mjs';
import { describeError } from './errors.mjs';
import { Attachments, downloadFile, fileProblem, formatSize, uploadFile } from './files.mjs';
import { ApiError } from './http.mjs';
import { REACTIONS, reactionInfo, shownReactions, withAggregate, withEvent } from './reactions.mjs';
import { Timeline } from './timeline.mjs';

const $ = (id) => document.getElementById(id);

// A conversation scrolled to within this distance of its end follows new
// messages; otherwise the reader's position is kept.
const STICK_TO_BOTTOM_PX = 48;

// A draft is the message being written in the open room: its outbox, the
// files attached to it and the number of uploads under way. Files belong to
// the room they were uploaded to, so every opened room starts a new draft;
// files never sent stay on the server unreferenced (docs/media/files.md).
const newDraft = () => ({ outbox: new Outbox(), attachments: new Attachments(), uploads: 0 });

export class Conversation {
  #api;
  #workspace;
  #roomId = null; // the open room
  #roomMode = null;
  #draft = newDraft();
  #sending = false;
  #downloadUrl = null; // object URL of the latest download
  #previewUrls = new Set();
  #renderVersion = 0;
  #searchVersion = 0;
  #searchQuery = '';
  #searchMode = 'prefix';
  #searchCursor = '';
  #highlightedSequence = null;
  #picking = null; // message_id whose reaction picker is open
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
    $('message-text').addEventListener('keydown', (event) => {
      if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
        event.preventDefault();
        this.#send();
      }
    });
    $('load-older').addEventListener('click', () => this.#loadOlder());
    $('attach').addEventListener('click', () => $('file-input').click());
    $('file-input').addEventListener('change', (event) => {
      const files = [...event.currentTarget.files];
      event.currentTarget.value = '';
      this.#upload(files);
    });
    $('message-search-mode').value = 'prefix';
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
    this.#clear();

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
    if (this.#isOpen(scope, roomId) && this.#roomMode === 'plain') $('message-text').focus();
  }

  close() {
    this.#roomId = null;
    this.#roomMode = null;
    this.#clear();
  }

  #clear() {
    this.#renderVersion++;
    this.#highlightedSequence = null;
    this.#picking = null;
    this.#draft = newDraft();
    this.#renderDraft();
    this.#revokeDownload();
    this.#revokePreviews();
    $('message-list').replaceChildren();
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

  #timeline(scope, roomId) {
    if (!scope.timelines.has(roomId)) scope.timelines.set(roomId, new Timeline());
    return scope.timelines.get(roomId);
  }

  // #guard runs work for a room. A 404 means the user lost access to it;
  // other errors are shown while the room is open. Nothing happens once the
  // scope has ended.
  async #guard(scope, roomId, action) {
    try {
      return await action();
    } catch (err) {
      if (!scope.alive) return undefined;
      if (err instanceof ApiError && err.status === 404) this.#workspace.lostRoom(roomId);
      else if (this.#isOpen(scope, roomId)) $('room-error').textContent = describeError(err);
      return undefined;
    }
  }

  async #render(scope, roomId, { stick = false, keepOffset = false } = {}) {
    const timeline = this.#timeline(scope, roomId);
    const messages = timeline.messages;
    const me = this.#workspace.me();
    await scope.profiles.getAll(messages.map((m) => m.sender_id).filter((id) => id !== me));
    try {
      await scope.files.getAll(messages.flatMap((m) => m.attachment_ids ?? []));
    } catch {
      // Attachments without metadata are still shown and downloadable.
    }
    if (!this.#isOpen(scope, roomId)) return;

    this.#renderVersion++;
    this.#revokePreviews();
    const box = $('messages');
    const fromBottom = box.scrollHeight - box.scrollTop;
    const atBottom = fromBottom - box.clientHeight < STICK_TO_BOTTOM_PX;

    $('message-list').replaceChildren(...messages.map((message) => this.#messageItem(scope, message, me)));
    $('load-older').hidden = !timeline.olderCursor;

    if (keepOffset) box.scrollTop = box.scrollHeight - fromBottom;
    else if (stick || atBottom) box.scrollTop = box.scrollHeight;
  }

  #messageItem(scope, message, me) {
    const own = message.sender_id === me;
    const author = own ? 'вы' : scope.profiles.name(message.sender_id) ?? 'удалённый пользователь';
    const classes = ['message'];
    if (own) classes.push('own');
    if (message.sequence === this.#highlightedSequence) classes.push('highlighted');
    const plain = this.#roomMode === 'plain';
    return el('li', { class: classes.join(' '), 'data-sequence': message.sequence },
      el('div', { class: 'message-meta' },
        el('span', { class: 'message-author', title: author }, author),
        el('time', { datetime: message.created_at }, formatClock(message.created_at)),
      ),
      !plain
        ? el('p', { class: 'message-encrypted' }, 'Зашифрованное сообщение недоступно. Обновите Vault Chat.')
        : message.text ? el('p', { class: 'message-text' }, message.text) : null,
      message.attachment_ids?.length && plain
        ? el('ul', { class: 'attachments' }, message.attachment_ids.map((id) => el('li', {}, this.#attachmentItem(scope, id))))
        : null,
      // Reactions would disclose what MLS protects; encrypted rooms have none.
      plain ? this.#reactionBar(scope, message) : null,
    );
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
          'aria-pressed': String(me),
          title: `${label}: ${me ? 'снять реакцию' : 'поставить реакцию'}`,
          onclick: press(reaction),
        }, `${glyph} ${count}`);
      }),
      el('button', {
        type: 'button',
        class: 'reaction-add',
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
  // presses are harmless, since both requests are idempotent.
  async #react(scope, roomId, messageId, reaction, reacted) {
    if (!this.#isOpen(scope, roomId) || this.#roomMode !== 'plain') return;
    $('room-error').textContent = '';
    if (this.#picking !== null) {
      this.#picking = null;
      await this.#render(scope, roomId);
    }
    await this.#guard(scope, roomId, async () => {
      const aggregate = await setReaction(this.#api, roomId, messageId, reaction, reacted);
      if (!scope.alive) return;
      const timeline = scope.timelines.get(roomId);
      if (timeline?.update(messageId, (message) => withAggregate(message, aggregate))) await this.#render(scope, roomId);
    });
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
    const items = draft.attachments.items.map((info) =>
      el('li', {},
        `📎 ${info.filename} · ${formatSize(info.size)}`,
        el('button', {
          type: 'button',
          class: 'small',
          title: 'Убрать',
          onclick: () => {
            draft.attachments.remove(info.file_id);
            this.#renderDraft();
          },
        }, '×'),
      ),
    );
    if (draft.uploads) items.push(el('li', { class: 'hint' }, 'Загрузка…'));
    const readOnly = this.#roomMode !== null && this.#roomMode !== 'plain';
    $('pending-files').replaceChildren(...items);
    $('composer').querySelector('button[type="submit"]').disabled = readOnly || this.#sending || draft.uploads > 0;
    $('message-text').disabled = readOnly;
    $('attach').disabled = readOnly || draft.attachments.full;
  }

  // #resetSearch clears the room's search panel and drops responses for a
  // previous room, query or signed-in user. Non-plain rooms never expose it.
  #resetSearch() {
    this.#searchVersion++;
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
  }

  #searchCurrent(scope, roomId, version) {
    return scope.alive && this.#roomId === roomId && this.#roomMode === 'plain' && this.#searchVersion === version;
  }

  async #search() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    if (!scope.alive || !roomId || this.#roomMode !== 'plain') return;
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
      const items = await this.#searchItems(scope, roomId, messages);
      if (!this.#searchCurrent(scope, roomId, version)) return;
      this.#searchCursor = page.next_cursor ?? '';
      results.replaceChildren(...items);
      $('message-search-status').textContent = '';
      more.hidden = !this.#searchCursor;
    } catch (err) {
      if (!this.#searchCurrent(scope, roomId, version)) return;
      $('message-search-status').textContent = '';
      if (err instanceof ApiError && err.status === 404) this.#workspace.lostRoom(roomId);
      else $('message-search-error').textContent = describeError(err);
    }
  }

  async #searchMore() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    if (!scope.alive || !roomId || this.#roomMode !== 'plain' || !this.#searchCursor) return;
    const query = this.#searchQuery;
    const mode = this.#searchMode;
    const cursor = this.#searchCursor;
    const version = ++this.#searchVersion;
    $('message-search-error').textContent = '';
    $('message-search-status').textContent = 'Поиск…';
    try {
      const page = await searchMessages(this.#api, roomId, { query, mode, cursor });
      if (!this.#searchCurrent(scope, roomId, version)) return;
      const messages = page.messages ?? [];
      const items = messages.length ? await this.#searchItems(scope, roomId, messages) : [];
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
    }
  }

  async #searchItems(scope, roomId, messages) {
    const me = this.#workspace.me();
    await scope.profiles.getAll(messages.map((message) => message.sender_id).filter((id) => id !== me));
    return messages.map((message) => {
      const own = message.sender_id === me;
      const author = own ? 'вы' : scope.profiles.name(message.sender_id) ?? 'удалённый пользователь';
      return el('li', { class: 'search-result', 'data-sequence': message.sequence },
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

  #clearSearch() {
    this.#searchVersion++;
    this.#searchQuery = '';
    this.#searchMode = 'prefix';
    this.#searchCursor = '';
    $('message-search-query').value = '';
    $('message-search-mode').value = 'prefix';
    $('message-search-status').textContent = '';
    $('message-search-error').textContent = '';
    $('message-search-results').replaceChildren();
    $('message-search-more').hidden = true;
  }

  async #openSearchResult(scope, roomId, sequence) {
    if (!this.#isOpen(scope, roomId) || this.#roomMode !== 'plain') return;
    const version = ++this.#searchVersion;
    await this.#guard(scope, roomId, async () => {
      const page = await fetchContext(this.#api, roomId, sequence);
      if (!this.#searchCurrent(scope, roomId, version)) return;
      const timeline = this.#timeline(scope, roomId);
      applyContext(timeline, sequence, page);
      this.#highlightedSequence = sequence;
      await this.#render(scope, roomId);
    });
  }

  async #loadOlder() {
    const scope = this.#workspace.scope();
    const roomId = this.#roomId;
    if (!roomId) return;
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

    const prepared = draft.outbox.prepare(text, attachmentIds);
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
    });
    this.#setSending(false);
  }

  #setSending(sending) {
    this.#sending = sending;
    this.#renderDraft();
  }
}
