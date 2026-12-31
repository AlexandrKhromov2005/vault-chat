// Unmounted one-shot owner consent view. A future trusted launch adapter may
// create this view for the current owner; no URL parsing or application mount
// here. Opening a preview never confirms consent or connects a client.
import { el } from './dom.mjs';
import { MCPBoundOwnerReview } from './mcp-owner-review.mjs';

const VIEW_CLASS = 'mcp-bound-owner-view';
const STATUS = Object.freeze({
  pending: 'Запрос согласия ожидает завершения. Клиент ещё не подключён.',
  password_verified: 'Пароль проверен. Клиент ещё не подключён.',
  ready: 'Запрос не завершён. Повторная отправка пароля недоступна.',
  claimed: 'Запрос обрабатывается. Клиент ещё не подключён.',
  cancelled: 'Запрос отменён сервером. Клиент не подключён.',
  expired: 'Срок запроса истёк. Клиент не подключён.',
});
// Keep unusual control/bidi characters visible as escapes rather than letting
// externally derived identity strings reorder or conceal adjacent labels.
const visible = (text) => text.replace(/\p{C}/gu, (ch) => `\\u{${ch.codePointAt(0).toString(16)}}`);
const field = (label, value) => [el('dt', {}, label), el('dd', {}, el('bdi', {}, visible(value)))];

export class MCPBoundOwnerView {
  #host;
  #session;
  #generation;
  #client;
  #handle = null;
  #state = 'idle';
  #busy = false;
  #consumed = false;
  #heading;
  #details;
  #notice;
  #password;
  #passwordLabel;
  #confirm;
  #decline;
  #status;
  #changed;
  #addedLayoutClass;

  constructor({ host, session, fetchFn }) {
    this.#host = host;
    const classes = host.className.split(/\s+/).filter(Boolean);
    this.#addedLayoutClass = !classes.includes(VIEW_CLASS);
    if (this.#addedLayoutClass) host.className = [...classes, VIEW_CLASS].join(' ');
    this.#session = session;
    this.#generation = session.generation;
    this.#client = new MCPBoundOwnerReview({ session, fetchFn });
    this.#heading = el('h2', { tabindex: '-1' }, 'Доступ MCP-клиента');
    this.#details = el('dl');
    this.#notice = el('p', { role: 'status', tabindex: '-1' });
    this.#password = el('input', { type: 'password', autocomplete: 'off', disabled: true });
    this.#passwordLabel = el('label', { hidden: true }, 'Текущий пароль', this.#password);
    // No native form submission, implicit Enter action or persisted form
    // fields. Only the explicit button (pointer or keyboard) can confirm.
    this.#confirm = el('button', { type: 'button', disabled: true, hidden: true,
      onclick: () => { void this.#doConfirm(); } }, 'Подтвердить согласие');
    this.#decline = el('button', { type: 'button', onclick: () => this.#close() }, 'Отказаться локально');
    this.#status = el('button', { type: 'button', disabled: true, hidden: true,
      onclick: () => { void this.#checkStatus(); } }, 'Проверить состояние');
    this.#host.replaceChildren(this.#heading, this.#details, this.#notice,
      this.#passwordLabel, this.#confirm, this.#decline, this.#status);
    this.#changed = () => { if (!this.#sameSession()) this.#end('Сессия изменена. Начните новый просмотр условий.'); };
    session.addEventListener('signedin', this.#changed);
    session.addEventListener('signedout', this.#changed);
  }

  #sameSession() {
    return this.#session.generation === this.#generation && Boolean(this.#session.user);
  }

  #current() {
    if (this.#state === 'closed') return false;
    if (this.#sameSession()) return true;
    this.#end('Сессия изменена. Начните новый просмотр условий.');
    return false;
  }

  #discard(handle) {
    if (handle) {
      try { this.#client.discard(handle); } catch { /* stale session: client already burns challenge */ }
    }
  }

  #end(message) {
    if (this.#state === 'closed') return;
    this.#state = 'closed';
    this.#discard(this.#handle);
    this.#handle = null;
    this.#password.value = '';
    this.#password.disabled = this.#confirm.disabled = this.#status.disabled = true;
    this.#passwordLabel.hidden = this.#confirm.hidden = this.#status.hidden = this.#decline.hidden = true;
    this.#details.replaceChildren();
    this.#session.removeEventListener('signedin', this.#changed);
    this.#session.removeEventListener('signedout', this.#changed);
    this.#notice.textContent = message;
    this.#notice.focus();
  }

  #close() {
    const message = this.#consumed
      ? 'Просмотр закрыт. Запрос мог быть обработан сервером; это не отмена запроса.'
      : 'Вы отказались локально. Подтверждение не отправлено; серверный просмотр не отменён.';
    this.#end(message);
  }

  // One trusted launch, one preview. No retries, fallback, renewal or AS
  // handoff. The actual owner chooses whether to confirm the displayed terms.
  async open(proposal) {
    if (this.#state !== 'idle' || !this.#current()) return;
    this.#state = 'loading';
    this.#notice.textContent = 'Проверяем условия доступа…';
    this.#heading.focus();
    try {
      const handle = await this.#client.prepare(proposal);
      if (!this.#current()) { this.#discard(handle); return; }
      this.#handle = handle;
      const s = handle.snapshot;
      this.#details.replaceChildren(...field('Агент', s.agent_id), ...field('Поставщик авторизации', s.issuer),
        ...field('Внешняя учётная запись', s.subject), ...field('Клиент', s.client_id), ...field('Ресурс', s.resource),
        el('dt', {}, 'Разрешённые комнаты'), el('dd', {}, el('ul', {}, s.room_ids.map((room) => el('li', {}, room)))),
        ...field('Доступ', 'Только чтение (mcp:read): список комнат; без отправки сообщений'),
        ...field('Срок доступа (UTC)', s.grant_expires_at), ...field('Подтвердить до (UTC)', handle.expires_at));
      this.#state = 'ready';
      this.#notice.textContent = 'Проверьте условия. Для согласия введите пароль и нажмите «Подтвердить согласие».';
      this.#passwordLabel.hidden = this.#confirm.hidden = false;
      this.#password.disabled = this.#confirm.disabled = false;
      this.#heading.focus();
    } catch {
      if (this.#current()) this.#end('Не удалось проверить условия. Подтверждение не отправлено.');
    }
  }

  async #doConfirm() {
    if (this.#state !== 'ready' || !this.#current()) return;
    const password = this.#password.value;
    if (!password || new TextEncoder().encode(password).length > 128) {
      this.#password.value = '';
      this.#notice.textContent = 'Введите текущий пароль (не более 128 байт).';
      this.#password.focus();
      return;
    }
    // Consume UI action/password synchronously before network or token
    // refresh. A lost response must never enable another password action.
    this.#state = 'consumed';
    this.#consumed = this.#busy = true;
    this.#password.value = '';
    this.#password.disabled = this.#confirm.disabled = true;
    this.#passwordLabel.hidden = this.#confirm.hidden = true;
    this.#decline.textContent = 'Закрыть просмотр';
    this.#notice.textContent = 'Подтверждаем запрос…';
    this.#notice.focus();
    try {
      const result = await this.#client.confirm(this.#handle, password);
      if (this.#current()) this.#notice.textContent = STATUS[result.state];
    } catch {
      if (this.#current()) this.#notice.textContent = 'Не удалось подтвердить состояние. Проверьте его отдельным запросом; пароль не отправляйте повторно.';
    } finally {
      if (this.#current()) {
        this.#busy = false;
        this.#status.hidden = this.#status.disabled = false;
        this.#notice.focus();
      }
    }
  }

  async #checkStatus() {
    if (this.#state !== 'consumed' || this.#busy || !this.#current()) return;
    this.#busy = this.#status.disabled = true;
    try {
      const result = await this.#client.status(this.#handle);
      if (this.#current()) this.#notice.textContent = STATUS[result.state];
    } catch {
      if (this.#current()) this.#notice.textContent = 'Не удалось проверить состояние. Клиент не подтверждён как подключённый.';
    } finally {
      if (this.#current()) {
        this.#busy = this.#status.disabled = false;
        this.#notice.focus();
      }
    }
  }

  dispose() {
    this.#end('Просмотр закрыт.');
    this.#host.replaceChildren();
    if (this.#addedLayoutClass) this.#host.className = this.#host.className.split(/\s+/)
      .filter((name) => name && name !== VIEW_CLASS).join(' ');
  }
}
