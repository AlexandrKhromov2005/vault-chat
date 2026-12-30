// Email links remain in memory until an explicit form submission. Neither
// opening a link nor inspecting account settings consumes a one-time token.
import { requestJSON } from './http.mjs';
import { describeError } from './errors.mjs';
import { DeviceIdentity } from './device-identity.mjs';

const $ = (id) => document.getElementById(id);
const ACTIONS = {
  'verify-email': {
    path: '/api/v1/auth/email/verification/confirm', title: 'Подтвердить email',
    description: 'Нажмите кнопку, чтобы подтвердить email аккаунта.',
    success: 'Email подтверждён. Теперь можно войти в аккаунт.',
  },
  'reset-password': {
    path: '/api/v1/auth/password/reset/confirm', title: 'Новый пароль',
    description: 'Введите новый пароль. После сохранения войдите заново на своих устройствах.',
    success: 'Пароль изменён. Войдите с новым паролем.',
  },
  'confirm-email-change': {
    path: '/api/v1/auth/email/change/confirm', title: 'Подтвердить смену email',
    description: 'Нажмите кнопку, чтобы сохранить новый email. После этого потребуется войти заново.',
    success: 'Email изменён. Войдите с новым адресом.',
  },
};
const SENT = 'Если данные подходят и отправка доступна, письмо со ссылкой придёт на указанный email.';
const BAD_LINK = 'Ссылка недействительна, уже использована или срок её действия истёк. Запросите новое письмо.';

// consumeEmailLink rejects duplicate or mixed-purpose fragments, and removes
// recognized fragments even when malformed. Tokens never enter page markup.
export function consumeEmailLink(location, history) {
  const fragment = location.hash?.slice(1) ?? '';
  const params = new URLSearchParams(fragment);
  const recognized = [...params.keys()].filter((key) => Object.hasOwn(ACTIONS, key));
  if (!recognized.length) return null;
  history.replaceState(history.state ?? null, '', `${location.pathname || '/'}${location.search || ''}`);
  const entries = [...params];
  if (entries.length !== 1) return { invalid: true };
  const [purpose, token] = entries[0];
  if (!token || token.length > 512 || /[\s\u0000-\u001f\u007f]/u.test(token)) return { invalid: true };
  return { purpose, token };
}

function failure(err, purpose = null) {
  if (err.code === 'email_verification_required') return 'Подтвердите email по ссылке из письма, затем войдите. Ниже можно запросить новое письмо.';
  if (purpose && err.code === 'invalid_email_action') return BAD_LINK;
  if (purpose === 'reset-password' && err.code === 'invalid_argument') return 'Проверьте новый пароль: минимум 8 символов, латинская буква и цифра. Если пароль длинный, сократите его.';
  if (purpose && !['network', 'rate_limited', 'unavailable', 'timeout'].includes(err.code)) return 'Не удалось подтвердить действие. Повторите позже.';
  if (err.code === 'unauthenticated') return 'Неверный email или пароль.';
  return describeError(err);
}

export class AccountSecurity {
  #api;
  #session;
  #device;
  #fetchFn;
  #link;
  #proofGeneration = 0;
  #scope = 0;
  #load = 0;
  #deviceBusy = false;
  #account = null;

  constructor({
    api, session, fetchFn, location = window.location, history = window.history,
    deviceIdentity = null,
  }) {
    this.#api = api;
    this.#session = session;
    this.#device = deviceIdentity ?? new DeviceIdentity({ api, session });
    this.#fetchFn = fetchFn;
    this.#readLink(location, history);
    window.addEventListener('hashchange', () => this.#readLink(location, history));
    this.#bind($('login-form'), (form) => session.login(form.elements.email.value, form.elements.password.value));
    this.#bind($('register-form'), (form) => session.register(
      form.elements.email.value, form.elements.username.value, form.elements.password.value, form.elements.invitation_token.value,
    ), (registered) => {
      if (registered?.verification_required) {
        this.#showTab('login');
        $('auth-notice').textContent = 'Аккаунт создан. Подтвердите email по ссылке из письма, затем войдите.';
        $('verification-help').open = true;
      }
    });
    this.#bind($('password-reset-request-form'), (form) => this.#public('/api/v1/auth/password/reset/request', {
      email: form.elements.email.value,
    }), () => { $('auth-notice').textContent = SENT; });
    this.#bind($('verification-request-form'), (form) => this.#public('/api/v1/auth/email/verification/request', {
      email: form.elements.email.value, password: form.elements.password.value,
    }), () => { $('auth-notice').textContent = SENT; });
    this.#bind($('settings-verify-form'), (form) => this.#public('/api/v1/auth/email/verification/request', {
      email: this.#account?.email, password: form.elements.password.value,
    }), () => { $('settings-notice').textContent = SENT; }, 'settings');
    this.#bind($('email-change-form'), (form) => api.call('POST', '/api/v1/auth/email/change/request', {
      body: { password: form.elements.password.value, new_email: form.elements.new_email.value },
    }), () => { $('settings-notice').textContent = SENT; }, 'settings');
    this.#bind($('email-action-form'), (form) => {
      if (!this.#link?.token) return Promise.reject({ code: 'invalid_email_action', status: 400 });
      const body = { token: this.#link.token };
      if (this.#link.purpose === 'reset-password') body.password = form.elements.password.value;
      return this.#public(ACTIONS[this.#link.purpose].path, body);
    }, (result) => this.#completed(result), 'email-action');
    for (const tab of ['login', 'register']) {
      const button = $(`show-${tab}`);
      button.addEventListener('click', () => this.#showTab(tab));
      button.addEventListener('keydown', (event) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const next = event.key === 'Home' ? 'login' : event.key === 'End' ? 'register' : tab === 'login' ? 'register' : 'login';
        this.#showTab(next);
        $(`show-${next}`).focus();
      });
    }
    $('show-password-reset').addEventListener('click', () => {
      this.#showTab('reset');
      $('password-reset-request-form').elements.email.focus();
    });
    $('back-to-login').addEventListener('click', () => {
      this.#showTab('login');
      $('login-form').elements.email.focus();
    });
    $('account-settings-toggle').addEventListener('click', () => {
      if (!session.user) return;
      const open = $('account-settings').hidden;
      $('account-settings').hidden = !open;
      $('account-settings-toggle').setAttribute('aria-expanded', String(open));
      if (open) this.refresh();
    });
    $('settings-refresh').addEventListener('click', () => this.refresh());
    $('device-identity-setup').addEventListener('click', () => this.#deviceSetup());
    $('device-identity-forget').addEventListener('click', () => this.#deviceForget());
    session.addEventListener('signedin', () => this.#sessionChanged());
    session.addEventListener('signedout', () => this.#sessionChanged());
  }

  #public(path, body) {
    return requestJSON(this.#fetchFn, 'POST', path, { body });
  }

  #authBusy(form, busy) {
    const button = form.querySelector('button[type="submit"]');
    const pending = button.getAttribute('data-busy-label');
    if (!pending) return null;
    if (!button.hasAttribute('data-idle-label')) button.setAttribute('data-idle-label', button.textContent);
    form.setAttribute('aria-busy', String(busy));
    button.textContent = busy ? pending : button.getAttribute('data-idle-label');
    return pending;
  }

  #bind(form, action, done, area = 'auth') {
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = form.querySelector('button[type="submit"]');
      if (button.disabled) return;
      const scope = this.#scope;
      const generation = this.#session.generation;
      const proofGeneration = this.#proofGeneration;
      const current = () => this.#scope === scope && this.#session.generation === generation &&
        (area !== 'email-action' || this.#proofGeneration === proofGeneration);
      const submittingFocus = document.activeElement;
      button.disabled = true;
      const pendingLabel = area === 'auth' ? this.#authBusy(form, true) : null;
      $(`${area}-error`).textContent = '';
      $(`${area}-notice`).textContent = pendingLabel ?? '';
      try {
        const result = await action(form);
        if (!current()) return;
        form.reset();
        button.disabled = false;
        done?.(result);
      } catch (err) {
        if (!current()) return;
        $(`${area}-error`).textContent = failure(err, area === 'email-action' ? this.#link?.purpose ?? 'link' : null);
        if (err.code === 'email_verification_required') {
          $('verification-help').open = true;
          $('verification-request-form').elements.email.value = form.elements.email.value;
        }
        // Bring a public-auth error into view only when the user has not moved
        // to another task/form while the request was in flight. No field is
        // marked invalid for a general server or credentials error.
        const focused = document.activeElement;
        if (area === 'auth' && !form.hidden && form.closest('details')?.open !== false &&
          (!submittingFocus || submittingFocus === document.body || submittingFocus.closest('form') === form) &&
          (!focused || focused === document.body || focused === submittingFocus || focused.closest('form') === form)) {
          $('auth-error').focus();
        }
      } finally {
        if (current()) {
          for (const input of form.querySelectorAll('input[type="password"]')) input.value = '';
          button.disabled = false;
          if (pendingLabel !== null) {
            this.#authBusy(form, false);
            if ($('auth-notice').textContent === pendingLabel) $('auth-notice').textContent = '';
          }
        }
      }
    });
  }

  #showTab(tab) {
    $('auth-tabs').hidden = tab === 'reset';
    $('login-form').hidden = $('login-panel').hidden = tab !== 'login';
    $('register-form').hidden = $('register-panel').hidden = tab !== 'register';
    $('password-reset-request-form').hidden = tab !== 'reset';
    $('show-password-reset').hidden = tab !== 'login';
    $('back-to-login').hidden = tab !== 'reset';
    for (const name of ['login', 'register']) {
      $(`show-${name}`).setAttribute('aria-selected', String(tab === name));
      $(`show-${name}`).setAttribute('tabindex', tab === name ? '0' : '-1');
    }
    $('auth-error').textContent = '';
    $('auth-notice').textContent = '';
  }

  #readLink(location, history) {
    const link = consumeEmailLink(location, history);
    if (!link) return;
    this.#proofGeneration++;
    this.#link = link;
    this.#showLink();
  }

  #showLink() {
    if (!this.#link) return;
    $('email-action').hidden = false;
    const form = $('email-action-form');
    form.reset();
    form.hidden = false;
    form.elements.password.required = false;
    $('email-action-submit').disabled = false;
    $('reset-password-field').hidden = true;
    for (const id of ['email-action-description', 'email-action-notice', 'email-action-error']) $(id).textContent = '';
    if (this.#link.invalid) {
      $('email-action-title').textContent = 'Ссылка недействительна';
      $('email-action-error').textContent = BAD_LINK;
      $('email-action-form').hidden = true;
      return;
    }
    const action = ACTIONS[this.#link.purpose];
    $('email-action-title').textContent = action.title;
    $('email-action-description').textContent = action.description;
    $('email-action-submit').textContent = action.title;
    const reset = this.#link.purpose === 'reset-password';
    $('reset-password-field').hidden = !reset;
    $('email-action-form').elements.password.required = reset;
  }

  #completed(result) {
    const purpose = this.#link.purpose;
    this.#link = null;
    if (purpose !== 'verify-email' && result?.user_id && result.user_id === this.#session.user?.id) this.#session.forget();
    $('email-action-form').hidden = true;
    $('email-action-notice').textContent = ACTIONS[purpose].success;
    if (purpose === 'verify-email' && this.#session.user && !$('account-settings').hidden) this.refresh();
  }

  #deviceErrorText(code) {
    switch (code) {
      case 'unsupported':
        return 'Браузер не поддерживает локальную идентичность шифрования.';
      case 'revocation_pending':
        return 'Локальный ключ удалён, но отзыв на сервере не подтверждён и ожидает повтора.';
      case 'network':
        return 'Нет связи с сервером. Локальный ключ сохранён; повторите позже.';
      case 'timeout':
        return 'Сервер не ответил вовремя. Локальный ключ сохранён; повторите позже.';
      case 'unavailable':
        return 'Сервис временно недоступен. Локальный ключ сохранён; повторите позже.';
      case 'rate_limited':
        return 'Слишком много запросов. Повторите позже.';
      case 'key_conflict':
        return 'На сервере уже зарегистрирован другой ключ для этой идентичности шифрования. Локальный ключ не заменён.';
      case 'remote_revoked':
        return 'Идентичность шифрования отозвана на сервере. Локальный ключ не заменяется автоматически.';
      case 'remote_missing':
        return 'На сервере не найдена зарегистрированная идентичность. Локальный ключ не заменяется автоматически.';
      case 'corrupt_storage':
      case 'missing_key':
        return 'Локальное хранилище идентичности повреждено или ключ отсутствует. Автоматическая замена ключа запрещена.';
      case 'unauthenticated':
        return 'Войдите в аккаунт заново.';
      default:
        return 'Не удалось безопасно выполнить операцию с идентичностью шифрования. Локальный ключ не заменяется автоматически.';
    }
  }

  #renderDeviceState(state) {
    const container = $('device-identity');
    const stateElement = $('device-identity-state');
    const fingerprint = $('device-identity-fingerprint');
    const setup = $('device-identity-setup');
    const forget = $('device-identity-forget');
    const kind = typeof state?.state === 'string' ? state.state : 'error';
    container.setAttribute('data-state', kind);
    stateElement.setAttribute('data-state', kind);
    const hasFingerprint = typeof state?.fingerprint === 'string' && /^[0-9a-f]{64}$/.test(state.fingerprint);
    fingerprint.hidden = !hasFingerprint;
    fingerprint.textContent = hasFingerprint ? `SHA-256: ${state.fingerprint}` : '';
    let setupHidden = false;
    let forgetHidden = false;
    let setupText = 'Создать идентичность шифрования';
    let forgetText = 'Забыть и отозвать';
    let text;
    switch (kind) {
      case 'unsupported':
        text = 'Состояние: не поддерживается. Нужны Worker, IndexedDB, Web Locks и WebCrypto Ed25519; локальная идентичность шифрования не создаётся.';
        setupHidden = true;
        forgetHidden = true;
        break;
      case 'none':
        text = 'Состояние: не настроено. Идентичность шифрования в этом браузере не создана.';
        forgetHidden = true;
        break;
      case 'local':
        text = 'Состояние: локально. Локальная идентичность шифрования создана, регистрация на сервере не подтверждена.';
        setupText = 'Повторить регистрацию';
        break;
      case 'registered':
        text = 'Состояние: зарегистрировано. Идентичность шифрования зарегистрирована на сервере для этого аккаунта.';
        setupHidden = true;
        break;
      case 'error': {
        const code = state?.code ?? '';
        if (code === 'revocation_pending' || state?.revocationPending === true) {
          text = 'Состояние: ошибка. Локальный ключ удалён, но отзыв на сервере не подтверждён и ожидает повтора.';
          setupHidden = true;
          forgetText = 'Повторить отзыв';
        } else if (code === 'key_conflict') {
          text = 'Состояние: ошибка. На сервере уже зарегистрирован другой ключ для этой идентичности шифрования; ключ не заменён.';
          setupHidden = true;
          forgetHidden = true;
        } else if (code === 'remote_revoked') {
          text = 'Состояние: ошибка. Идентичность шифрования отозвана на сервере; локальный ключ не заменяется автоматически.';
          setupHidden = true;
          forgetText = 'Удалить локальную идентичность';
        } else if (code === 'corrupt_storage' || code === 'missing_key') {
          text = 'Состояние: ошибка. Локальное хранилище идентичности повреждено или ключ отсутствует; автоматическая замена ключа запрещена.';
          setupHidden = true;
          forgetHidden = true;
        } else if (code === 'network' || code === 'timeout' || code === 'unavailable' || code === 'rate_limited') {
          text = 'Состояние: ошибка. Не удалось связаться с сервером; локальный ключ не заменяется автоматически.';
          setupText = 'Повторить';
        } else {
          text = `Состояние: ошибка. ${this.#deviceErrorText(code)}`;
          setupText = 'Повторить';
        }
        break;
      }
      default:
        text = 'Состояние: ошибка. Не удалось определить состояние идентичности шифрования.';
        setupText = 'Повторить';
    }
    stateElement.textContent = text;
    setup.hidden = setupHidden;
    setup.textContent = setupText;
    forget.hidden = forgetHidden;
    forget.textContent = forgetText;
    setup.disabled = this.#deviceBusy;
    forget.disabled = this.#deviceBusy;
  }

  #deviceCurrent(scope, generation, accountId) {
    return this.#scope === scope && this.#session.generation === generation &&
      this.#session.user?.id === accountId;
  }

  async #handleDeviceError(err, current) {
    if (!current()) return;
    let state;
    try {
      state = await this.#device.status();
    } catch {
      state = { state: err?.code === 'unsupported' ? 'unsupported' : 'error', code: err?.code ?? 'error' };
    }
    if (!current()) return;
    this.#renderDeviceState(state);
    const code = err?.code ?? state?.code ?? 'error';
    $('device-identity-notice').textContent = '';
    $('device-identity-error').textContent = this.#deviceErrorText(code);
  }

  #deviceSetup() {
    const button = $('device-identity-setup');
    if (this.#deviceBusy || button.disabled) return;
    const scope = this.#scope;
    const generation = this.#session.generation;
    const accountId = this.#session.user?.id;
    const current = () => this.#deviceCurrent(scope, generation, accountId);
    this.#deviceBusy = true;
    $('device-identity-setup').disabled = true;
    $('device-identity-forget').disabled = true;
    $('device-identity-error').textContent = '';
    $('device-identity-notice').textContent = '';
    $('device-identity-state').textContent = 'Создаём идентичность шифрования…';
    (async () => {
      try {
        const state = await this.#device.setup();
        if (!current()) return;
        this.#renderDeviceState(state);
        $('device-identity-notice').textContent = 'Идентичность шифрования зарегистрирована.';
      } catch (err) {
        if (!current()) return;
        await this.#handleDeviceError(err, current);
      } finally {
        if (current()) {
          this.#deviceBusy = false;
          $('device-identity-setup').disabled = false;
          $('device-identity-forget').disabled = false;
        }
      }
    })();
  }

  #deviceForget() {
    const button = $('device-identity-forget');
    if (this.#deviceBusy || button.disabled) return;
    const scope = this.#scope;
    const generation = this.#session.generation;
    const accountId = this.#session.user?.id;
    const current = () => this.#deviceCurrent(scope, generation, accountId);
    this.#deviceBusy = true;
    $('device-identity-setup').disabled = true;
    $('device-identity-forget').disabled = true;
    $('device-identity-error').textContent = '';
    $('device-identity-notice').textContent = '';
    (async () => {
      try {
        const state = await this.#device.forget();
        if (!current()) return;
        this.#renderDeviceState(state);
        $('device-identity-notice').textContent = state?.forgotten
          ? 'Локальный ключ идентичности шифрования удалён; отзыв на сервере подтверждён.'
          : 'Локальной идентичности шифрования уже нет.';
      } catch (err) {
        if (!current()) return;
        await this.#handleDeviceError(err, current);
      } finally {
        if (current()) {
          this.#deviceBusy = false;
          $('device-identity-setup').disabled = false;
          $('device-identity-forget').disabled = false;
        }
      }
    })();
  }

  async #refreshDevice() {
    if (!this.#session.user) return;
    const scope = this.#scope;
    const generation = this.#session.generation;
    const accountId = this.#session.user.id;
    const current = () => this.#deviceCurrent(scope, generation, accountId);
    try {
      const state = await this.#device.reconcile();
      if (!current()) return;
      this.#renderDeviceState(state);
    } catch (err) {
      if (!current()) return;
      await this.#handleDeviceError(err, current);
    }
  }

  #sessionChanged() {
    this.#scope++;
    this.#load++;
    this.#deviceBusy = false;
    this.#account = null;
    $('account-settings').hidden = true;
    $('account-settings-toggle').setAttribute('aria-expanded', 'false');
    for (const id of ['settings-email', 'settings-status', 'settings-error', 'settings-notice', 'auth-error', 'auth-notice', 'email-action-error', 'device-identity-state', 'device-identity-fingerprint', 'device-identity-notice', 'device-identity-error']) $(id).textContent = '';
    for (const id of ['login-form', 'register-form', 'password-reset-request-form', 'verification-request-form', 'settings-verify-form', 'email-change-form', 'email-action-form']) {
      $(id).reset();
      $(id).querySelector('button[type="submit"]').disabled = false;
      this.#authBusy($(id), false);
    }
    $('settings-verify-form').hidden = true;
    $('email-change-form').hidden = true;
    $('device-identity-fingerprint').hidden = true;
    $('device-identity-setup').hidden = false;
    $('device-identity-setup').disabled = false;
    $('device-identity-forget').hidden = true;
    $('device-identity-forget').disabled = false;
    $('device-identity').setAttribute('data-state', 'none');
    $('device-identity-state').setAttribute('data-state', 'none');
  }

  async refresh() {
    if (!this.#session.user || $('account-settings').hidden) return;
    const generation = this.#session.generation;
    const load = ++this.#load;
    const current = () => this.#session.generation === generation && this.#load === load;
    $('settings-error').textContent = '';
    $('settings-status').textContent = 'Загружаем состояние аккаунта…';
    try {
      const account = await this.#api.call('GET', '/api/v1/auth/account');
      if (!current()) return;
      if (account.user_id !== this.#session.user?.id) throw new Error('Не удалось загрузить состояние аккаунта.');
      this.#account = account;
      $('settings-email').textContent = account.email;
      let state = account.email_verified ? 'Email подтверждён.' : 'Email пока не подтверждён.';
      if (!account.email_verified && account.verification_required) state += ' Подтвердите email, чтобы сохранить доступ к аккаунту.';
      const deadline = Date.parse(account.verification_deadline);
      if (!account.email_verified && Number.isFinite(deadline)) state += ` Срок подтверждения: ${new Date(deadline).toLocaleString('ru-RU')}.`;
      $('settings-status').textContent = state;
      $('settings-verify-form').hidden = Boolean(account.email_verified);
      $('email-change-form').hidden = false;
    } catch (err) {
      if (current()) {
        $('settings-status').textContent = '';
        $('settings-error').textContent = failure(err);
      }
    }
    if (current()) await this.#refreshDevice();
  }
}
