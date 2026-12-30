// A server means a different HTTPS origin, never a new base URL for an
// authenticated API. Browser credentials, sessionStorage and IndexedDB stay
// at their original origin. The local catalogue carries addresses only.
export const SERVER_PROFILES_KEY = 'vault-chat.server-profiles.v1';
const MAX_PROFILES = 32;
const MAX_ADDRESS = 512;
const MAX_DOCUMENT = 65_536;

export function normaliseServer(input) {
  if (typeof input !== 'string') throw new TypeError('Введите адрес сервера.');
  const text = input.trim();
  if (!text || text.length > MAX_ADDRESS || /[\s\x00-\x1f\x7f\\@?#]/u.test(text)) throw new TypeError('Укажите HTTPS-адрес без логина, пути или параметров.');
  const candidate = text.includes('://') ? text : `https://${text}`;
  if (!/^https:\/\/[^/]+\/?$/i.test(candidate)) throw new TypeError('Укажите только корневой HTTPS-адрес сервера.');
  let url;
  try { url = new URL(candidate); } catch { throw new TypeError('Некорректный адрес сервера.'); }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new TypeError('Укажите только корневой HTTPS-адрес сервера.');
  }
  if (url.origin.length > MAX_ADDRESS) throw new TypeError('Адрес сервера слишком длинный.');
  return url.origin;
}

export function readServerProfiles(storage) {
  const raw = storage.getItem(SERVER_PROFILES_KEY);
  if (raw === null) return [];
  if (typeof raw !== 'string' || raw.length > MAX_DOCUMENT) throw new TypeError('Список серверов повреждён.');
  const doc = JSON.parse(raw);
  if (!doc || doc.version !== 1 || !Array.isArray(doc.servers) || doc.servers.length > MAX_PROFILES ||
      Object.keys(doc).length !== 2) throw new TypeError('Список серверов повреждён.');
  const unique = new Set();
  for (const address of doc.servers) {
    if (normaliseServer(address) !== address || unique.has(address)) throw new TypeError('Список серверов повреждён.');
    unique.add(address);
  }
  return [...unique];
}

export function addServer(storage, input) {
  const address = normaliseServer(input);
  const previous = readServerProfiles(storage);
  if (previous.includes(address)) return address;
  if (previous.length >= MAX_PROFILES) throw new TypeError('Список серверов заполнен.');
  storage.setItem(SERVER_PROFILES_KEY, JSON.stringify({version: 1, servers: [...previous, address]}));
  return address;
}

export function removeServer(storage, input) {
  const address = normaliseServer(input);
  const previous = readServerProfiles(storage);
  if (previous.includes(address)) storage.setItem(SERVER_PROFILES_KEY, JSON.stringify({version: 1, servers: previous.filter(x => x !== address)}));
}

/** A user-selected link, no referrer and no session/token parameters. */
export function serverLink(input) {
  return { href: `${normaliseServer(input)}/`, referrerPolicy: 'no-referrer', rel: 'noreferrer noopener' };
}

export function bindServerSwitcher({document, storage, currentOrigin, canSwitch, confirmNavigation}) {
  const $ = id => document.getElementById(id);
  const dialog = $('server-switch-dialog');
  const list = $('server-switch-list');
  const input = $('server-switch-input');
  const empty = $('server-switch-empty');
  const notice = $('server-switch-notice');
  const error = $('server-switch-error');
  const manual = $('server-switch-manual');
  // Only the browser's actual origin identifies the server of this page.
  // Viewing it does not save it, navigate, or read account/credential state.
  for (const id of ['auth-current-server', 'account-current-server', 'server-switch-current']) $(id).textContent = currentOrigin;
  const report = text => { error.textContent = text; if (text) notice.textContent = ''; };
  const bindLink = (link, address) => {
    const attributes = serverLink(address);
    link.href = attributes.href;link.referrerPolicy = attributes.referrerPolicy;link.rel = attributes.rel;
    link.textContent = address;
    link.addEventListener('click', event => {
      if (!canSwitch()) {
        report('Сначала завершите текущий звонок.');event.preventDefault();return;
      }
      if (!confirmNavigation(`Перейти на ${address}? Текущий вход останется в браузере. Незавершённый ввод не переносится.`)) event.preventDefault();
    });
  };
  const render = () => {
    list.replaceChildren();manual.replaceChildren();
    empty.hidden = true;
    const links = new Map();
    try {
      const addresses = readServerProfiles(storage);
      empty.hidden = addresses.length !== 0;
      for (const address of addresses) {
        const row = document.createElement('li');
        if (address === currentOrigin) {
          const span = document.createElement('span');span.textContent = `${address} (текущий)`;
          span.setAttribute('aria-current', 'true');row.append(span);
        } else {
          const link = document.createElement('a');bindLink(link, address);row.append(link);
          links.set(address, link);
        }
        const remove = document.createElement('button');remove.type = 'button';remove.textContent = 'Удалить адрес';
        remove.setAttribute('aria-label', `Удалить адрес ${address}`);
        remove.addEventListener('click', () => {
          try {
            removeServer(storage, address);report('');render();
            if (!error.textContent) notice.textContent = 'Адрес удалён из списка.';
            input.focus();
          } catch { report('Не удалось изменить список серверов.'); }
        });
        row.append(remove);list.append(row);
      }
    } catch { report('Не удалось прочитать список. Можно указать адрес вручную.'); }
    return links;
  };
  const show = () => { notice.textContent = '';report('');render();dialog.showModal(); };
  $('switch-server-auth').addEventListener('click', show);
  $('switch-server-account').addEventListener('click', show);
  $('server-switch-close').addEventListener('click', () => dialog.close());
  $('server-switch-form').addEventListener('submit', event => {
    event.preventDefault();notice.textContent = '';report('');manual.replaceChildren();
    let address;
    try { address = normaliseServer(input.value); } catch (e) { report(e.message);return; }
    try {
      addServer(storage, address);input.value='';
      const link = render().get(address);
      if (!error.textContent) notice.textContent = address === currentOrigin
        ? 'Адрес сохранён. Это уже открытый сервер.' : 'Адрес сохранён. Выберите его, чтобы перейти.';
      (link ?? input).focus();
    }
    catch {
      // Do not overwrite damaged or unavailable storage; navigation remains
      // possible without saving it. The user sees the exact canonical origin.
      report('Не удалось сохранить адрес. Можно перейти без сохранения.');
      if (address !== currentOrigin) {
        const link=document.createElement('a');bindLink(link,address);manual.append(link);link.focus();
      }
    }
  });
}
