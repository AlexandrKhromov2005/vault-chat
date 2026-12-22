// User-facing wording for the realtime connection state. The dataset value
// stays the transport state so the existing CSS contract keeps working.

export const CONNECTION_LABELS = {
  connecting: 'Подключение…',
  live: 'Подключено',
  reconnecting: 'Переподключение…',
  failed: 'Ошибка соединения — перезагрузите страницу',
  stopped: 'Соединение остановлено',
};

export function renderConnection(element, state) {
  element.dataset.state = state;
  element.textContent = CONNECTION_LABELS[state] ?? '';
}
