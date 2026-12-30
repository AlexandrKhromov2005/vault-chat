// User-facing wording for the realtime connection state. The dataset value
// stays the transport state so the existing CSS contract keeps working.

export const CONNECTION_LABELS = {
  connecting: 'Подключаемся…',
  live: 'В сети',
  reconnecting: 'Связь прервалась. Восстанавливаем…',
  // Realtime can fail while REST still works. A reload discards the web
  // composer's in-memory draft, so make that tradeoff clear before advising it.
  failed: 'Автообновление чатов недоступно. Перед перезагрузкой страницы скопируйте текст черновика — вложения придётся прикрепить снова.',
  stopped: 'Автообновление чатов остановлено.',
};

export function renderConnection(element, state) {
  element.dataset.state = state;
  const label = CONNECTION_LABELS[state] ?? '';
  if (element.textContent !== label) element.textContent = label;
}
