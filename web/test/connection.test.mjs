import { test } from 'node:test';
import assert from 'node:assert/strict';

import { CONNECTION_LABELS, renderConnection } from '../static/app/connection.mjs';
import { loadPage } from './minidom.mjs';

const STATES = ['connecting', 'live', 'reconnecting', 'failed', 'stopped'];
const EXPECTED = {
  connecting: 'Подключаемся…',
  live: 'В сети',
  reconnecting: 'Связь прервалась. Восстанавливаем…',
  failed: 'Автообновление чатов недоступно. Перед перезагрузкой страницы скопируйте текст черновика — вложения придётся прикрепить снова.',
  stopped: 'Автообновление чатов остановлено.',
};

test('connection labels are concise Russian text for every realtime state', () => {
  assert.deepEqual(Object.keys(CONNECTION_LABELS).sort(), [...STATES].sort());
  assert.deepEqual(CONNECTION_LABELS, EXPECTED);
  assert.match(CONNECTION_LABELS.failed, /Автообновление чатов недоступно/);
  assert.match(CONNECTION_LABELS.failed, /Перед перезагрузкой страницы скопируйте текст черновика/);
  assert.match(CONNECTION_LABELS.failed, /вложения придётся прикрепить снова/);
  assert.match(CONNECTION_LABELS.reconnecting, /Восстанавливаем/);
});

test('renderConnection keeps the dataset.state CSS contract', () => {
  const element = { dataset: {}, textContent: '' };

  for (const state of STATES) {
    renderConnection(element, state);
    assert.equal(element.dataset.state, state);
    assert.equal(element.textContent, EXPECTED[state]);
  }

  renderConnection(element, 'unknown');
  assert.equal(element.dataset.state, 'unknown');
  assert.equal(element.textContent, '');
});

test('repeating the same transport state does not repeat the live announcement', () => {
  let value = '', writes = 0;
  const element = { dataset: {}, get textContent() { return value; }, set textContent(text) { value = text; writes++; } };
  renderConnection(element, 'reconnecting');
  renderConnection(element, 'reconnecting');
  assert.equal(writes, 1);
  assert.equal(element.dataset.state, 'reconnecting');
  renderConnection(element, 'live');
  assert.equal(writes, 2);
});

test('#connection is one always-visible workspace status outside room and sidebar controls', () => {
  const page = loadPage();
  const connection = page.getElementById('connection');
  const workspace = page.getElementById('workspace');

  assert.ok(connection);
  assert.equal(page.body.querySelectorAll('#connection').length, 1);
  assert.equal(connection.getAttribute('role'), 'status');
  assert.equal(connection.getAttribute('aria-live'), 'polite');
  assert.equal(connection.getAttribute('aria-atomic'), 'true');
  assert.equal(connection.parentNode, workspace);
  assert.equal(connection.closest('#room'), null);
  assert.equal(connection.closest('.room-header'), null);
  assert.equal(connection.closest('.sidebar'), null);
  assert.equal(connection.closest('#account'), null);

  workspace.hidden = false;
  for (let node = connection; node; node = node.parentNode) {
    assert.equal(node.hidden, false);
  }

  const roomActions = page.body.querySelector('.room-actions');
  assert.ok(roomActions.querySelector('#call-start'));
  assert.ok(roomActions.querySelector('#toggle-members'));
  assert.ok(page.getElementById('account').closest('.sidebar'));
  assert.ok(page.getElementById('logout'));
});
