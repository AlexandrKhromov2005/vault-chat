import { test } from 'node:test';
import assert from 'node:assert/strict';

import { CONNECTION_LABELS, renderConnection } from '../static/app/connection.mjs';
import { loadPage } from './minidom.mjs';

const STATES = ['connecting', 'live', 'reconnecting', 'failed', 'stopped'];
const EXPECTED = {
  connecting: 'Подключение…',
  live: 'Подключено',
  reconnecting: 'Переподключение…',
  failed: 'Ошибка соединения — перезагрузите страницу',
  stopped: 'Соединение остановлено',
};

test('connection labels are concise Russian text for every realtime state', () => {
  assert.deepEqual(Object.keys(CONNECTION_LABELS).sort(), [...STATES].sort());
  assert.deepEqual(CONNECTION_LABELS, EXPECTED);
  assert.match(CONNECTION_LABELS.failed, /Ошибка соединения/);
  assert.match(CONNECTION_LABELS.failed, /перезагрузите страницу/);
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

test('#connection is one always-visible workspace status outside room and sidebar controls', () => {
  const page = loadPage();
  const connection = page.getElementById('connection');
  const workspace = page.getElementById('workspace');

  assert.ok(connection);
  assert.equal(page.body.querySelectorAll('#connection').length, 1);
  assert.equal(connection.getAttribute('role'), 'status');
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
