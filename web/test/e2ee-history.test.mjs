import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Workspace } from '../static/app/workspace.mjs';
import { loadPage } from './minidom.mjs';
import { click, scriptedApi, signedIn } from './ui.mjs';

const ROOMS = 'GET /api/v1/rooms?limit=100';
const HISTORY = 'GET /api/v1/rooms/r-secure/messages?limit=50';
const PLACEHOLDER = 'Encrypted message. Update Vault Chat.';
const ENVELOPE = 'AQIDBAUGBwgJ';
const secure = {
  room_id: 'r-secure', kind: 'channel', name: 'Секрет', owner_id: 'u-1', private: true,
  created_at: '2026-12-18T09:00:00Z', encryption_mode: 'e2ee_v1',
};
const encryptedMessage = {
  message_id: 'm-secure-1', room_id: 'r-secure', sender_id: 'u-2', client_message_id: 'c-secure-1',
  text: PLACEHOLDER, encrypted_envelope: ENVELOPE, sequence: 1, created_at: '2026-12-18T12:00:00Z',
};

// Kept separate from the compatibility-shim test so the focused UI fix can be
// written test-first: an E2EE placeholder is a dedicated unsupported state,
// never decrypted message text.
test('E2EE history renders a dedicated encrypted state instead of ordinary placeholder text', async () => {
  const api = scriptedApi()
    .on(ROOMS, { rooms: [secure], next_cursor: '' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' })
    .on(HISTORY, { messages: [encryptedMessage], next_cursor: '' });
  const document = loadPage();
  const $ = (id) => document.getElementById(id);
  const workspace = new Workspace({ api, session: signedIn('u-1', 'alice'), searchDelayMs: 0 });
  await workspace.refresh();
  await click($('room-list').querySelector('button'));

  const item = $('message-list').querySelector('li.message');
  assert.ok(item, 'the encrypted history item is still present');
  assert.equal(item.querySelector('.message-text'), null,
    'the server placeholder must not be rendered as decrypted message text');
  const marker = item.querySelector('.message-encrypted');
  assert.ok(marker, 'the item exposes a dedicated encrypted/unsupported state');
  assert.match(marker.textContent, /зашифрован|недоступн|обновит/i);
  assert.doesNotMatch(item.textContent, /Encrypted message\. Update Vault Chat\./);
  assert.doesNotMatch($('message-list').textContent, /AQIDBAUGBwgJ/, 'the envelope is never rendered');
});
