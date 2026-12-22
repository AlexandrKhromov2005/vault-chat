import { test } from 'node:test';
import assert from 'node:assert/strict';

import { formatTime } from '../static/app/dom.mjs';
import { ApiError } from '../static/app/http.mjs';
import { Workspace } from '../static/app/workspace.mjs';
import { deferred, FakeTimers } from './fakes.mjs';
import { loadPage, settle } from './minidom.mjs';
import { click, scriptedApi, signedIn } from './ui.mjs';

const START = Date.parse('2026-12-20T10:00:00Z');
const ROOMS = 'GET /api/v1/rooms?limit=100';
const team = { room_id: 'r-team', kind: 'channel', name: 'Проект', owner_id: 'u-1', private: true, created_at: '2026-10-18T09:00:00Z' };
const other = { ...team, room_id: 'r-other', name: 'Другой' };
const presence = (...rows) => ({ presence: rows, next_cursor: '' });
const online = (id) => ({ user_id: id, status: 'online' });
const offline = (id, lastSeen) => ({ user_id: id, status: 'offline', ...(lastSeen ? { last_seen: lastSeen } : {}) });
const members = (...ids) => ({ members: ids.map((id) => ({ user_id: id, joined_at: '2026-10-18T09:00:00Z' })), next_cursor: '' });
const noMessages = { messages: [], next_cursor: '' };

const teamMembers = 'GET /api/v1/rooms/r-team/members?limit=100';
const otherMembers = 'GET /api/v1/rooms/r-other/members?limit=100';
const teamFirst = 'GET /api/v1/rooms/r-team/presence?limit=100';
const teamCursor = (cursor) => `GET /api/v1/rooms/r-team/presence?limit=100&cursor=${cursor}`;
const otherFirst = 'GET /api/v1/rooms/r-other/presence?limit=100';

function scripted() {
  return scriptedApi()
    .on(ROOMS, { rooms: [team, other], next_cursor: '' })
    .on('GET /api/v1/users/u-1', { user_id: 'u-1', username: 'alice' })
    .on('GET /api/v1/users/u-2', { user_id: 'u-2', username: 'bob' })
    .on('GET /api/v1/users/u-3', { user_id: 'u-3', username: 'carol' })
    .on('GET /api/v1/users/u-4', { user_id: 'u-4', username: 'dave' })
    .on('GET /api/v1/rooms/r-team/messages?limit=50', noMessages)
    .on('GET /api/v1/rooms/r-other/messages?limit=50', noMessages)
    .on(teamFirst, presence())
    .on(otherFirst, presence());
}

async function setup(api, { me = 'u-1', timers = new FakeTimers(START) } = {}) {
  const document = loadPage();
  const $ = (id) => document.getElementById(id);
  const session = signedIn(me, 'me');
  const workspace = new Workspace({
    api,
    session,
    searchDelayMs: 0,
    presenceTimers: timers,
  });
  await workspace.refresh();
  return { $, document, session, timers, workspace };
}

const openRoom = ($, name) =>
  click($('room-list').querySelectorAll('button').find((button) => button.querySelector('span.room-name').textContent === name));

const statusOf = ($, index) => $('member-list').children[index]?.querySelector('span.presence-status');

async function showMembers($) {
  await click($('toggle-members'));
  await settle();
  await settle();
}

test('presence maps online, offline, rounded last_seen and unknown status as offline', async () => {
  const api = scripted()
    .on(teamMembers, members('u-1', 'u-2', 'u-3', 'u-4'))
    .on(teamFirst, presence(
      { ...online('u-1'), last_seen: '2026-12-20T10:15:00Z' },
      offline('u-2', '2026-12-20T10:15:00Z'),
      offline('u-3'),
      { user_id: 'u-4', status: 'away' },
    ));
  const { $ } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);

  assert.equal(statusOf($, 0).textContent, 'в сети');
  assert.equal(statusOf($, 0).dataset.status, 'online');
  assert.equal(statusOf($, 1).textContent, `не в сети · последний визит ${formatTime('2026-12-20T10:15:00Z')}`);
  assert.equal(statusOf($, 1).dataset.status, 'offline');
  assert.equal(statusOf($, 2).textContent, 'не в сети');
  assert.equal(statusOf($, 2).dataset.status, 'offline');
  assert.equal(statusOf($, 3).textContent, 'не в сети');
  assert.equal(statusOf($, 3).dataset.status, 'offline');
});

test('presence ignores malformed last_seen instead of guessing a time', async () => {
  const api = scripted()
    .on(teamMembers, members('u-1', 'u-2'))
    .on(teamFirst, presence(
      offline('u-1', 'not-a-timestamp'),
      offline('u-2', '2026-12-20T10:15:00Z'),
    ));
  const { $ } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);

  assert.equal(statusOf($, 0).textContent, 'не в сети');
  assert.equal(statusOf($, 1).textContent, `не в сети · последний визит ${formatTime('2026-12-20T10:15:00Z')}`);
});

test('presence only annotates members of the shown roster and never adds extra members', async () => {
  const api = scripted()
    .on(teamMembers, members('u-1', 'u-2'))
    .on(teamFirst, presence(
      online('u-3'),
      offline('u-1', '2026-12-20T10:15:00Z'),
    ));
  const { $ } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);

  assert.equal($('member-list').children.length, 2);
  assert.equal($('member-list').textContent.includes('carol'), false);
  assert.equal(statusOf($, 0).textContent, `не в сети · последний визит ${formatTime('2026-12-20T10:15:00Z')}`);
  assert.equal(statusOf($, 1).textContent, 'статус неизвестен');
  assert.equal(statusOf($, 1).dataset.status, 'unknown');
});

test('presence reads at most three pages of 100 and stops on the third page', async () => {
  const api = scripted()
    .on(teamMembers, members('u-1', 'u-2', 'u-3', 'u-4'))
    .on(teamFirst, { presence: [online('u-1')], next_cursor: 'c1' })
    .on(teamCursor('c1'), { presence: [online('u-2')], next_cursor: 'c2' })
    .on(teamCursor('c2'), { presence: [online('u-3')], next_cursor: 'c3' });
  const { $ } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);

  const reads = api.calls.filter((call) => call.key.includes('/presence?'));
  assert.deepEqual(reads.map((call) => call.key), [teamFirst, teamCursor('c1'), teamCursor('c2')]);
  assert.equal(statusOf($, 0).textContent, 'в сети');
  assert.equal(statusOf($, 1).textContent, 'в сети');
  assert.equal(statusOf($, 2).textContent, 'в сети');
  assert.equal(statusOf($, 3).textContent, 'статус неизвестен');
});

test('presence polls no more often than 60 seconds and does not overlap in-flight requests', async () => {
  const first = deferred();
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => {
      calls++;
      return calls === 1 ? first.promise : presence(online('u-1'));
    });
  const { $, timers, workspace } = await setup(api);
  await openRoom($, 'Проект');
  await click($('toggle-members'));
  await settle();

  assert.equal(calls, 1);
  workspace.reconnected();
  await timers.advance(120_000);
  assert.equal(calls, 1);

  first.resolve(presence(online('u-1')));
  await settle();
  await settle();
  assert.equal(statusOf($, 0).textContent, 'в сети');
  await timers.advance(0);
  assert.equal(calls, 2);

  await timers.advance(59_999);
  assert.equal(calls, 2);
  await timers.advance(1);
  assert.equal(calls, 3);
});

test('503 and unknown response data are shown as unknown, not offline, and retry only on the next poll', async () => {
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1', 'u-2'))
    .on(teamFirst, () => {
      calls++;
      if (calls === 1) throw new ApiError(503, 'unavailable', 'presence unavailable');
      if (calls === 2) return { presence: [{ user_id: 'u-1', status: 'online' }] };
      return presence(online('u-1'), online('u-2'));
    });
  const { $, timers } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);

  assert.equal(calls, 1);
  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');
  assert.equal(statusOf($, 1).textContent, 'статус неизвестен');

  await timers.advance(59_999);
  assert.equal(calls, 1);
  await timers.advance(1);
  assert.equal(calls, 2);
  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');
  assert.equal(statusOf($, 1).textContent, 'статус неизвестен');

  await timers.advance(60_000);
  assert.equal(calls, 3);
  assert.equal(statusOf($, 0).textContent, 'в сети');
  assert.equal(statusOf($, 1).textContent, 'в сети');
});

test('429 honors Retry-After and never retries immediately', async () => {
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => {
      calls++;
      if (calls === 1) throw new ApiError(429, 'rate_limited', 'slow down', 120_000);
      if (calls === 2) throw new ApiError(429, 'rate_limited', 'slow down');
      return presence(online('u-1'));
    });
  const { $, timers } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);

  assert.equal(calls, 1);
  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');
  await timers.advance(60_000);
  assert.equal(calls, 1);
  await timers.advance(59_999);
  assert.equal(calls, 1);
  await timers.advance(1);
  assert.equal(calls, 2);

  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');
  await timers.advance(59_999);
  assert.equal(calls, 2);
  await timers.advance(1);
  assert.equal(calls, 3);
  assert.equal(statusOf($, 0).textContent, 'в сети');
});

test('a huge Retry-After caps timer delays and never reads early or reschedules in a storm', async () => {
  const retryAfterMs = 3_000_000_000;
  const maxTimerDelayMs = 2_147_483_647;
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => {
      calls++;
      if (calls === 1) throw new ApiError(429, 'rate_limited', 'slow down', retryAfterMs);
      return presence(online('u-1'));
    });
  const timers = new FakeTimers(START);
  const delays = [];
  const set = timers.set;
  timers.set = (fn, ms) => {
    delays.push(ms);
    // A browser overflows delays past 2^31-1 into an immediate timer.
    return set(fn, ms > maxTimerDelayMs ? 1 : ms);
  };
  const { $ } = await setup(api, { timers });
  await openRoom($, 'Проект');
  await showMembers($);

  assert.equal(calls, 1);
  // With an overflowing timer this would have rescheduled a hundred times.
  await timers.advance(100);
  assert.equal(calls, 1);
  assert.deepEqual(delays, [maxTimerDelayMs]);

  await timers.advance(maxTimerDelayMs - 100);
  assert.equal(calls, 1);
  assert.deepEqual(delays, [maxTimerDelayMs, retryAfterMs - maxTimerDelayMs]);

  await timers.advance(retryAfterMs - maxTimerDelayMs - 1);
  assert.equal(calls, 1);
  assert.deepEqual(delays, [maxTimerDelayMs, retryAfterMs - maxTimerDelayMs]);
  await timers.advance(1);
  assert.equal(calls, 2);
});

test('hiding clears presence and reopening stays within the bounded poll schedule', async () => {
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => {
      calls++;
      return presence(calls === 1 ? online('u-1') : offline('u-1'));
    });
  const { $, timers } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);
  assert.equal(statusOf($, 0).textContent, 'в сети');

  await click($('toggle-members'));
  const status = statusOf($, 0);
  assert.equal(status.hidden, true);
  assert.equal(status.textContent, '');

  await timers.advance(10_000);
  assert.equal(calls, 1);
  await click($('toggle-members'));
  await settle();
  assert.equal(calls, 1);
  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');

  await timers.advance(49_999);
  assert.equal(calls, 1);
  await timers.advance(1);
  assert.equal(calls, 2);
  assert.equal(statusOf($, 0).textContent, 'не в сети');
});

test('room switch clears old presence and ignores a late result from the old room', async () => {
  const late = deferred();
  let otherCalls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1', 'u-2'))
    .on(otherMembers, members('u-1', 'u-3'))
    .on(teamFirst, () => late.promise)
    .on(otherFirst, () => {
      otherCalls++;
      return presence(online('u-1'), online('u-3'));
    });
  const { $, timers } = await setup(api);
  await openRoom($, 'Проект');
  await click($('toggle-members'));
  await settle();

  await openRoom($, 'Другой');
  assert.equal($('member-list').children.length, 2);
  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');
  assert.equal(statusOf($, 1).textContent, 'статус неизвестен');
  assert.equal(otherCalls, 0);

  late.resolve(presence(online('u-1'), online('u-2')));
  await settle();
  await settle();
  assert.equal(statusOf($, 0).textContent, 'статус неизвестен');
  assert.equal(statusOf($, 1).textContent, 'статус неизвестен');

  await timers.advance(60_000);
  assert.equal(otherCalls, 1);
  assert.equal(statusOf($, 0).textContent, 'в сети');
  assert.equal(statusOf($, 1).textContent, 'в сети');
});

test('presence pauses and clears in the background, and resumes only when visible', async () => {
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => {
      calls++;
      return presence(online('u-1'));
    });
  const { $, document, timers } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);
  assert.equal(calls, 1);
  assert.equal(statusOf($, 0).textContent, 'в сети');

  document.visibilityState = 'hidden';
  document.dispatchEvent(new Event('visibilitychange'));
  await settle();
  assert.equal(statusOf($, 0).hidden, true);
  assert.equal(statusOf($, 0).textContent, '');
  await timers.advance(120_000);
  assert.equal(calls, 1);

  document.visibilityState = 'visible';
  document.dispatchEvent(new Event('visibilitychange'));
  await settle();
  await settle();
  assert.equal(calls, 2);
  assert.equal(statusOf($, 0).textContent, 'в сети');
});

test('presence pauses and clears on blur, and resumes on focus', async () => {
  let calls = 0;
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => {
      calls++;
      return presence(online('u-1'));
    });
  const { $, document, timers } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);
  assert.equal(calls, 1);
  assert.equal(statusOf($, 0).textContent, 'в сети');

  const win = document.defaultView;
  win.dispatchEvent(new Event('blur'));
  await settle();
  assert.equal(statusOf($, 0).hidden, true);
  assert.equal(statusOf($, 0).textContent, '');
  await timers.advance(120_000);
  assert.equal(calls, 1);

  win.dispatchEvent(new Event('focus'));
  await settle();
  await settle();
  assert.equal(calls, 2);
  assert.equal(statusOf($, 0).textContent, 'в сети');
});

test('reconnect refreshes only at or after the next scheduled poll', async () => {
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, presence(online('u-1')));
  const { $, timers, workspace } = await setup(api);
  await openRoom($, 'Проект');
  await showMembers($);
  assert.equal(api.calls.filter((call) => call.key === teamFirst).length, 1);

  await timers.advance(10_000);
  workspace.reconnected();
  await settle();
  assert.equal(api.calls.filter((call) => call.key === teamFirst).length, 1);

  await timers.advance(49_999);
  assert.equal(api.calls.filter((call) => call.key === teamFirst).length, 1);
  await timers.advance(1);
  assert.equal(api.calls.filter((call) => call.key === teamFirst).length, 2);
});

test('a presence result after logout is dropped and a 404 clears lost membership', async () => {
  const late = deferred();
  const api = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => late.promise);
  const { $, workspace } = await setup(api);
  await openRoom($, 'Проект');
  await click($('toggle-members'));
  await settle();

  workspace.reset();
  late.resolve(presence(online('u-1')));
  await settle();
  await settle();
  assert.equal($('member-list').children.length, 0);
  assert.equal($('members').hidden, true);

  const lost = scripted()
    .on(teamMembers, members('u-1'))
    .on(teamFirst, () => { throw new ApiError(404, 'not_found', 'room not found'); });
  const second = await setup(lost);
  await openRoom(second.$, 'Проект');
  await showMembers(second.$);
  assert.equal(second.$('room').hidden, true);
  assert.equal(second.$('members').hidden, true);
  assert.match(second.$('sidebar-error').textContent, /больше недоступна/);
});
