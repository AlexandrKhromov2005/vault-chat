// Reads member presence for the visible room roster panel (docs/presence.md).
// Presence is in-memory UI state only: it is polled while the panel is shown
// and the document is in the foreground, and cleared when that stops.

import { readPresencePage } from './chat.mjs';
import { formatTime } from './dom.mjs';
import { ApiError } from './http.mjs';

export const PRESENCE_INTERVAL_MS = 60_000;
export const PRESENCE_MAX_PAGES = 3;

const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_SAFE_TIME_MS = Number.MAX_SAFE_INTEGER;

function deadlineAfter(now, delay) {
  const ms = Math.max(0, delay);
  return ms > MAX_SAFE_TIME_MS - now ? MAX_SAFE_TIME_MS : now + ms;
}

const browserTimers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (id) => clearTimeout(id),
  now: () => Date.now(),
};

function clockNow(timers) {
  return typeof timers.now === 'function' ? timers.now() : timers.now;
}

export function presenceLabel(state) {
  if (!state) return '';
  if (state.status === 'online') return 'в сети';
  if (state.status === 'unknown') return 'статус неизвестен';
  return state.lastSeen
    ? `не в сети · последний визит ${formatTime(state.lastSeen)}`
    : 'не в сети';
}

function normalizedLastSeen(value) {
  if (typeof value !== 'string' || value === '') return null;
  return Number.isFinite(Date.parse(value)) ? value : null;
}

// parsePresencePage validates the server shape. Open-ended status values are
// treated as offline as ADR 0018 requires; malformed pages are unknown data.
export function parsePresencePage(page) {
  if (!page || typeof page !== 'object' || Array.isArray(page)) {
    throw new Error('invalid presence page');
  }
  if (!Array.isArray(page.presence)) throw new Error('invalid presence rows');
  if (typeof page.next_cursor !== 'string') throw new Error('invalid presence cursor');
  const entries = page.presence.map((row) => {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      throw new Error('invalid presence row');
    }
    if (typeof row.user_id !== 'string' || row.user_id === '') {
      throw new Error('invalid presence user');
    }
    if (typeof row.status !== 'string') throw new Error('invalid presence status');
    const status = row.status === 'online' ? 'online' : 'offline';
    return {
      user_id: row.user_id,
      status,
      lastSeen: status === 'offline' ? normalizedLastSeen(row.last_seen) : null,
    };
  });
  return { entries, nextCursor: page.next_cursor };
}

export class Presence {
  #api;
  #timers;
  #document;
  #onChange;
  #onNotFound;
  #wanted = null; // { scope, roomId, memberIds } for the visible panel
  #states = new Map(); // user_id → { status: 'online'|'offline'|'unknown', lastSeen }
  #generation = 0; // changes whenever shown data must be dropped
  #epoch = 0; // changes on sign-out, so an old user cannot affect the next
  #timer = null;
  #inFlight = false;
  #nextAllowedAt = 0;
  #focused;
  #onVisibility;
  #onFocus;
  #onBlur;

  constructor({
    api,
    timers = browserTimers,
    document: doc = globalThis.document,
    window: win = doc?.defaultView ?? globalThis.window,
    onChange = () => {},
    onNotFound = () => {},
  }) {
    this.#api = api;
    this.#timers = timers;
    this.#document = doc;
    this.#onChange = onChange;
    this.#onNotFound = onNotFound;
    this.#focused = doc?.hasFocus?.() ?? true;
    this.#onVisibility = () => this.#visibilityChanged();
    this.#onFocus = () => {
      if (this.#focused) return;
      this.#focused = true;
      this.#visibilityChanged();
    };
    this.#onBlur = () => {
      if (!this.#focused) return;
      this.#focused = false;
      this.#visibilityChanged();
    };
    doc?.addEventListener?.('visibilitychange', this.#onVisibility);
    win?.addEventListener?.('focus', this.#onFocus);
    win?.addEventListener?.('blur', this.#onBlur);
  }

  status(userId) {
    return this.#states.get(userId);
  }

  // show activates polling for the roster currently drawn in the visible
  // panel. Reloading the same room only reconciles the roster while keeping
  // the bounded schedule and still-valid annotations.
  show({ scope, roomId, memberIds }) {
    const ids = [...new Set(memberIds)];
    const same = this.#wanted?.scope === scope && this.#wanted?.roomId === roomId;
    if (!same) {
      this.#generation++;
      this.#stopTimer();
      this.#wanted = { scope, roomId, memberIds: ids };
      this.#states = new Map();
      this.#onChange();
    } else {
      this.#wanted.memberIds = ids;
    }
    if (!scope?.alive) {
      this.#wanted = null;
      this.#stopTimer();
      this.#clearState();
      return;
    }
    if (!this.#isForeground()) {
      this.#stopTimer();
      this.#clearState();
      return;
    }
    if (same) this.#reconcileRoster();
    else this.#setUnknownRoster();
    this.#wake();
  }

  // hide drops everything shown for the panel. The last cycle's time stays so
  // rapid hide/open or room switches cannot issue extra requests.
  hide() {
    this.#generation++;
    this.#wanted = null;
    this.#stopTimer();
    this.#clearState();
  }

  // reset forgets the signed-in user's presence and scheduler state.
  reset() {
    this.#generation++;
    this.#epoch++;
    this.#wanted = null;
    this.#stopTimer();
    this.#clearState();
    this.#nextAllowedAt = 0;
  }

  // reconnected requests a refresh within the same interval and Retry-After
  // bounds; it never bypasses the schedule.
  reconnected() {
    if (!this.#isLive() || this.#inFlight) return;
    this.#wake();
  }

  #isForeground() {
    if (!this.#document) return true;
    if (this.#document.visibilityState === 'hidden' || this.#document.visibilityState === 'prerender') {
      return false;
    }
    if (this.#document.hidden === true) return false;
    if (typeof this.#document.hasFocus === 'function') {
      if (!this.#document.hasFocus()) return false;
    } else if (!this.#focused) {
      return false;
    }
    return true;
  }

  #isLive() {
    return Boolean(this.#wanted && this.#wanted.scope?.alive && this.#isForeground());
  }

  #isCycleCurrent(cycle) {
    return cycle.epoch === this.#epoch
      && cycle.generation === this.#generation
      && cycle.scope?.alive === true
      && this.#wanted?.scope === cycle.scope
      && this.#wanted?.roomId === cycle.roomId
      && this.#isForeground();
  }

  #visibilityChanged() {
    if (!this.#isForeground()) {
      this.#generation++;
      this.#stopTimer();
      this.#clearState();
      return;
    }
    if (!this.#isLive()) return;
    if (this.#states.size === 0) this.#setUnknownRoster();
    this.#wake();
  }

  #clearState() {
    if (this.#states.size === 0) return;
    this.#states = new Map();
    this.#onChange();
  }

  #setUnknownRoster() {
    const next = new Map();
    for (const userId of this.#wanted?.memberIds ?? []) {
      next.set(userId, { status: 'unknown' });
    }
    this.#states = next;
    this.#onChange();
  }

  #reconcileRoster() {
    const roster = new Set(this.#wanted?.memberIds ?? []);
    const next = new Map();
    for (const [userId, state] of this.#states) {
      if (roster.has(userId)) next.set(userId, state);
    }
    for (const userId of roster) {
      if (!next.has(userId)) next.set(userId, { status: 'unknown' });
    }
    this.#states = next;
    this.#onChange();
  }

  #applyEntries(entries) {
    const next = new Map();
    for (const userId of this.#wanted?.memberIds ?? []) {
      const entry = entries.get(userId);
      next.set(userId, entry
        ? { status: entry.status, lastSeen: entry.lastSeen }
        : { status: 'unknown' });
    }
    this.#states = next;
    this.#onChange();
  }

  #stopTimer() {
    if (this.#timer === null) return;
    this.#timers.clear(this.#timer);
    this.#timer = null;
  }

  #scheduleTimer(delay) {
    this.#stopTimer();
    const generation = this.#generation;
    const epoch = this.#epoch;
    this.#timer = this.#timers.set(() => {
      this.#timer = null;
      if (generation !== this.#generation || epoch !== this.#epoch) return;
      this.#wake();
    }, Math.min(MAX_TIMER_DELAY_MS, Math.max(0, delay)));
  }

  #wake() {
    if (!this.#isLive() || this.#inFlight) return;
    const now = clockNow(this.#timers);
    if (now >= this.#nextAllowedAt) {
      this.#stopTimer();
      this.#runCycle();
      return;
    }
    this.#scheduleTimer(this.#nextAllowedAt - now);
  }

  async #runCycle() {
    this.#inFlight = true;
    const cycle = {
      epoch: this.#epoch,
      generation: this.#generation,
      scope: this.#wanted?.scope ?? null,
      roomId: this.#wanted?.roomId ?? null,
    };
    this.#nextAllowedAt = deadlineAfter(clockNow(this.#timers), PRESENCE_INTERVAL_MS);
    try {
      if (!cycle.roomId || !cycle.scope || !this.#isCycleCurrent(cycle)) return;
      const entries = new Map();
      let cursor = '';
      for (let page = 0; page < PRESENCE_MAX_PAGES; page++) {
        if (!this.#isCycleCurrent(cycle)) return;
        const response = await readPresencePage(this.#api, cycle.roomId, cursor);
        if (!this.#isCycleCurrent(cycle)) return;
        const parsed = parsePresencePage(response);
        for (const entry of parsed.entries) entries.set(entry.user_id, entry);
        if (!parsed.nextCursor) break;
        if (parsed.nextCursor === cursor) throw new Error('repeated presence cursor');
        cursor = parsed.nextCursor;
      }
      if (!this.#isCycleCurrent(cycle)) return;
      this.#applyEntries(entries);
    } catch (err) {
      const sameSession = cycle.epoch === this.#epoch && cycle.scope?.alive === true;
      if (sameSession) {
        const now = clockNow(this.#timers);
        if (err instanceof ApiError && err.status === 429) {
          const retry = Number.isFinite(err.retryAfterMs) && err.retryAfterMs > 0 ? err.retryAfterMs : 0;
          this.#nextAllowedAt = deadlineAfter(now, Math.max(PRESENCE_INTERVAL_MS, retry));
        } else {
          this.#nextAllowedAt = deadlineAfter(now, PRESENCE_INTERVAL_MS);
        }
      }
      if (!this.#isCycleCurrent(cycle)) return;
      if (err instanceof ApiError && err.status === 404) {
        const roomId = cycle.roomId;
        this.#generation++;
        this.#wanted = null;
        this.#stopTimer();
        this.#clearState();
        this.#onNotFound(roomId);
        return;
      }
      this.#setUnknownRoster();
    } finally {
      this.#inFlight = false;
      this.#wake();
    }
  }
}
