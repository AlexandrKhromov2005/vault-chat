// Isolated owner review client. It is deliberately not imported by the normal
// UI until the private Auth RPC and exact owner consent screen are accepted.
// One-use password confirmation must never use Api.call's automatic 401 retry.

import { ApiError } from './http.mjs';

const PREFIX = '/api/v1/mcp/owner-review/';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NIL = '00000000-0000-0000-0000-000000000000';
const CHALLENGE = /^mcp-review1\.[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const SNAPSHOT_FIELDS = ['agent_id', 'issuer', 'subject', 'client_id', 'resource', 'room_ids', 'scope',
  'grant_expires_at', 'prior_grant_id', 'prior_epoch', 'prior_version'];
const unavailable = () => new ApiError(503, 'review_unavailable', 'Не удалось подтвердить состояние согласия');
const ended = () => new ApiError(401, 'unauthenticated', 'Сессия уже завершена');
const denied = () => new ApiError(400, 'invalid_review', 'Нужен новый просмотр условий согласия');

function exactKeys(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}
function isID(value) {
  return typeof value === 'string' && UUID.test(value) && value !== NIL;
}
function snapshot(value) {
  if (!exactKeys(value, SNAPSHOT_FIELDS) || !isID(value.agent_id) || value.scope !== 'mcp:read'
      || !Array.isArray(value.room_ids) || value.room_ids.length < 1 || value.room_ids.length > 32
      || !value.room_ids.every(isID) || new Set(value.room_ids).size !== value.room_ids.length
      || typeof value.grant_expires_at !== 'string' || !Number.isFinite(Date.parse(value.grant_expires_at))) throw denied();
  for (const [field, max] of [['issuer', 512], ['resource', 512], ['subject', 256], ['client_id', 256]]) {
    if (typeof value[field] !== 'string' || value[field].length === 0 || new TextEncoder().encode(value[field]).length > max) throw denied();
  }
  const initial = value.prior_grant_id === '' && value.prior_epoch === '' && value.prior_version === '';
  if (!initial && (!isID(value.prior_grant_id) || typeof value.prior_epoch !== 'string'
      || !/^[1-9][0-9]{0,18}$/.test(value.prior_epoch) || BigInt(value.prior_epoch) >= 9223372036854775807n
      || !['1', '2'].includes(value.prior_version))) throw denied();
  // Copy before asynchronous work; later caller mutations cannot change the
  // body or the displayed immutable server-approved snapshot.
  return Object.freeze({ ...Object.fromEntries(SNAPSHOT_FIELDS.map((key) => [key, value[key]])),
    room_ids: Object.freeze([...value.room_ids]), grant_expires_at: new Date(value.grant_expires_at).toISOString() });
}
function sameSnapshot(a, b) {
  return SNAPSHOT_FIELDS.every((key) => key === 'room_ids'
    ? a.room_ids.length === b.room_ids.length && a.room_ids.every((room, i) => room === b.room_ids[i])
    : a[key] === b[key]);
}
function checkedStatus(value, pendingOnly = false) {
  const pending = value?.state === 'pending';
  if (!exactKeys(value, pending ? ['state', 'pending_id'] : ['state'])
      || (pendingOnly && !pending) || (pending ? !isID(value.pending_id) : !['ready', 'claimed', 'cancelled', 'expired'].includes(value.state))) throw unavailable();
  return Object.freeze(pending ? { state: value.state, pending_id: value.pending_id } : { state: value.state });
}

export class MCPOwnerReview {
  #session;
  #fetch;
  #reviews = new WeakMap();

  constructor({ session, fetchFn }) {
    this.#session = session;
    this.#fetch = fetchFn;
  }

  #current(generation) {
    if (this.#session.generation !== generation) throw ended();
  }

  #review(handle) {
    const review = this.#reviews.get(handle);
    if (!review) throw denied();
    this.#current(review.generation);
    return review;
  }

  async #send(action, body, generation) {
    this.#current(generation);
    const token = await this.#session.validAccessToken();
    this.#current(generation);
    if (typeof token !== 'string' || !token) throw ended();
    let result;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      result = await this.#fetch(PREFIX + action, {
        method: 'POST', mode: 'same-origin', credentials: 'omit', cache: 'no-store',
        redirect: 'error', referrerPolicy: 'no-referrer', signal: controller.signal,
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'X-Vault-MCP-Review': '1' },
        body: JSON.stringify(body),
      });
      this.#current(generation);
      if (!result.ok) {
        // Never echo arbitrary backend error strings or retry 401, including
        // after a potentially committed one-use confirmation.
        throw new ApiError(result.status, 'review_rejected', 'Запрос согласия отклонён');
      }
      if (action === 'cancel') {
        if (result.status !== 204) throw unavailable();
        return null;
      }
      if (result.status !== 200 || result.headers?.get?.('Content-Type')?.split(';')[0] !== 'application/json') throw unavailable();
      const text = await result.text();
      this.#current(generation);
      if (text.length > 16 * 1024) throw unavailable();
      return JSON.parse(text);
    } catch (err) {
      this.#current(generation);
      if (err instanceof ApiError) throw err;
      throw unavailable();
    } finally {
      clearTimeout(timer);
    }
  }

  async prepare(proposed) {
    const generation = this.#session.generation;
    const request = snapshot(proposed);
    const response = await this.#send('prepare', request, generation);
    this.#current(generation);
    if (!exactKeys(response, ['review_id', 'snapshot', 'created_at', 'expires_at', 'challenge']) || !isID(response.review_id)
        || typeof response.challenge !== 'string' || !CHALLENGE.test(response.challenge)
        || typeof response.created_at !== 'string' || typeof response.expires_at !== 'string') throw unavailable();
    let approved;
    try { approved = snapshot(response.snapshot); } catch { throw unavailable(); }
    const created = Date.parse(response.created_at);
    const expires = Date.parse(response.expires_at);
    if (!sameSnapshot(request, approved) || !Number.isFinite(created) || !Number.isFinite(expires)
        || expires <= created || expires - created > 120_000 || expires > Date.parse(approved.grant_expires_at)) throw unavailable();
    // Challenge remains only in the private in-memory handle state. It is
    // never returned to presentation code or written into sessionStorage.
    const handle = Object.freeze({ review_id: response.review_id, snapshot: approved, created_at: response.created_at, expires_at: response.expires_at });
    this.#reviews.set(handle, { generation, id: response.review_id, challenge: response.challenge, used: false });
    return handle;
  }

  async confirm(handle, password) {
    const review = this.#review(handle);
    if (review.used || typeof password !== 'string' || password.length === 0 || new TextEncoder().encode(password).length > 128) throw denied();
    // Intent is one-use locally before any async token lookup/fetch. Even if
    // 401, disconnect or malformed response follows, use explicit status,
    // never repeat the password. A fresh review needs a fresh explicit action.
    review.used = true;
    const challenge = review.challenge;
    review.challenge = '';
    const result = await this.#send('confirm', { review_id: review.id, challenge, password }, review.generation);
    this.#current(review.generation);
    return checkedStatus(result, true);
  }

  async status(handle) {
    const review = this.#review(handle);
    const result = await this.#send('status', { review_id: review.id }, review.generation);
    this.#current(review.generation);
    return checkedStatus(result);
  }

  async cancel(handle) {
    const review = this.#review(handle);
    review.used = true;
    review.challenge = '';
    await this.#send('cancel', { review_id: review.id }, review.generation);
    this.#current(review.generation);
  }
}
