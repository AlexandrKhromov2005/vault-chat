// Small in-memory browser fakes for the device-identity tests. They implement
// only the operations the client and worker use; no browser framework is
// required.

import { webcrypto, randomUUID } from 'node:crypto';
import { createDeviceIdentityWorkerHandler } from '../static/app/device-identity-worker.mjs';

const copy = (value) => {
  if (value === null || typeof value !== 'object') return value;
  if (value.type === 'private' || value.type === 'public') return value;
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (Array.isArray(value)) return value.map(copy);
  const result = {};
  for (const [key, item] of Object.entries(value)) result[key] = copy(item);
  return result;
};

class FakeRequest {
  result = undefined;
  error = null;
  onsuccess = null;
  onerror = null;
}

class FakeObjectStore {
  constructor(tx, store) {
    this.tx = tx;
    this.store = store;
  }

  get(key) {
    const request = new FakeRequest();
    this.tx._start(() => this.store.get(key), request);
    return request;
  }

  put(value) {
    if (this.tx.mode !== 'readwrite') throw new Error('read-only transaction');
    const request = new FakeRequest();
    this.tx._start(() => {
      if (this.tx.failWrites) throw new Error('synthetic write failure');
      const key = value?.storageKey;
      if (typeof key !== 'string') throw new Error('missing key');
      this.store.set(key, copy(value));
      return key;
    }, request);
    return request;
  }

  delete(key) {
    if (this.tx.mode !== 'readwrite') throw new Error('read-only transaction');
    const request = new FakeRequest();
    this.tx._start(() => {
      if (this.tx.failWrites) throw new Error('synthetic write failure');
      this.store.delete(key);
      return undefined;
    }, request);
    return request;
  }
}

class FakeTransaction {
  constructor(db, mode) {
    this.db = db;
    this.mode = mode;
    this.failWrites = db.idb.failWrites;
    this.oncomplete = null;
    this.onerror = null;
    this.onabort = null;
    this.error = null;
    this._pending = 0;
    this._finished = false;
    this._completeTimer = null;
  }

  objectStore(name) {
    const store = this.db.stores.get(name);
    if (!store) throw new Error(`missing object store ${name}`);
    return new FakeObjectStore(this, store);
  }

  _start(operation, request) {
    if (this._finished) throw new Error('inactive transaction');
    clearTimeout(this._completeTimer);
    this._pending++;
    setTimeout(() => {
      if (this._finished) return;
      try {
        request.result = operation();
        request.onsuccess?.({ target: request });
      } catch (err) {
        request.error = err;
        this.error = err;
        request.onerror?.({ target: request });
        this.onerror?.({ target: this });
      } finally {
        this._pending--;
        if (this._pending === 0) {
          this._completeTimer = setTimeout(() => {
            if (this._finished || this._pending !== 0) return;
            this._finished = true;
            if (this.error) this.onabort?.({ target: this });
            else this.oncomplete?.({ target: this });
          }, 0);
        }
      }
    }, 0);
  }
}

class FakeDatabase {
  constructor(db) {
    this.db = db;
    Object.defineProperty(this, 'idb', { value: db.idb });
  }

  createObjectStore(name) {
    if (!this.db.stores.has(name)) this.db.stores.set(name, new Map());
    return { name };
  }

  transaction(names, mode = 'readonly') {
    return new FakeTransaction(this.db, mode);
  }
}

export class FakeIndexedDB {
  constructor({ failOpen = false, failWrites = false } = {}) {
    this.databases = new Map();
    this.failOpen = failOpen;
    this.failWrites = failWrites;
    this.openCalls = 0;
  }

  open(name, version = 1) {
    this.openCalls++;
    const request = new FakeRequest();
    const requestState = { result: undefined };
    Object.defineProperty(request, 'result', {
      get: () => requestState.result,
      set: (value) => { requestState.result = value; },
    });
    setTimeout(() => {
      if (this.failOpen) {
        request.error = new Error('open failed');
        request.onerror?.({ target: request });
        return;
      }
      let state = this.databases.get(name);
      if (!state) {
        state = { name, version: 0, stores: new Map(), idb: this };
        this.databases.set(name, state);
      }
      const db = new FakeDatabase(state);
      requestState.result = db;
      if (state.version < version) {
        state.version = version;
        request.onupgradeneeded?.({ target: request, oldVersion: 0, newVersion: version });
      }
      request.onsuccess?.({ target: request });
    }, 0);
    return request;
  }

  records(name = 'vault-device-identity', storeName = 'identities') {
    return this.databases.get(name)?.stores.get(storeName);
  }
}

export class FakeLocks {
  constructor() {
    this._queues = new Map();
    this._active = new Set();
    this.calls = [];
    this.held = [];
    this.active = 0;
    this.maxActive = 0;
  }

  request(name, optionsOrCallback, maybeCallback) {
    const options = typeof optionsOrCallback === 'function' ? {} : optionsOrCallback;
    const callback = typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback;
    this.calls.push({ name, mode: options?.mode ?? 'exclusive' });
    return new Promise((resolve, reject) => {
      const queue = this._queues.get(name) ?? [];
      queue.push({ name, callback, resolve, reject });
      this._queues.set(name, queue);
      this._pump(name);
    });
  }

  _pump(name) {
    if (this._active.has(name)) return;
    const queue = this._queues.get(name);
    if (!queue?.length) return;
    const task = queue.shift();
    this._active.add(name);
    this.active++;
    this.maxActive = Math.max(this.maxActive, this.active);
    this.held.push(name);
    Promise.resolve()
      .then(() => task.callback({ name, mode: 'exclusive' }))
      .then((value) => {
        this._active.delete(name);
        this.active--;
        task.resolve(value);
        queueMicrotask(() => this._pump(name));
      }, (error) => {
        this._active.delete(name);
        this.active--;
        task.reject(error);
        queueMicrotask(() => this._pump(name));
      });
  }
}

export function makeTestCrypto({ unsupportedEd25519 = false } = {}) {
  const calls = [];
  const base = webcrypto;
  const subtle = {
    async generateKey(algorithm, extractable, usages) {
      calls.push({ op: 'generateKey', algorithm: algorithm?.name ?? algorithm, extractable });
      if (unsupportedEd25519) {
        const error = new Error('Ed25519 unsupported');
        error.name = 'NotSupportedError';
        throw error;
      }
      return base.subtle.generateKey(algorithm, extractable, usages);
    },
    async importKey(format, keyData, algorithm, extractable, usages) {
      calls.push({ op: 'importKey', format, algorithm: algorithm?.name ?? algorithm });
      if (unsupportedEd25519) {
        const error = new Error('Ed25519 unsupported');
        error.name = 'NotSupportedError';
        throw error;
      }
      return base.subtle.importKey(format, keyData, algorithm, extractable, usages);
    },
    async exportKey(format, key) {
      calls.push({ op: 'exportKey', format, type: key?.type });
      if (format !== 'raw' || key?.type !== 'public') {
        throw new Error('private key export forbidden');
      }
      return base.subtle.exportKey(format, key);
    },
    async sign(algorithm, key, data) {
      calls.push({ op: 'sign', type: key?.type });
      return base.subtle.sign(algorithm, key, data);
    },
    async digest(algorithm, data) {
      calls.push({ op: 'digest' });
      return base.subtle.digest(algorithm, data);
    },
    async verify(...args) {
      return base.subtle.verify(...args);
    },
  };
  return {
    calls,
    crypto: {
      subtle,
      randomUUID: () => randomUUID(),
      getRandomValues: (array) => base.getRandomValues(array),
    },
  };
}

// makeWorkerHarness creates a Worker constructor that runs the real worker
// handler against shared fakes, as separate tabs would against one origin.
export function makeWorkerHarness(options = {}) {
  const dependencies = {
    indexedDB: options.indexedDB,
    crypto: options.crypto,
    randomUUID: options.randomUUID ?? (() => randomUUID()),
    now: options.now ?? (() => Date.parse('2026-12-18T12:00:00Z')),
    trustEngine: options.trustEngine,
  };
  const messages = [];
  const replies = [];
  const instances = [];
  class FakeWorker {
    constructor(url, init) {
      this.url = url;
      this.init = init;
      this.onmessage = null;
      this.onerror = null;
      this.onmessageerror = null;
      this.terminated = false;
      this.handler = createDeviceIdentityWorkerHandler(dependencies);
      instances.push(this);
    }

    postMessage(data) {
      messages.push(copy(data));
      const cloned = copy(data);
      queueMicrotask(async () => {
        if (this.terminated) return;
        let reply;
        if (options.tamper) reply = await options.tamper(cloned, this.handler);
        else reply = await this.handler(cloned);
        if (this.terminated) return;
        replies.push(copy(reply));
        this.onmessage?.({ data: reply });
      });
    }

    terminate() {
      this.terminated = true;
    }

    emit(data) {
      this.onmessage?.({ data });
    }
  }
  return { Worker: FakeWorker, messages, replies, instances };
}

export function fakeDeviceApi(initialHandler = null) {
  const calls = [];
  const routes = [];
  const api = {
    calls,
    on(method, path, handler) {
      const match = path.endsWith('*')
        ? (actual) => actual.startsWith(path.slice(0, -1))
        : (actual) => actual === path;
      routes.push({ method, match, handler });
      return api;
    },
    setHandler(handler) {
      initialHandler = handler;
      return api;
    },
    async call(method, path, options = {}) {
      const call = {
        method,
        path,
        body: options?.body,
        timeoutMs: options?.timeoutMs,
      };
      calls.push(call);
      for (let i = routes.length - 1; i >= 0; i--) {
        const route = routes[i];
        if (route.method === method && route.match(path)) return route.handler(call);
      }
      if (initialHandler) return initialHandler(call);
      throw new Error(`unexpected API ${method} ${path}`);
    },
  };
  return api;
}
