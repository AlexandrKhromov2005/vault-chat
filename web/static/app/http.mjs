// HTTP access to the Gateway's JSON API.

// ApiError is a failed request. status is the HTTP status, or 0 when the
// Gateway could not be reached; code is the Gateway's machine-readable code.
// retryAfterMs is the parsed Retry-After delay, in milliseconds, when sent.
export class ApiError extends Error {
  constructor(status, code, message, retryAfterMs = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfterMs = retryAfterMs;
  }
}

const IMF_FIXDATE = /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function parseHttpDate(text) {
  const match = IMF_FIXDATE.exec(text);
  if (!match) return null;
  const [, weekday, dayText, monthText, yearText, hourText, minuteText, secondText] = match;
  const day = Number(dayText);
  const month = MONTHS[monthText];
  const year = Number(yearText);
  const hour = Number(hourText);
  const minute = Number(minuteText);
  const second = Number(secondText);
  if (hour > 23 || minute > 59 || second > 59) return null;
  const date = new Date(0);
  date.setUTCFullYear(year, month, day);
  date.setUTCHours(hour, minute, second, 0);
  if (
    date.getUTCFullYear() !== year
    || date.getUTCMonth() !== month
    || date.getUTCDate() !== day
    || date.getUTCHours() !== hour
    || date.getUTCMinutes() !== minute
    || date.getUTCSeconds() !== second
    || WEEKDAYS[date.getUTCDay()] !== weekday
  ) {
    return null;
  }
  return date.getTime();
}

// parseRetryAfter reads Retry-After as delay-seconds or an HTTP date and
// returns milliseconds, or null when the header is absent or invalid.
export function parseRetryAfter(value, now = Date.now()) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!text) return null;
  if (/^\d+$/.test(text)) {
    const seconds = Number(text);
    if (!Number.isSafeInteger(seconds) || seconds > Math.floor(Number.MAX_SAFE_INTEGER / 1000)) return null;
    return seconds * 1000;
  }
  const at = parseHttpDate(text);
  if (at === null) return null;
  return Math.max(0, at - now);
}

// requestJSON sends a request with an optional body and bearer token and
// returns the parsed JSON response, or null for 204 No Content. A FormData
// body is sent as multipart; anything else as JSON. Errors in the Gateway's
// envelope {"error":{"code","message"}} become ApiError. parseResponse parses
// successful response text; it defaults to JSON.parse.
export async function requestJSON(
  fetchFn,
  method,
  path,
  { body, token, timeoutMs, parseResponse } = {},
) {
  return readResponse(await send(fetchFn, method, path, { body, token, timeoutMs }), parseResponse);
}

// requestBlob downloads a response body as a Blob, for file contents.
export async function requestBlob(fetchFn, path, { token } = {}) {
  const response = await send(fetchFn, 'GET', path, { token });
  if (!response.ok) await readResponse(response); // throws ApiError
  return response.blob();
}

async function send(fetchFn, method, path, { body, token, timeoutMs }) {
  const headers = {};
  let payload;
  if (body instanceof FormData) {
    // fetch sets multipart/form-data with the boundary itself.
    payload = body;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  if (token) headers.Authorization = `Bearer ${token}`;

  const init = { method, headers, body: payload };
  let controller = null;
  let timer;
  let timedOut = false;
  if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    controller = new AbortController();
    init.signal = controller.signal;
  }
  try {
    return await new Promise((resolve, reject) => {
      if (controller) {
        timer = setTimeout(() => {
          timedOut = true;
          controller.abort();
          reject(new ApiError(0, 'timeout', 'Превышено время ожидания'));
        }, timeoutMs);
      }
      Promise.resolve(fetchFn(path, init)).then(resolve, reject);
    });
  } catch (err) {
    if (timedOut) throw new ApiError(0, 'timeout', 'Превышено время ожидания');
    if (err instanceof ApiError) throw err;
    throw new ApiError(0, 'network', 'Нет связи с сервером');
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function readResponse(response, parseResponse = JSON.parse) {
  if (response.status === 204) return null;

  const text = await response.text();
  if (!response.ok) {
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    const error = data && typeof data.error === 'object' ? data.error : null;
    throw new ApiError(
      response.status,
      error?.code ?? 'http_error',
      error?.message ?? `Ошибка сервера (HTTP ${response.status})`,
      parseRetryAfter(response.headers?.get?.('Retry-After')),
    );
  }
  if (!text) return null;
  if (parseResponse === JSON.parse) {
    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  }
  return parseResponse(text);
}
