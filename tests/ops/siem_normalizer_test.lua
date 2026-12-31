-- Standalone Lua regression tests for deployments/siem/normalize.lua.
-- No external dependencies: run with `lua tests/ops/siem_normalizer_test.lua`.

local script = (arg and arg[0]) or "tests/ops/siem_normalizer_test.lua"
if type(script) == "string" and script:sub(1, 1) ~= "/" and type(debug) == "table" then
  local info = debug.getinfo(1, "S")
  if info and type(info.source) == "string" then
    local src = info.source
    if src:sub(1, 1) == "@" then
      src = src:sub(2)
    end
    script = src
  end
end

local root = type(script) == "string" and script:match("^(.*)/tests/ops/[^/]+$") or nil
local candidates = {}
if root and root ~= "" then
  candidates[#candidates + 1] = root .. "/deployments/siem/normalize.lua"
end
candidates[#candidates + 1] = "deployments/siem/normalize.lua"
candidates[#candidates + 1] = "../deployments/siem/normalize.lua"
candidates[#candidates + 1] = "../../deployments/siem/normalize.lua"

local filter_path
for _, path in ipairs(candidates) do
  local f = io.open(path, "r")
  if f then
    f:close()
    filter_path = path
    break
  end
end
assert(filter_path, "cannot locate deployments/siem/normalize.lua")
assert(loadfile(filter_path))()
assert(type(cb_normalize) == "function", "cb_normalize must be defined by the filter file")

local passed = 0
local function fail(message)
  error(message, 2)
end

local function eq(actual, expected, label)
  if actual ~= expected then
    fail((label or "value") .. ": expected " .. tostring(expected) .. ", got " .. tostring(actual))
  end
end

local function test(name, fn)
  local ok, err = pcall(fn)
  if not ok then
    error("FAIL " .. name .. ": " .. tostring(err), 0)
  end
  passed = passed + 1
end

local ALLOWED_OUTPUT_FIELDS = {
  vault_siem_schema = true,
  timestamp = true,
  severity = true,
  service = true,
  event = true,
  request_id = true,
  actor_id = true,
  status = true,
  outcome = true,
}

local function assert_fields(out, expected)
  assert(type(out) == "table", "output must be a table")
  local seen = 0
  for key, value in pairs(out) do
    assert(ALLOWED_OUTPUT_FIELDS[key] == true, "unexpected output field: " .. tostring(key))
    assert(type(value) ~= "table", "nested output field forbidden: " .. tostring(key))
    seen = seen + 1
  end
  local expected_count = 1
  eq(out.vault_siem_schema, "v1", "filter-generated schema marker")
  for key, value in pairs(expected) do
    expected_count = expected_count + 1
    if out[key] ~= value then
      fail("field " .. tostring(key) .. ": expected " .. tostring(value) .. ", got " .. tostring(out[key]))
    end
  end
  eq(seen, expected_count, "exact output field count")
end

local function assert_no_secret(out, secret)
  local function scan(value, path)
    if type(value) == "string" then
      if value:find(secret, 1, true) then
        fail("secret sentinel leaked at " .. path)
      end
    elseif type(value) == "table" then
      for key, child in pairs(value) do
        scan(tostring(key), path .. ".key")
        scan(child, path .. "." .. tostring(key))
      end
    end
  end
  scan(out, "output")
  if type(out) == "table" then
    for key, value in pairs(out) do
      if type(value) == "string" and value:find(secret, 1, true) then
        fail("secret sentinel leaked in " .. tostring(key))
      end
    end
  end
end

local function collector_record(record)
  if type(record) ~= "table" then return record end
  return {kubernetes = record.kubernetes, log_fields = record, log = record.log, PRIORITY = record.PRIORITY}
end

local function emit(tag, timestamp, record)
  local code, out_timestamp, out = cb_normalize(tag, timestamp, collector_record(record))
  eq(code, 1, "emit return code")
  eq(out_timestamp, timestamp, "timestamp passthrough")
  assert(type(out) == "table", "emit must return a table")
  assert(out ~= record, "emit must return a new table")
  return out
end

local function drop(tag, timestamp, record)
  local code, _, out = cb_normalize(tag, timestamp, collector_record(record))
  eq(code, -1, "drop return code")
  assert(out == nil, "drop must not return a record")
end

local function raw_emit(tag, timestamp, record)
  local code, out_timestamp, out = cb_normalize(tag, timestamp, record)
  eq(code, 1, "raw emit return code")
  eq(out_timestamp, timestamp, "raw timestamp passthrough")
  assert(type(out) == "table", "raw emit must return a table")
  return out
end

local function kube_tag(container, namespace, pod)
  return "kube.var.log.containers."
    .. (pod or (container .. "-pod"))
    .. "_" .. (namespace or "vault-chat")
    .. "_" .. container
    .. "-" .. string.rep("0123456789abcdef", 4) .. ".log"
end

local function kube_record(label, namespace, fields)
  local record = {
    kubernetes = {
      namespace_name = namespace or "vault-chat",
      labels = { app = label },
    },
  }
  if fields then
    for key, value in pairs(fields) do
      record[key] = value
    end
  end
  return record
end

test("maps every approved collector service identifier and namespace", function()
  local cases = {
    { "gateway", "gateway" },
    { "waf", "gateway" },
    { "auth", "auth" },
    { "chat", "chat" },
    { "media", "media" },
    { "media-preview-1", "media" },
    { "media-preview-2", "media" },
    { "calls", "calls" },
    { "postgres", "postgres" },
    { "auth-postgres", "auth-postgres" },
    { "chat-postgres", "chat-postgres" },
    { "media-postgres", "media-postgres" },
    { "calls-postgres", "calls-postgres" },
    { "redis", "redis" },
    { "profile-cache", "profile-cache" },
    { "nats", "nats" },
    { "haproxy", "haproxy" },
    { "minio", "minio" },
    { "coturn", "coturn" },
  }
  for _, item in ipairs(cases) do
    local out = emit(kube_tag(item[1]), 1700000000.5, kube_record(item[1], "vault-chat", {
      level = "INFO",
      event = "service_lifecycle",
    }))
    assert_fields(out, {
      timestamp = 1700000000.5,
      severity = "INFO",
      service = item[2],
      event = "service_lifecycle",
      outcome = "UNKNOWN",
    })
  end
  for _, tag in ipairs({ "k3s", "host", "service.k3s", "systemd.k3s", "k3s.service" }) do
    local out = emit(tag, 1700000001, { level = "INFO", event = "system" })
    assert_fields(out, {
      timestamp = 1700000001,
      severity = "INFO",
      service = "host",
      event = "system",
      outcome = "UNKNOWN",
    })
  end
  for _, ns in ipairs({ "vault-chat", "vault-chat-preview", "vault-chat-edge" }) do
    local out = emit(kube_tag("auth", ns), 1, kube_record("auth", ns, {
      level = "INFO",
      event = "service_lifecycle",
    }))
    eq(out.service, "auth", "namespace allowlist " .. ns)
  end
  -- Tag-only metadata without a pod label map still requires an allowlisted
  -- tag namespace and exact container identifier.
  local out = emit(kube_tag("auth"), 1, { level = "INFO", event = "service_lifecycle" })
  eq(out.service, "auth", "tag-only fallback")
end)

test("real StatefulSet shared container names preserve component domains", function()
  for _, domain in ipairs({"auth-postgres", "chat-postgres", "media-postgres", "calls-postgres"}) do
    local out = emit(kube_tag("postgres", "vault-chat", domain .. "-0"), 1,
      kube_record(domain, "vault-chat", {level = "INFO", event = "database"}))
    eq(out.service, domain, "database domain")
  end
  local out = emit(kube_tag("redis", "vault-chat", "profile-cache-0"), 1,
    kube_record("profile-cache", "vault-chat", {level = "INFO", event = "cache"}))
  eq(out.service, "profile-cache", "cache domain")
end)

test("enforces namespace and service label allowlists and rejects conflicts", function()
  drop(kube_tag("auth", "vault-chat"), 1, {
    kubernetes = { namespace_name = "vault-chat-preview", labels = { app = "auth" } },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("auth", "vault-chat"), 1, {
    kubernetes = { namespace_name = "default", labels = { app = "auth" } },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("auth", "default"), 1, {
    kubernetes = { namespace_name = "default", labels = { app = "auth" } },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("gateway"), 1, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "auth" } },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("gateway"), 1, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "unapproved" } },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("unknown"), 1, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "auth" } },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("auth"), 1, {
    kubernetes = {
      namespace_name = "vault-chat",
      namespace = "vault-chat-preview",
      labels = { app = "auth" },
    },
    level = "INFO", event = "service_lifecycle",
  })
  drop(kube_tag("auth"), 1, {
    kubernetes = "not-a-map",
    level = "INFO", event = "service_lifecycle",
  })
  drop("kube.var.log.containers.evil_vault-chat_evil-deadbeef.log", 1, {
    level = "INFO", event = "service_lifecycle",
  })
  drop("untrusted.tag", 1, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "auth" } },
    service = "auth",
    level = "INFO", event = "service_lifecycle",
  })
end)

test("ignores forged service fields in event content", function()
  local record = {
    service = "auth",
    app = "auth",
    component = "auth",
    labels = { app = "auth" },
    kubernetes = { namespace_name = "vault-chat", labels = { app = "gateway" } },
    level = "INFO",
    event = "service_lifecycle",
  }
  local out = emit(kube_tag("gateway"), 1, record)
  assert_fields(out, {
    timestamp = 1,
    severity = "INFO",
    service = "gateway",
    event = "service_lifecycle",
    outcome = "UNKNOWN",
  })
end)

test("emits only approved bounded fields from a valid event", function()
  local secret = "SYNTHETIC-SECRET-SENTINEL-VALID-1"
  local actor = "11111111-2222-4333-8444-555555555555"
  local request_id = "550e8400-e29b-41d4-a716-446655440000"
  local record = {
    kubernetes = {
      namespace_name = "vault-chat",
      labels = { app = "gateway", extra = secret },
    },
    level = "INFO",
    msg = "http request",
    method = "GET",
    path = "/api/v1/rooms/" .. secret,
    status = 200,
    duration_ms = 12,
    request_id = request_id,
    actor_id = actor,
    log = "raw " .. secret,
    message = secret,
    error = secret,
    headers = { authorization = secret, ["x-secret"] = secret },
    body = secret,
    url = "https://example.invalid/" .. secret,
    token = secret,
    pii = "alice@example.invalid",
    nested = { secret = secret, inner = { secret = secret } },
    unknown_field = secret,
  }
  local timestamp = 1700000000.5
  local out = emit(kube_tag("gateway"), timestamp, record)
  assert_fields(out, {
    timestamp = timestamp,
    severity = "INFO",
    service = "gateway",
    event = "http_request",
    request_id = request_id,
    actor_id = actor,
    status = 200,
    outcome = "SUCCESS",
  })
  assert_no_secret(out, secret)
  assert_no_secret(out, "alice@example.invalid")
  assert(out.headers == nil and out.nested == nil and out.kubernetes == nil)
  eq(record.log, "raw " .. secret, "source record must not be mutated")
  eq(record.level, "INFO", "source record level unchanged")
end)

test("uses only the Fluent Bit callback timestamp", function()
  local source_time = "2099-01-01T00:00:00.000000000Z"
  local record = kube_record("gateway", "vault-chat", {
    level = "INFO",
    msg = "http request",
    status = 204,
    time = source_time,
    timestamp = "1999-01-01T00:00:00Z",
  })
  local out = emit(kube_tag("gateway"), 1700000123.25, record)
  assert_fields(out, {
    timestamp = 1700000123.25,
    severity = "INFO",
    service = "gateway",
    event = "http_request",
    status = 204,
    outcome = "SUCCESS",
  })
  local code, _, dropped = cb_normalize(kube_tag("gateway"), source_time, record)
  eq(code, -1, "non-numeric callback timestamp drops")
  assert(dropped == nil)
end)

test("exports only UUIDv4 request IDs; rejects token-like header-safe text", function()
  local function record_with(id)
    return kube_record("gateway", "vault-chat", {
      level = "INFO",
      msg = "http request",
      status = 204,
      request_id = id,
    })
  end
  local valid = {
    "550e8400-e29b-41d4-a716-446655440000",
  }
  for _, id in ipairs(valid) do
    local out = emit(kube_tag("gateway"), 1, record_with(id))
    assert_fields(out, {
      timestamp = 1,
      severity = "INFO",
      service = "gateway",
      event = "http_request",
      request_id = id,
      status = 204,
      outcome = "SUCCESS",
    })
  end
  local secret = "SECRET-REQUEST-ID-SENTINEL"
  local invalid = {
    "",
    "req-1", "A.b_c-9", string.rep("a", 64),
    string.rep("a", 65),
    "bad/id",
    "bad id",
    "bad\nid",
    secret,
    123,
    true,
    { id = "nested" },
  }
  for _, id in ipairs(invalid) do
    local out = emit(kube_tag("gateway"), 1, record_with(id))
    assert_fields(out, {
      timestamp = 1,
      severity = "INFO",
      service = "gateway",
      event = "http_request",
      status = 204,
      outcome = "SUCCESS",
    })
    assert_no_secret(out, secret)
  end
end)

test("accepts actor UUID only for approved services and event categories", function()
  local actor = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
  local function record_for(label, fields)
    return kube_record(label, "vault-chat", fields)
  end

  local out = emit(kube_tag("gateway"), 1, record_for("gateway", {
    level = "INFO", msg = "http request", status = 200, actor_id = actor,
  }))
  eq(out.actor_id, actor, "approved actor")

  out = emit(kube_tag("gateway"), 1, record_for("gateway", {
    level = "INFO", event = "service_lifecycle", status = 200, actor_id = actor,
  }))
  assert(out.actor_id == nil, "actor omitted for unapproved event")

  out = emit(kube_tag("auth-postgres"), 1, record_for("auth-postgres", {
    level = "INFO", msg = "http request", status = 200, actor_id = actor,
  }))
  eq(out.service, "auth-postgres", "infra service mapped")
  assert(out.actor_id == nil, "actor omitted for infra service")

  local invalid = {
    "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
    "{aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee}",
    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee-x",
    "not-a-uuid",
    "",
  }
  for _, value in ipairs(invalid) do
    out = emit(kube_tag("gateway"), 1, record_for("gateway", {
      level = "INFO", msg = "http request", status = 200, actor_id = value,
    }))
    assert(out.actor_id == nil, "invalid actor omitted: " .. tostring(value))
    assert_fields(out, {
      timestamp = 1,
      severity = "INFO",
      service = "gateway",
      event = "http_request",
      status = 200,
      outcome = "SUCCESS",
    })
  end
end)

test("validates status integers and normalizes outcome enum", function()
  local cases = {
    { 100, "SUCCESS" },
    { 200, "SUCCESS" },
    { 204, "SUCCESS" },
    { 302, "SUCCESS" },
    { 399, "SUCCESS" },
    { 400, "FAILURE" },
    { 401, "DENIED" },
    { 403, "DENIED" },
    { 404, "FAILURE" },
    { 429, "DENIED" },
    { 500, "ERROR" },
    { 503, "ERROR" },
    { 599, "ERROR" },
  }
  for _, item in ipairs(cases) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = "INFO", msg = "http request", status = item[1],
    }))
    eq(out.status, item[1], "status " .. tostring(item[1]))
    eq(out.outcome, item[2], "outcome for status " .. tostring(item[1]))
  end

  local invalid = { 99, 600, 200.5, "200", true, { 200 }, math.huge, -math.huge, 0 / 0 }
  for _, status in ipairs(invalid) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = "INFO", msg = "http request", status = status,
    }))
    assert(out.status == nil, "invalid status omitted")
    eq(out.outcome, "UNKNOWN", "invalid status outcome")
  end

  local outcome_fields = {
    success = "SUCCESS",
    delivery_failed = "FAILURE",
    discarded = "FAILURE",
    denied = "DENIED",
    error = "ERROR",
  }
  for raw, want in pairs(outcome_fields) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = "INFO", event = "service_lifecycle", outcome = raw,
    }))
    eq(out.outcome, want, "structured outcome " .. raw)
  end

  local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "ERROR", msg = "gateway failed",
  }))
  eq(out.outcome, "ERROR", "error severity without status gives error outcome")

  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO", msg = "waf matched request", blocked = true,
  }))
  eq(out.event, "waf_block", "blocked WAF event")
  eq(out.outcome, "DENIED", "blocked WAF outcome")

  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO", msg = "waf matched request", blocked = false,
  }))
  eq(out.event, "waf_match", "matched but not blocked WAF event")
  eq(out.outcome, "UNKNOWN", "unblocked WAF outcome")

  local secret = "SECRET-OUTCOME-SENTINEL"
  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO", msg = "http request", outcome = secret,
  }))
  eq(out.outcome, "UNKNOWN", "unknown outcome string ignored")
  assert_no_secret(out, secret)
end)

test("normalizes IP ACL denial as sanitized security event", function()
  local secret = "ACL-FORGED-SECRET"
  local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "WARN", msg = "IP ACL deny", status = 403,
    request_id = "123e4567-e89b-42d3-a456-426614174000",
    headers = {["X-Forwarded-For"] = secret}, remote_ip = secret,
  }))
  assert_fields(out, {
    timestamp = 1, severity = "WARN", service = "gateway",
    event = "ip_acl_denied", outcome = "DENIED", status = 403,
    request_id = "123e4567-e89b-42d3-a456-426614174000",
  })
  assert_no_secret(out, secret)
end)

test("normalizes strict quota and role events without raw identifiers or secrets", function()
  local secret = "RBAC-RAW-SECRET"
  for _, case in ipairs({
    {"waf strict quota denied", 429, "waf_quota_denied", "DENIED"},
    {"waf strict quota unavailable", 503, "waf_quota_unavailable", "ERROR"},
  }) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = "WARN", msg = case[1], status = case[2], remote_ip = secret,
    }))
    assert_fields(out, {
      timestamp = 1, severity = "WARN", service = "gateway", event = case[3],
      outcome = case[4], status = case[2],
    })
    assert_no_secret(out, secret)
  end
  local out = emit(kube_tag("chat"), 1, kube_record("chat", "vault-chat", {
    level = "INFO", msg = "room member role changed", outcome = "success",
    request_id = "123e4567-e89b-42d3-a456-426614174000",
    actor_id = "123e4567-e89b-42d3-a456-426614174001",
    room_id = secret, target_id = secret, role = "moderator",
    token = secret,
  }))
  assert_fields(out, {
    timestamp = 1, severity = "INFO", service = "chat", event = "room_role_changed",
    outcome = "SUCCESS", request_id = "123e4567-e89b-42d3-a456-426614174000",
    actor_id = "123e4567-e89b-42d3-a456-426614174001",
  })
  assert_no_secret(out, secret)
end)

test("normalizes authenticated role denial with only correlated actor", function()
  local secret = "SYNTHETIC-PRIVATE-ROLE-PAYLOAD"
  local actor = "123e4567-e89b-42d3-a456-426614174001"
  local request = "123e4567-e89b-42d3-a456-426614174000"
  local function event(outcome)
    return {
      level = "WARN", msg = "room member role change denied", outcome = outcome,
      actor_id = actor, request_id = request, room_id = secret,
      target_id = secret, role = secret, token = secret, error = secret,
    }
  end
  local out = emit(kube_tag("chat"), 1, kube_record("chat", "vault-chat", event("denied")))
  assert_fields(out, {
    timestamp = 1, severity = "WARN", service = "chat", event = "room_role_change_denied",
    outcome = "DENIED", actor_id = actor, request_id = request,
  })
  assert_no_secret(out, secret)
  local wrong_service = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", event("denied")))
  assert_fields(wrong_service, {
    timestamp = 1, severity = "WARN", service = "gateway", event = "unclassified",
    outcome = "DENIED", request_id = request,
  })
  assert_no_secret(wrong_service, secret)
  local wrong_outcome = emit(kube_tag("chat"), 1, kube_record("chat", "vault-chat", event("success")))
  assert_fields(wrong_outcome, {
    timestamp = 1, severity = "WARN", service = "chat", event = "unclassified",
    outcome = "SUCCESS", request_id = request,
  })
  assert_no_secret(wrong_outcome, secret)
  local raw_status = event("denied")
  raw_status.status = secret
  local malformed_status = emit(kube_tag("chat"), 1, kube_record("chat", "vault-chat", raw_status))
  assert_fields(malformed_status, {
    timestamp = 1, severity = "WARN", service = "chat", event = "unclassified",
    outcome = "DENIED", request_id = request,
  })
  assert_no_secret(malformed_status, secret)
end)

test("normalizes severity without false elevation from text or status", function()
  local levels = {
    DEBUG = "DEBUG",
    INFO = "INFO",
    WARN = "WARN",
    WARNING = "WARN",
    ERROR = "ERROR",
    FATAL = "FATAL",
  }
  for raw, want in pairs(levels) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = raw, msg = "http request", status = 200,
    }))
    eq(out.severity, want, "severity " .. raw)
  end

  local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "info", msg = "http request", status = 200,
  }))
  eq(out.severity, "INFO", "case-insensitive known severity")

  local secret = "SECRET-SEVERITY-TEXT"
  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO",
    msg = "ERROR FATAL " .. secret,
    status = 500,
    error = secret,
  }))
  eq(out.severity, "INFO", "message text must not elevate severity")
  eq(out.event, "unclassified", "unknown message category")
  eq(out.outcome, "ERROR", "status outcome still derived")
  assert_no_secret(out, secret)

  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    msg = "http request", status = 500,
  }))
  eq(out.severity, "INFO", "missing severity defaults to INFO")

  out = emit(kube_tag("postgres"), 1, kube_record("postgres", "vault-chat", {
    level = "CRITICAL", event = "database",
  }))
  eq(out.severity, "INFO", "unknown infra severity defaults to INFO")
  eq(out.event, "database")

  out = emit(kube_tag("gateway"), 1, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "gateway" } },
    severity = "warn",
    event = "service_lifecycle",
  })
  eq(out.severity, "WARN", "exact severity field fallback")

  out = emit(kube_tag("gateway"), 1, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "gateway" } },
    log = "FATAL ERROR " .. secret,
  })
  eq(out.severity, "UNKNOWN", "raw-only record is malformed and UNKNOWN")
  eq(out.event, "malformed")
end)

test("maps only exact known messages and allowlisted structured fields to event enum", function()
  local messages = {
    ["http request"] = "http_request",
    ["waf matched request"] = "waf_match",
    ["waf inspection failed"] = "waf_error",
    ["panic recovered"] = "panic",
    ["gateway listening"] = "service_lifecycle",
    ["chat events drained"] = "event_bus",
    ["push signal broker error"] = "push",
    ["mail job handled"] = "mail",
    ["agent realtime connected"] = "agent",
    ["presence write failed; records expire or are rewritten by the next refresh"] = "presence",
    ["media cleanup failed"] = "media_maintenance",
  }
  for msg, want in pairs(messages) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = "INFO", msg = msg,
    }))
    eq(out.event, want, "message " .. msg)
  end

  for _, event in ipairs({
    "service_lifecycle", "database", "cache", "proxy", "system", "call",
  }) do
    local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
      level = "INFO", event = event,
    }))
    eq(out.event, event, "structured event " .. event)
  end

  local secret = "SECRET-EVENT-SENTINEL"
  local out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO", msg = secret, event = secret,
  }))
  eq(out.event, "unclassified", "arbitrary event strings rejected")
  assert_no_secret(out, secret)

  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO", method = "GET", status = 204,
  }))
  eq(out.event, "http_request", "allowlisted structured request fields")

  out = emit(kube_tag("gateway"), 1, kube_record("gateway", "vault-chat", {
    level = "INFO", method = "TRACE", status = 204,
  }))
  eq(out.event, "unclassified", "method outside allowlist rejected")
end)

test("replaces malformed or raw-only records with minimal metadata events", function()
  local secret = "SECRET-CRI-SOURCE-SENTINEL"
  local timestamp = 1700000123.75
  local record = {
    kubernetes = {
      namespace_name = "vault-chat",
      labels = { app = "gateway", extra = secret },
    },
    log = "2026-12-24T00:00:00Z stdout F {\"level\":\"ERROR\",\"msg\":\"http request\",\"token\":\"" .. secret .. "\"}",
    stream = "stdout",
    time = "2099-01-01T00:00:00Z",
    headers = { authorization = secret },
    body = secret,
    nested = { secret = secret },
  }
  local out = emit(kube_tag("gateway"), timestamp, record)
  assert_fields(out, {
    timestamp = timestamp,
    severity = "UNKNOWN",
    service = "gateway",
    event = "malformed",
    outcome = "UNKNOWN",
  })
  assert_no_secret(out, secret)

  local out2 = emit("host", timestamp, "raw " .. secret)
  assert_fields(out2, {
    timestamp = timestamp,
    severity = "UNKNOWN",
    service = "host",
    event = "malformed",
    outcome = "UNKNOWN",
  })
  assert_no_secret(out2, secret)

  local out3 = emit(kube_tag("auth"), timestamp, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "auth" } },
    level = "INFO",
    msg = secret,
    error = secret,
    nested = { secret = secret },
  })
  assert_fields(out3, {
    timestamp = timestamp,
    severity = "INFO",
    service = "auth",
    event = "unclassified",
    outcome = "UNKNOWN",
  })
  assert_no_secret(out3, secret)
end)

test("drops unknown services and never returns the original record", function()
  local secret = "SECRET-DROP-SENTINEL"
  local record = {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "gateway" } },
    level = "INFO",
    msg = "http request",
    error = secret,
  }
  drop("unknown.tag", 1, record)
  drop(kube_tag("unknown"), 1, record)
  drop(kube_tag("gateway", "default"), 1, record)
  drop("kube.var.log.containers.gateway-pod_vault-chat_gateway-0123456789abcdef.log", 1, {
    kubernetes = { namespace_name = "default", labels = { app = "gateway" } },
    level = "INFO", msg = "http request",
  })
end)

test("outer untrusted fields and nested fake schema do not bypass normalizer", function()
  local secret = "SYNTHETIC-NOT-FORWARD-THIS"
  local code, _, out = cb_normalize(kube_tag("gateway"), 1, {
    kubernetes = {namespace_name = "vault-chat", labels = {app="gateway"}},
    log_fields = {level="INFO", msg="http request", status=200, vault_siem_schema=secret, raw=secret},
    vault_siem_schema=secret, request_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", log=secret,
  })
  eq(code, 1, "normalizer emitted")
  assert_fields(out, {timestamp=1, severity="INFO", service="gateway", event="http_request", outcome="SUCCESS", status=200})
  assert_no_secret(out, secret)
  local code2, _, out2 = cb_normalize(kube_tag("gateway"), 1, {level="ERROR", msg="gateway failed", vault_siem_schema=secret})
  eq(code2, 1)
  eq(out2.event, "malformed")
  assert_no_secret(out2, secret)
end)

test("derives PostgreSQL native raw logs only from anchored prefixes and preserves DB domains", function()
  local secret = "SYNTHETIC-POSTGRES-SECRET-SENTINEL-1"
  local cases = {
    { "DEBUG1", "DEBUG", "UNKNOWN" },
    { "LOG", "INFO", "UNKNOWN" },
    { "INFO", "INFO", "UNKNOWN" },
    { "NOTICE", "INFO", "UNKNOWN" },
    { "WARNING", "WARN", "UNKNOWN" },
    { "ERROR", "ERROR", "ERROR" },
    { "FATAL", "FATAL", "ERROR" },
    { "PANIC", "FATAL", "ERROR" },
  }
  for _, item in ipairs(cases) do
    local out = raw_emit(kube_tag("postgres", "vault-chat", "postgres-0"), 1700000100, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = "postgres", extra = secret } },
      log = "2026-12-24 12:00:00.000 UTC [42] " .. item[1] .. ": " .. secret,
      status = 503,
      actor_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      request_id = "550e8400-e29b-41d4-a716-446655440000",
      level = "INFO",
      event = "service_lifecycle",
    })
    assert_fields(out, {
      timestamp = 1700000100,
      severity = item[2],
      service = "postgres",
      event = "database",
      outcome = item[3],
    })
    assert_no_secret(out, secret)
  end

  local domains = {
    { "postgres", "postgres-pod", "postgres" },
    { "auth-postgres", "auth-postgres-0", "postgres" },
    { "chat-postgres", "chat-postgres-0", "postgres" },
    { "media-postgres", "media-postgres-0", "postgres" },
    { "calls-postgres", "calls-postgres-0", "postgres" },
  }
  for _, item in ipairs(domains) do
    local out = raw_emit(kube_tag(item[3], "vault-chat", item[2]), 7, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = item[1] } },
      log = "2026-12-24 12:00:00 UTC [9] WARNING: " .. secret,
    })
    assert_fields(out, {
      timestamp = 7,
      severity = "WARN",
      service = item[1],
      event = "database",
      outcome = "UNKNOWN",
    })
    assert_no_secret(out, secret)
  end

  local out = raw_emit(kube_tag("auth-postgres", "vault-chat", "auth-postgres-0"), 9, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "auth-postgres" } },
    log = "2026-12-24 12:00:00.000 UTC [7] LOG: ERROR FATAL " .. secret,
  })
  assert_fields(out, {
    timestamp = 9,
    severity = "INFO",
    service = "auth-postgres",
    event = "database",
    outcome = "UNKNOWN",
  })
  assert_no_secret(out, secret)

  local invalid = {
    "prefix 2026-12-24 12:00:00.000 UTC [42] ERROR: " .. secret,
    "ERROR: " .. secret,
    "2026-12-24 12:00:00.000 UTC ERROR: " .. secret,
    "2026-13-24 12:00:00.000 UTC [42] ERROR: " .. secret,
    "2026-12-24 12:00:00.000 UTC [42] CRITICAL: " .. secret,
    "2026-12-24 12:00:00.000 [abc] ERROR: " .. secret,
    "FATAL ERROR " .. secret,
  }
  for _, line in ipairs(invalid) do
    local malformed = raw_emit(kube_tag("postgres"), 8, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = "postgres" } },
      log = line,
      status = 503,
      actor_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    })
    assert_fields(malformed, {
      timestamp = 8,
      severity = "UNKNOWN",
      service = "postgres",
      event = "malformed",
      outcome = "UNKNOWN",
    })
    assert_no_secret(malformed, secret)
  end
end)

test("derives NATS and Redis raw logs only from their anchored native markers", function()
  local secret = "SYNTHETIC-INFRA-SECRET-SENTINEL-2"
  local nats_cases = {
    { "[42] [DBG] ", "DEBUG", "UNKNOWN" },
    { "[42] [INF] ", "INFO", "UNKNOWN" },
    { "[42] [WRN] ", "WARN", "UNKNOWN" },
    { "[42] [ERR] ", "ERROR", "ERROR" },
    { "[42] [FTL] ", "FATAL", "ERROR" },
    { "[42] 2026/12/24 12:00:00.000000 [ERR] ", "ERROR", "ERROR" },
    { "[42] 2026/12/24 12:00:00 [WRN] ", "WARN", "UNKNOWN" },
  }
  for _, item in ipairs(nats_cases) do
    local out = raw_emit(kube_tag("nats"), 10, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = "nats" } },
      log = item[1] .. secret,
      status = 500,
      actor_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      event = "http_request",
      level = "ERROR",
    })
    assert_fields(out, {
      timestamp = 10,
      severity = item[2],
      service = "nats",
      event = "event_bus",
      outcome = item[3],
    })
    assert_no_secret(out, secret)
  end

  local redis_cases = {
    { "42:M 24 Dec 2026 12:00:00.000 . " .. secret, "DEBUG", "UNKNOWN" },
    { "42:M 24 Dec 2026 12:00:00.000 - " .. secret, "DEBUG", "UNKNOWN" },
    { "42:M 24 Dec 2026 12:00:00.000 * " .. secret, "INFO", "UNKNOWN" },
    { "42:M 24 Dec 2026 12:00:00.000 # " .. secret, "WARN", "UNKNOWN" },
    { "24 Dec 2026 12:00:00.000 # " .. secret, "WARN", "UNKNOWN" },
    { "42:C 24 Dec 2026 12:00:00 * " .. secret, "INFO", "UNKNOWN" },
  }
  for _, item in ipairs(redis_cases) do
    local out = raw_emit(kube_tag("redis"), 11, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = "redis" } },
      log = item[1],
      status = 503,
      actor_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    })
    assert_fields(out, {
      timestamp = 11,
      severity = item[2],
      service = "redis",
      event = "cache",
      outcome = item[3],
    })
    assert_no_secret(out, secret)
  end

  local cache_out = raw_emit(kube_tag("redis", "vault-chat", "profile-cache-0"), 12, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "profile-cache" } },
    log = "99:M 24 Dec 2026 12:00:00.000 * " .. secret,
  })
  assert_fields(cache_out, {
    timestamp = 12,
    severity = "INFO",
    service = "profile-cache",
    event = "cache",
    outcome = "UNKNOWN",
  })
  assert_no_secret(cache_out, secret)

  local mismatches = {
    { "nats", "nats", "2026-12-24 12:00:00.000 UTC [42] ERROR: " .. secret },
    { "postgres", "postgres", "[42] [ERR] " .. secret },
    { "redis", "redis", "2026-12-24 12:00:00.000 UTC [42] ERROR: " .. secret },
    { "postgres", "postgres", "42:M 24 Dec 2026 12:00:00.000 # " .. secret },
    { "nats", "nats", "42:M 24 Dec 2026 12:00:00.000 # " .. secret },
    { "redis", "redis", "noise 42:M 24 Dec 2026 12:00:00.000 # " .. secret },
    { "nats", "nats", "noise [42] [ERR] " .. secret },
    { "redis", "redis", "42:M 24 Dec 2026 12:00:00.000 ! " .. secret },
  }
  for _, item in ipairs(mismatches) do
    local out = raw_emit(kube_tag(item[1]), 13, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = item[2] } },
      log = item[3],
      status = 500,
    })
    assert_fields(out, {
      timestamp = 13,
      severity = "UNKNOWN",
      service = item[2],
      event = "malformed",
      outcome = "UNKNOWN",
    })
    assert_no_secret(out, secret)
  end
end)

test("maps trusted host journald PRIORITY and rejects invalid or foreign values", function()
  local secret = "SYNTHETIC-JOURNALD-SECRET-SENTINEL-3"
  local priorities = {
    { 0, "FATAL", "ERROR" },
    { 1, "FATAL", "ERROR" },
    { 2, "FATAL", "ERROR" },
    { 3, "ERROR", "ERROR" },
    { 4, "WARN", "UNKNOWN" },
    { 5, "INFO", "UNKNOWN" },
    { 6, "INFO", "UNKNOWN" },
    { 7, "DEBUG", "UNKNOWN" },
  }
  for _, item in ipairs(priorities) do
    for _, value in ipairs({ item[1], tostring(item[1]) }) do
      local out = raw_emit("k3s", 20, {
        PRIORITY = value,
        MESSAGE = "ERROR FATAL " .. secret,
        status = 500,
        actor_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        event = "http_request",
        level = "ERROR",
      })
      assert_fields(out, {
        timestamp = 20,
        severity = item[2],
        service = "host",
        event = "system",
        outcome = item[3],
      })
      assert_no_secret(out, secret)
    end
  end

  local invalid = {
    8, -1, 3.5, 0 / 0, math.huge, -math.huge,
    "8", "-1", "3.5", "3 ", " 3", "+3", "03", "", "abc",
    true, { PRIORITY = 3 },
  }
  for _, value in ipairs(invalid) do
    local out = raw_emit("host", 21, {
      PRIORITY = value,
      MESSAGE = secret,
      log = "2026-12-24 12:00:00.000 UTC [1] ERROR: " .. secret,
    })
    assert_fields(out, {
      timestamp = 21,
      severity = "UNKNOWN",
      service = "host",
      event = "malformed",
      outcome = "UNKNOWN",
    })
    assert_no_secret(out, secret)
  end

  local missing = raw_emit("host", 22, { MESSAGE = secret, log = "ERROR " .. secret })
  assert_fields(missing, {
    timestamp = 22,
    severity = "UNKNOWN",
    service = "host",
    event = "malformed",
    outcome = "UNKNOWN",
  })
  assert_no_secret(missing, secret)

  local lowercase = raw_emit("host", 23, { priority = 3, MESSAGE = secret })
  assert_fields(lowercase, {
    timestamp = 23,
    severity = "UNKNOWN",
    service = "host",
    event = "malformed",
    outcome = "UNKNOWN",
  })
  assert_no_secret(lowercase, secret)

  for _, item in ipairs({
    { "postgres", "postgres" },
    { "redis", "redis" },
    { "nats", "nats" },
  }) do
    local out = raw_emit(kube_tag(item[1]), 24, {
      kubernetes = { namespace_name = "vault-chat", labels = { app = item[2] } },
      PRIORITY = 3,
      MESSAGE = secret,
    })
    assert_fields(out, {
      timestamp = 24,
      severity = "UNKNOWN",
      service = item[2],
      event = "malformed",
      outcome = "UNKNOWN",
    })
    assert_no_secret(out, secret)
  end

  local gateway = raw_emit(kube_tag("gateway"), 25, {
    kubernetes = { namespace_name = "vault-chat", labels = { app = "gateway" } },
    PRIORITY = 3,
    log = "2026-12-24 12:00:00.000 UTC [1] ERROR: " .. secret,
  })
  assert_fields(gateway, {
    timestamp = 25,
    severity = "UNKNOWN",
    service = "gateway",
    event = "malformed",
    outcome = "UNKNOWN",
  })
  assert_no_secret(gateway, secret)
end)

test("does not invent native raw formats for minio, coturn, or haproxy", function()
  local secret = "SYNTHETIC-UNVERIFIED-INFRA-SENTINEL-4"
  local lines = {
    "2026-12-24 12:00:00.000 UTC [1] ERROR: " .. secret,
    "[1] [ERR] " .. secret,
    "1:M 24 Dec 2026 12:00:00.000 # " .. secret,
    "ERROR FATAL " .. secret,
  }
  for _, service in ipairs({ "minio", "coturn", "haproxy" }) do
    for _, line in ipairs(lines) do
      local out = raw_emit(kube_tag(service), 30, {
        kubernetes = { namespace_name = "vault-chat", labels = { app = service } },
        log = line,
        PRIORITY = 3,
        status = 500,
        actor_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      })
      assert_fields(out, {
        timestamp = 30,
        severity = "UNKNOWN",
        service = service,
        event = "malformed",
        outcome = "UNKNOWN",
      })
      assert_no_secret(out, secret)
    end
  end
end)

test("keeps structured log_fields authoritative over raw infrastructure markers", function()
  local secret = "SYNTHETIC-PRECEDENCE-SECRET-SENTINEL-5"
  local out = emit(kube_tag("postgres"), 40, {
    level = "WARN",
    event = "database",
    log = "2026-12-24 12:00:00.000 UTC [1] FATAL: " .. secret,
    PRIORITY = 3,
  })
  assert_fields(out, {
    timestamp = 40,
    severity = "WARN",
    service = "postgres",
    event = "database",
    outcome = "UNKNOWN",
  })
  assert_no_secret(out, secret)

  local host_out = raw_emit("host", 41, {
    PRIORITY = 3,
    log_fields = { level = "INFO", event = "system", msg = secret },
    log = secret,
  })
  assert_fields(host_out, {
    timestamp = 41,
    severity = "INFO",
    service = "host",
    event = "system",
    outcome = "UNKNOWN",
  })
  assert_no_secret(host_out, secret)
end)


test("integrated Patroni logs preserve domain from strict CRI identity", function()
  local secret = "SYNTHETIC-PATRONI-SECRET"
  for _, domain in ipairs({"auth","chat","media","calls"}) do
    local ns = "vault-patroni-" .. domain
    local pod = domain .. "-postgres-ha-1"
    local record = {kubernetes={namespace_name=ns,pod_name=pod,labels={application="patroni",["cluster-name"]=domain.."-postgres-ha"}},log="2026-12-25 08:00:00,123 ERROR: "..secret}
    local out = raw_emit(kube_tag("patroni",ns,pod), 100, record)
    assert_fields(out,{timestamp=100,severity="ERROR",service=domain.."-postgres",event="database",outcome="ERROR"})
    assert_no_secret(out,secret)
    record.kubernetes.labels["cluster-name"]="other"
    drop(kube_tag("patroni",ns,pod),100,record)
    drop(kube_tag("patroni","vault-chat",pod),100,{log=secret})
    drop(kube_tag("patroni",ns,"other-postgres-ha-1"),100,{log=secret})
  end
end)

test("integrated monitoring and K3s emits bounded severity only", function()
  local secret="SYNTHETIC-MONITOR-SECRET"
  local pod="vault-monitoring-abcd-efgh"
  local out=raw_emit(kube_tag("grafana","vault-chat-monitoring",pod),101,{kubernetes={namespace_name="vault-chat-monitoring",pod_name=pod,labels={app="monitoring"}},log="logger=auth t=2026-12-25T08:00:00Z level=error msg="..secret})
  assert_fields(out,{timestamp=101,severity="ERROR",service="grafana",event="monitoring",outcome="ERROR"})
  assert_no_secret(out,secret)
  out=raw_emit(kube_tag("coredns","kube-system","coredns-abc-def"),102,{kubernetes={namespace_name="kube-system",pod_name="coredns-abc-def",labels={["k8s-app"]="kube-dns"}},log="[WARNING] "..secret})
  assert_fields(out,{timestamp=102,severity="WARN",service="coredns",event="system",outcome="UNKNOWN"})
  assert_no_secret(out,secret)
  drop(kube_tag("grafana","vault-chat",pod),101,{log=secret})
  drop(kube_tag("grafana","vault-chat-monitoring","unrelated-pod"),101,{log=secret})
  drop(kube_tag("grafana","vault-chat-monitoring",pod),101,{log=secret})
  drop(kube_tag("grafana","vault-chat-monitoring",pod),101,{kubernetes={namespace_name="vault-chat-monitoring",pod_name=pod,labels={app="conflicting-siem-label"}},log=secret})
  drop(kube_tag("grafana","vault-chat-monitoring",pod),101,{kubernetes={namespace_name="vault-chat-monitoring",pod_name=pod,labels={app="monitoring"},container_name="prometheus"},log=secret})
  drop(kube_tag("grafana","vault-chat-monitoring",pod),101,{kubernetes={namespace_name="vault-chat-monitoring",pod_name=pod},log=secret})
  drop(kube_tag("coredns","kube-system","coredns-abc-def"),102,{kubernetes={namespace_name="vault-chat"},log=secret})
end)

test("CNPG nested PostgreSQL records and replacement ordinals are safely normalized", function()
  local secret = "SYNTHETIC-CNPG-PRIVATE-SQL"
  for _,domain in ipairs({"auth","chat","media","calls"}) do
    local ns,pod = "vault-cnpg-"..domain, domain.."-postgres-ha-12"
    local record = {kubernetes={namespace_name=ns,pod_name=pod,container_name="postgres",
      labels={["cnpg.io/cluster"]=domain.."-postgres-ha",["cnpg.io/podRole"]="instance",
      ["cnpg.io/instanceRole"]="replica",["cnpg.io/instanceName"]=pod}},
      log_fields={level="info",logger="postgres",msg="record",record={error_severity="ERROR",message=secret,query=secret}}}
    local out = raw_emit(kube_tag("postgres",ns,pod),104,record)
    assert_fields(out,{timestamp=104,severity="ERROR",service=domain.."-postgres",event="database",outcome="ERROR"})
    assert_no_secret(out,secret)
    record.kubernetes.labels["cnpg.io/instanceName"]="other"
    drop(kube_tag("postgres",ns,pod),104,record)
    record.kubernetes.labels["cnpg.io/instanceName"]=pod
    record.kubernetes.labels["cnpg.io/podRole"]="job"
    drop(kube_tag("postgres",ns,pod),104,record)
  end
end)

test("CNPG operator requires exact metadata and exports only bounded events",function()
  local pod="cnpg-controller-manager-abc123-xyz"
  local secret="SYNTHETIC-OPERATOR-CREDENTIAL"
  local record={kubernetes={namespace_name="cnpg-system",pod_name=pod,container_name="manager",
    labels={["app.kubernetes.io/name"]="cloudnative-pg"}},log_fields={level="error",msg=secret,credentials=secret}}
  local out=raw_emit(kube_tag("manager","cnpg-system",pod),105,record)
  assert_fields(out,{timestamp=105,severity="ERROR",service="cnpg-operator",event="system",outcome="ERROR"})
  assert_no_secret(out,secret)
  record.kubernetes.labels["app.kubernetes.io/name"]="spoofed"
  drop(kube_tag("manager","cnpg-system",pod),105,record)
  drop(kube_tag("manager","cnpg-system",pod),105,{log_fields={level="error",msg=secret}})
end)

print(string.format("ok - %d tests passed", passed))
