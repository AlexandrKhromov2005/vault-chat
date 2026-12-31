-- Source-only SIEM normalization primitive for a Fluent Bit Lua filter.
--
-- Input trust: service identity comes only from the collector tag and pod
-- metadata allowlists. Event content never chooses the service. This module
-- builds a fresh table containing only the approved scalar fields below; it
-- never copies log/msg/message/error/headers/body/URL/token, PII, labels or
-- nested maps, and it performs no I/O or persistence.
--
-- Approved output fields:
--   vault_siem_schema, timestamp, severity, service, event, outcome,
--   request_id (optional), actor_id (optional), status (optional)
--
-- When structured log_fields are absent, known infrastructure services may
-- derive only a bounded severity and event category from strictly anchored
-- native log prefixes or a trusted journald PRIORITY. Raw text is inspected
-- but never copied; raw-derived records never carry status or actor fields.

local ALLOWED_NAMESPACES = {
  ["vault-chat"] = true,
  ["vault-chat-preview"] = true,
  ["vault-chat-edge"] = true,
  ["vault-patroni-auth"] = true,
  ["vault-patroni-chat"] = true,
  ["vault-patroni-media"] = true,
  ["vault-patroni-calls"] = true,
  ["vault-cnpg-auth"] = true,
  ["vault-cnpg-chat"] = true,
  ["vault-cnpg-media"] = true,
  ["vault-cnpg-calls"] = true,
  ["cnpg-system"] = true,
  ["vault-chat-monitoring"] = true,
  ["kube-system"] = true,
}

local SERVICE_BY_LABEL = {
  gateway = "gateway",
  waf = "gateway",
  auth = "auth",
  chat = "chat",
  media = "media",
  ["media-preview-1"] = "media",
  ["media-preview-2"] = "media",
  calls = "calls",
  postgres = "postgres",
  ["auth-postgres"] = "auth-postgres",
  ["chat-postgres"] = "chat-postgres",
  ["media-postgres"] = "media-postgres",
  ["calls-postgres"] = "calls-postgres",
  redis = "redis",
  ["profile-cache"] = "profile-cache",
  nats = "nats",
  haproxy = "haproxy",
  minio = "minio",
  coturn = "coturn",
  prometheus = "prometheus",
  grafana = "grafana",
  alertmanager = "alertmanager",
  ["node-exporter"] = "node-exporter",
  blackbox = "blackbox",
  ["alert-journal"] = "alert-journal",
  coredns = "coredns",
  ["metrics-server"] = "metrics-server",
  ["local-path-provisioner"] = "local-path-provisioner",
}

local SERVICE_BY_HOST_TAG = {
  ["k3s"] = "host",
  ["host"] = "host",
  ["service.k3s"] = "host",
  ["systemd.k3s"] = "host",
  ["k3s.service"] = "host",
}

local APP_SERVICES = {
  gateway = true,
  auth = true,
  chat = true,
  media = true,
  calls = true,
}

local APPROVED_ACTOR_EVENTS = {
  http_request = true,
  call = true,
  room_role_changed = true,
  room_role_change_denied = true,
}

local SEVERITY_BY_NAME = {
  DEBUG = "DEBUG",
  INFO = "INFO",
  WARN = "WARN",
  WARNING = "WARN",
  ERROR = "ERROR",
  FATAL = "FATAL",
}

local RAW_EVENT_BY_SERVICE = {
  postgres = "database",
  ["auth-postgres"] = "database",
  ["chat-postgres"] = "database",
  ["media-postgres"] = "database",
  ["calls-postgres"] = "database",
  redis = "cache",
  ["profile-cache"] = "cache",
  nats = "event_bus",
  prometheus = "monitoring",
  grafana = "monitoring",
  alertmanager = "monitoring",
  ["node-exporter"] = "monitoring",
  blackbox = "monitoring",
  ["alert-journal"] = "monitoring",
  coredns = "system",
  ["metrics-server"] = "system",
  ["local-path-provisioner"] = "system",
}

local POSTGRES_SEVERITY = {
  DEBUG = "DEBUG",
  DEBUG1 = "DEBUG",
  DEBUG2 = "DEBUG",
  DEBUG3 = "DEBUG",
  DEBUG4 = "DEBUG",
  DEBUG5 = "DEBUG",
  INFO = "INFO",
  NOTICE = "INFO",
  LOG = "INFO",
  WARNING = "WARN",
  ERROR = "ERROR",
  FATAL = "FATAL",
  PANIC = "FATAL",
}

local NATS_SEVERITY = {
  DBG = "DEBUG",
  INF = "INFO",
  WRN = "WARN",
  ERR = "ERROR",
  FTL = "FATAL",
}

local REDIS_SEVERITY = {
  ["."] = "DEBUG",
  ["-"] = "DEBUG",
  ["*"] = "INFO",
  ["#"] = "WARN",
}

local REDIS_MONTHS = {
  Jan = true,
  Feb = true,
  Mar = true,
  Apr = true,
  May = true,
  Jun = true,
  Jul = true,
  Aug = true,
  Sep = true,
  Oct = true,
  Nov = true,
  Dec = true,
}

local JOURNALD_SEVERITY = {
  [0] = "FATAL",
  [1] = "FATAL",
  [2] = "FATAL",
  [3] = "ERROR",
  [4] = "WARN",
  [5] = "INFO",
  [6] = "INFO",
  [7] = "DEBUG",
}

local EVENT_BY_MSG = {
  ["http request"] = "http_request",
  ["waf matched request"] = "waf_match",
  ["waf inspection failed"] = "waf_error",
  ["IP ACL deny"] = "ip_acl_denied",
  ["waf strict quota denied"] = "waf_quota_denied",
  ["waf strict quota unavailable"] = "waf_quota_unavailable",
  ["room member role changed"] = "room_role_changed",
  ["room member role change denied"] = "room_role_change_denied",
  ["panic recovered"] = "panic",
  ["event stream stopped"] = "event_bus",
  ["gateway listening"] = "service_lifecycle",
  ["gateway failed"] = "service_lifecycle",
  ["shutting down"] = "service_lifecycle",
  ["TLS is disabled; set GATEWAY_TLS_CERT_PATH and GATEWAY_TLS_KEY_PATH outside development"] = "service_lifecycle",
  ["auth service listening"] = "service_lifecycle",
  ["auth service failed"] = "service_lifecycle",
  ["push notifications disabled"] = "push",
  ["Calls push subscription failed"] = "push",
  ["push notifications enabled"] = "push",
  ["push signal stream state unavailable"] = "push",
  ["push signal broker disconnected"] = "push",
  ["push signal broker reconnected"] = "push",
  ["push signal broker error"] = "push",
  ["chat service listening"] = "service_lifecycle",
  ["chat service stopped"] = "service_lifecycle",
  ["chat service failed"] = "service_lifecycle",
  ["chat events not drained"] = "event_bus",
  ["chat events drained"] = "event_bus",
  ["media listening"] = "service_lifecycle",
  ["media failed"] = "service_lifecycle",
  ["media cleanup failed"] = "media_maintenance",
  ["preview maintenance failed"] = "media_maintenance",
  ["preview scheduling failed"] = "media_maintenance",
  ["preview listening"] = "service_lifecycle",
  ["preview failed"] = "service_lifecycle",
  ["mail job persistence failed"] = "mail",
  ["mail job handled"] = "mail",
  ["mail worker unavailable"] = "mail",
  ["read-only agent started"] = "agent",
  ["read-only agent stopped"] = "agent",
  ["starting Vault Chat MCP server"] = "agent",
  ["failed to establish agent baseline"] = "agent",
  ["agent realtime connected"] = "agent",
  ["agent realtime disconnected"] = "agent",
  ["agent skipped excess reconnect backlog"] = "agent",
  ["failed to report agent overload"] = "agent",
  ["dropping permanently rejected agent response"] = "agent",
  ["failed to publish agent response"] = "agent",
  ["pending response evicted"] = "agent",
  ["presence write failed; records expire or are rewritten by the next refresh"] = "presence",
}

-- Structured event fields accepted as-is only when they exactly match one of
-- these fixed categories. Unknown strings fall back to "unclassified".
local ALLOWED_EVENT_FIELDS = {
  http_request = true,
  waf_match = true,
  waf_block = true,
  waf_error = true,
  ip_acl_denied = true,
  waf_quota_denied = true,
  waf_quota_unavailable = true,
  room_role_changed = true,
  panic = true,
  service_lifecycle = true,
  event_bus = true,
  push = true,
  mail = true,
  agent = true,
  presence = true,
  media_maintenance = true,
  call = true,
  database = true,
  cache = true,
  proxy = true,
  system = true,
}

local ALLOWED_METHODS = {
  GET = true,
  POST = true,
  PUT = true,
  PATCH = true,
  DELETE = true,
  OPTIONS = true,
  HEAD = true,
}

local OUTCOME_FIELDS = {
  success = "SUCCESS",
  ok = "SUCCESS",
  succeeded = "SUCCESS",
  failure = "FAILURE",
  failed = "FAILURE",
  delivery_failed = "FAILURE",
  discarded = "FAILURE",
  denied = "DENIED",
  forbidden = "DENIED",
  error = "ERROR",
  errored = "ERROR",
}

local STRUCTURED_KEYS = {
  "msg", "level", "severity", "status", "request_id", "actor_id",
  "event", "outcome", "method", "blocked",
}

local function valid_timestamp(value)
  return type(value) == "number"
    and value == value
    and value ~= math.huge
    and value ~= -math.huge
end

local function map_severity(value)
  if type(value) ~= "string" then
    return nil
  end
  return SEVERITY_BY_NAME[string.upper(value)]
end

local function is_canonical_uuid(value)
  if type(value) ~= "string" or #value ~= 36 then
    return false
  end
  for i = 1, 36 do
    local c = string.sub(value, i, i)
    if i == 9 or i == 14 or i == 19 or i == 24 then
      if c ~= "-" then
        return false
      end
    else
      local b = string.byte(c)
      if not ((b >= 48 and b <= 57) or (b >= 97 and b <= 102)) then
        return false
      end
    end
  end
  return true
end

-- X-Request-ID is client controlled. The broader header-safe character set
-- is not a privacy boundary: a token or message could fit that set. Export
-- only UUIDv4-shaped correlation IDs (server-owned IDs should be preferred).
local function valid_request_id(value)
  return is_canonical_uuid(value) and value:sub(15, 15) == "4"
    and value:sub(20, 20):match("^[89ab]$") ~= nil
end

local PATRONI_NAMESPACE_DOMAIN = {
  ["vault-patroni-auth"] = "auth",
  ["vault-patroni-chat"] = "chat",
  ["vault-patroni-media"] = "media",
  ["vault-patroni-calls"] = "calls",
}
local CNPG_NAMESPACE_DOMAIN = {
  ["vault-cnpg-auth"] = "auth",
  ["vault-cnpg-chat"] = "chat",
  ["vault-cnpg-media"] = "media",
  ["vault-cnpg-calls"] = "calls",
}
local CNPG_DOMAIN_SERVICE = {
  auth = "auth-postgres",
  chat = "chat-postgres",
  media = "media-postgres",
  calls = "calls-postgres",
}
local CNPG_OPERATOR_NAMESPACE = "cnpg-system"
local CNPG_OPERATOR_SERVICE = "cnpg-operator"
local MONITORING_CONTAINERS = {
  prometheus = true, grafana = true, alertmanager = true,
  ["node-exporter"] = true, blackbox = true, ["alert-journal"] = true,
}
local SYSTEM_CONTAINERS = {
  coredns = true, ["metrics-server"] = true, ["local-path-provisioner"] = true,
}

local function map_container_service(container, pod, namespace)
  local base, id = container:match("^(.*)%-([0-9a-f]+)$")
  if not base or #id ~= 64 then return nil end
  local patroni_domain = PATRONI_NAMESPACE_DOMAIN[namespace]
  if patroni_domain then
    if (base ~= "patroni" and base ~= "postgres-exporter")
      or not pod:match("^" .. patroni_domain .. "%-postgres%-ha%-[012]$") then return nil end
    return patroni_domain .. "-postgres"
  end
  local cnpg_domain = CNPG_NAMESPACE_DOMAIN[namespace]
  if cnpg_domain then
    if base ~= "postgres"
      or not pod:match("^" .. cnpg_domain .. "%-postgres%-ha%-[1-9]%d*$") then return nil end
    return CNPG_DOMAIN_SERVICE[cnpg_domain]
  end
  if namespace == CNPG_OPERATOR_NAMESPACE then
    if base ~= "manager"
      or not pod:match("^cnpg%-controller%-manager%-[a-z0-9]+%-[a-z0-9]+$") then
      return nil
    end
    return CNPG_OPERATOR_SERVICE
  end
  if namespace == "vault-chat-monitoring" then
    if not MONITORING_CONTAINERS[base] or not pod:match("^vault%-monitoring%-[%w%-]+$") then return nil end
    return base
  end
  if namespace == "kube-system" then
    if not SYSTEM_CONTAINERS[base] or pod:sub(1, #base+1) ~= base .. "-" then return nil end
    return base
  end
  -- New infrastructure identities cannot be spoofed from old app namespaces.
  if MONITORING_CONTAINERS[base] or SYSTEM_CONTAINERS[base] or base == "patroni" then return nil end
  if base == "postgres" or base == "postgres-exporter" then
    local domain = pod:match("^([a-z]+%-postgres)%-%d+$")
    if domain and SERVICE_BY_LABEL[domain] then return SERVICE_BY_LABEL[domain] end
    if base == "postgres-exporter" then return nil end
  elseif base == "redis" and pod:match("^profile%-cache%-%d+$") then
    return "profile-cache"
  end
  return SERVICE_BY_LABEL[base]
end

-- Resolve the canonical service from the collector tag and, when present,
-- confirm it against pod namespace/label metadata. Any conflict or unknown
-- value drops the record.
local function resolve_service(tag, record)
  if type(tag) ~= "string" then
    return nil
  end
  local host_service = SERVICE_BY_HOST_TAG[tag]
  if host_service then
    return host_service
  end

  local rest = string.match(tag, "^kube%.var%.log%.containers%.(.+)$")
  if not rest then
    return nil
  end
  rest = string.gsub(rest, "%.log$", "")
  local _pod, namespace, container = string.match(rest, "^([^_]+)_([^_]+)_([^_]+)$")
  if namespace == nil or container == nil or not ALLOWED_NAMESPACES[namespace] then
    return nil
  end
  local service = map_container_service(container, _pod, namespace)
  if not service then
    return nil
  end

  local cnpg_source = CNPG_NAMESPACE_DOMAIN[namespace] ~= nil
  local operator_source = namespace == CNPG_OPERATOR_NAMESPACE
  local integrated = PATRONI_NAMESPACE_DOMAIN[namespace] ~= nil
    or cnpg_source or operator_source
    or namespace == "vault-chat-monitoring" or namespace == "kube-system"
  if type(record) ~= "table" then
    if integrated then return nil end
    return service
  end
  local kube = record.kubernetes
  if kube == nil then
    if integrated then return nil end
    return service
  end
  if type(kube) ~= "table" then
    return nil
  end

  local ns_name = kube.namespace_name
  local ns_alt = kube.namespace
  if ns_name ~= nil and type(ns_name) ~= "string" then
    return nil
  end
  if ns_alt ~= nil and type(ns_alt) ~= "string" then
    return nil
  end
  if ns_name ~= nil and ns_alt ~= nil and ns_name ~= ns_alt then
    return nil
  end
  local metadata_ns = ns_name or ns_alt
  if metadata_ns ~= nil then
    if not ALLOWED_NAMESPACES[metadata_ns] or metadata_ns ~= namespace then
      return nil
    end
  end

  if kube.pod_name ~= nil and kube.pod_name ~= _pod then return nil end
  if integrated and (metadata_ns ~= namespace or kube.pod_name ~= _pod) then return nil end
  local container_base = container:match("^(.*)%-[0-9a-f]+$")
  if kube.container_name ~= nil and kube.container_name ~= container_base then return nil end
  if (cnpg_source or operator_source) and kube.container_name ~= container_base then
    return nil
  end
  local labels = kube.labels
  if integrated and type(labels) ~= "table" then return nil end
  if labels ~= nil then
    if type(labels) ~= "table" then
      return nil
    end
    local app = labels.app
    local domain = PATRONI_NAMESPACE_DOMAIN[namespace]
    if domain then
      if labels.application ~= nil and labels.application ~= "patroni" then return nil end
      if labels["cluster-name"] ~= nil and labels["cluster-name"] ~= domain .. "-postgres-ha" then return nil end
      if app ~= nil and app ~= domain .. "-postgres" then return nil end
    elseif cnpg_source then
      local cluster = CNPG_NAMESPACE_DOMAIN[namespace] .. "-postgres-ha"
      if labels["cnpg.io/cluster"] ~= cluster or labels["cnpg.io/podRole"] ~= "instance" then return nil end
      local role = labels["cnpg.io/instanceRole"]
      if role ~= "primary" and role ~= "replica" then return nil end
      if labels["cnpg.io/instanceName"] ~= _pod then return nil end
      if app ~= nil and app ~= CNPG_NAMESPACE_DOMAIN[namespace] .. "-postgres" then return nil end
    elseif operator_source then
      if labels["app.kubernetes.io/name"] ~= "cloudnative-pg" then return nil end
    elseif namespace == "vault-chat-monitoring" then
      if app ~= nil and app ~= "monitoring" then return nil end
    elseif namespace == "kube-system" then
      if app ~= nil and app ~= service then return nil end
      if labels["k8s-app"] ~= nil and labels["k8s-app"] ~= service
        and not (service == "coredns" and labels["k8s-app"] == "kube-dns") then return nil end
    elseif app ~= nil then
      if type(app) ~= "string" then return nil end
      local label_service = SERVICE_BY_LABEL[app]
      if not label_service or label_service ~= service then return nil end
    end
  end
  if cnpg_source then
    return service, "cnpg-database"
  end
  if operator_source then
    return service, "cnpg-operator"
  end
  return service
end

local function valid_datetime(month, day, hour, minute, second)
  local m = tonumber(month)
  local d = tonumber(day)
  local h = tonumber(hour)
  local mi = tonumber(minute)
  local s = tonumber(second)
  if not m or not d or not h or not mi or not s then
    return false
  end
  if m < 1 or m > 12 or d < 1 or d > 31 then
    return false
  end
  if h > 23 or mi > 59 or s > 59 then
    return false
  end
  return true
end

local function parse_postgres_raw(line)
  if type(line) ~= "string" then
    return nil
  end
  local month, day, hour, minute, second, level
  month, day, hour, minute, second, level =
    line:match("^%d%d%d%d%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d)%.%d+ [%w_%+%-:]+ %[%d+%] ([A-Z%d]+):")
  if not month then
    month, day, hour, minute, second, level =
      line:match("^%d%d%d%d%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d) [%w_%+%-:]+ %[%d+%] ([A-Z%d]+):")
  end
  if not month then
    month, day, hour, minute, second, level =
      line:match("^%d%d%d%d%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d)%.%d+ %[%d+%] ([A-Z%d]+):")
  end
  if not month then
    month, day, hour, minute, second, level =
      line:match("^%d%d%d%d%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d) %[%d+%] ([A-Z%d]+):")
  end
  if not month or not valid_datetime(month, day, hour, minute, second) then
    return nil
  end
  return POSTGRES_SEVERITY[level]
end

local function parse_nats_raw(line)
  if type(line) ~= "string" then
    return nil
  end
  local month, day, hour, minute, second, level =
    line:match("^%[%d+%] %d%d%d%d/(%d%d)/(%d%d) (%d%d):(%d%d):(%d%d)%.%d+ %[([A-Z]+)%]")
  if not month then
    month, day, hour, minute, second, level =
      line:match("^%[%d+%] %d%d%d%d/(%d%d)/(%d%d) (%d%d):(%d%d):(%d%d) %[([A-Z]+)%]")
  end
  if month then
    if not valid_datetime(month, day, hour, minute, second) then
      return nil
    end
  else
    level = line:match("^%[%d+%] %[([A-Z]+)%]")
  end
  if not level then
    return nil
  end
  return NATS_SEVERITY[level]
end

local function valid_redis_time(day, month, hour, minute, second)
  if not REDIS_MONTHS[month] then
    return false
  end
  local d = tonumber(day)
  local h = tonumber(hour)
  local mi = tonumber(minute)
  local s = tonumber(second)
  if not d or not h or not mi or not s then
    return false
  end
  if d < 1 or d > 31 or h > 23 or mi > 59 or s > 59 then
    return false
  end
  return true
end

local function parse_redis_raw(line)
  if type(line) ~= "string" then
    return nil
  end
  local day, month, hour, minute, second, marker =
    line:match("^%d+:[MCSX] (%d%d) ([A-Z][a-z][a-z]) %d%d%d%d (%d%d):(%d%d):(%d%d)%.%d+ ([.*#%-]) ")
  if not day then
    day, month, hour, minute, second, marker =
      line:match("^%d+:[MCSX] (%d%d) ([A-Z][a-z][a-z]) %d%d%d%d (%d%d):(%d%d):(%d%d) ([.*#%-]) ")
  end
  if not day then
    day, month, hour, minute, second, marker =
      line:match("^(%d%d) ([A-Z][a-z][a-z]) %d%d%d%d (%d%d):(%d%d):(%d%d)%.%d+ ([.*#%-]) ")
  end
  if not day then
    day, month, hour, minute, second, marker =
      line:match("^(%d%d) ([A-Z][a-z][a-z]) %d%d%d%d (%d%d):(%d%d):(%d%d) ([.*#%-]) ")
  end
  if not day or not valid_redis_time(day, month, hour, minute, second) then
    return nil
  end
  return REDIS_SEVERITY[marker]
end

local function parse_journald_priority(record)
  if type(record) ~= "table" then
    return nil
  end
  local value = record.PRIORITY
  local priority
  if type(value) == "number" then
    if value ~= value or value == math.huge or value == -math.huge then
      return nil
    end
    if value ~= math.floor(value) or value < 0 or value > 7 then
      return nil
    end
    priority = value
  elseif type(value) == "string" then
    if #value ~= 1 then
      return nil
    end
    local b = string.byte(value)
    if not b or b < 48 or b > 55 then
      return nil
    end
    priority = b - 48
  else
    return nil
  end
  return JOURNALD_SEVERITY[priority]
end

-- Only known native prefixes are interpreted. No raw fields are copied.
local function parse_patroni_raw(line)
  if type(line) ~= "string" then return nil end
  local m,d,h,mi,se,level = line:match("^%d%d%d%d%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d),%d%d%d ([A-Z]+):")
  if m and valid_datetime(m,d,h,mi,se) then return SEVERITY_BY_NAME[level] end
  return nil
end

local function parse_monitor_raw(line)
  if type(line) ~= "string" then return nil end
  local level = line:match("^time=[^%s]+ level=([%a]+)%s")
    or line:match("^ts=[^%s]+ level=([%a]+)%s")
    or line:match("^logger=[^%s]+ t=[^%s]+ level=([%a]+)%s")
  if not level then return nil end
  return SEVERITY_BY_NAME[string.upper(level)]
end

local function parse_system_raw(line)
  if type(line) ~= "string" then return nil end
  local level = line:match("^%[([A-Z]+)%]%s")
  if level then return SEVERITY_BY_NAME[level] end
  local char = line:match("^([IWEF])%d%d%d%d %d%d:%d%d:%d%d%.%d+ ")
  local levels = {I="INFO",W="WARN",E="ERROR",F="FATAL"}
  return levels[char] or parse_monitor_raw(line)
end

local function derive_raw_event(service, record)
  if service == "host" then
    local severity = parse_journald_priority(record)
    if severity then
      return severity, "system"
    end
    return nil
  end
  local event = RAW_EVENT_BY_SERVICE[service]
  if not event then
    return nil
  end
  local line = type(record) == "table" and record.log or nil
  local severity
  if event == "database" then
    severity = parse_postgres_raw(line) or parse_patroni_raw(line) or parse_monitor_raw(line)
  elseif event == "cache" then
    severity = parse_redis_raw(line)
  elseif event == "event_bus" then
    severity = parse_nats_raw(line)
  elseif event == "monitoring" then
    severity = parse_monitor_raw(line)
  elseif event == "system" then
    severity = parse_system_raw(line)
  end
  if not severity then
    return nil
  end
  return severity, event
end

local function outcome_for_raw_severity(severity)
  if severity == "ERROR" or severity == "FATAL" then
    return "ERROR"
  end
  return "UNKNOWN"
end

local function parse_cnpg_operator_raw(line)
  if type(line) ~= "string" then return nil end
  local m,d,h,mi,se,level = line:match(
    "^%d%d%d%d%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)[%.%d]*Z[ \t]+([A-Za-z]+)[ \t]"
  )
  if not m then
    m,d,h,mi,se,level = line:match(
      "^%d%d%d%d%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)[%.%d]*[%+%-]%d%d:%d%d[ \t]+([A-Za-z]+)[ \t]"
    )
  end
  if not m or not valid_datetime(m,d,h,mi,se) then return nil end
  return SEVERITY_BY_NAME[string.upper(level)]
end

local function cnpg_record(timestamp, service, severity, event)
  return {
    vault_siem_schema = "v1",
    timestamp = timestamp,
    severity = severity,
    service = service,
    event = event,
    outcome = outcome_for_raw_severity(severity),
  }
end

local function cnpg_malformed(timestamp, service)
  return {
    vault_siem_schema = "v1",
    timestamp = timestamp,
    severity = "UNKNOWN",
    service = service,
    event = "malformed",
    outcome = "UNKNOWN",
  }
end

local function normalize_cnpg_database(timestamp, service, record)
  local fields = type(record) == "table" and record.log_fields or nil
  if type(fields) == "table" and next(fields) ~= nil then
    -- CNPG wraps actual PostgreSQL CSV/JSON records in a native log envelope.
    -- Only the bounded severity is used; statement/message/record bodies and
    -- credentials are never exported.
    local nested = fields.record
    if fields.logger == "postgres" and type(nested) == "table" then
      local raw = nested.error_severity
      local severity = type(raw) == "string" and POSTGRES_SEVERITY[raw] or nil
      if severity then return 1, timestamp, cnpg_record(timestamp, service, severity, "database") end
      return 1, timestamp, cnpg_malformed(timestamp, service)
    end
    local raw = fields.error_severity
    local severity = type(raw) == "string" and POSTGRES_SEVERITY[raw] or nil
    if severity then return 1, timestamp, cnpg_record(timestamp, service, severity, "database") end
    severity = map_severity(fields.level)
    if severity then return 1, timestamp, cnpg_record(timestamp, service, severity, "system") end
    return 1, timestamp, cnpg_malformed(timestamp, service)
  end
  local line = type(record) == "table" and record.log or nil
  local severity = parse_postgres_raw(line)
  if severity then
    return 1, timestamp, cnpg_record(timestamp, service, severity, "database")
  end
  return 1, timestamp, cnpg_malformed(timestamp, service)
end

local function normalize_cnpg_operator(timestamp, service, record)
  local fields = type(record) == "table" and record.log_fields or nil
  if type(fields) == "table" and next(fields) ~= nil then
    local raw = fields.level
    if raw == nil then raw = fields.severity end
    local severity = map_severity(raw)
    if not severity then
      return 1, timestamp, cnpg_malformed(timestamp, service)
    end
    return 1, timestamp, cnpg_record(timestamp, service, severity, "system")
  end
  local line = type(record) == "table" and record.log or nil
  local severity = parse_cnpg_operator_raw(line)
  if severity then
    return 1, timestamp, cnpg_record(timestamp, service, severity, "system")
  end
  return 1, timestamp, cnpg_malformed(timestamp, service)
end

local function is_structured_record(record)
  if type(record) ~= "table" then
    return false
  end
  for i = 1, #STRUCTURED_KEYS do
    local t = type(record[STRUCTURED_KEYS[i]])
    if t == "string" or t == "number" or t == "boolean" then
      return true
    end
  end
  return false
end

local function resolve_severity(record)
  local raw
  if record.level ~= nil then
    raw = record.level
  else
    raw = record.severity
  end
  return map_severity(raw) or "INFO"
end

local function valid_status(value)
  if type(value) ~= "number" or value ~= value
    or value == math.huge or value == -math.huge then
    return nil
  end
  if value ~= math.floor(value) or value < 100 or value > 599 then
    return nil
  end
  return value
end

local function classify_event(record, status)
  local msg = record.msg
  if type(msg) == "string" then
    local event = EVENT_BY_MSG[msg]
    if event then
      if (event == "waf_match" or event == "waf_block") and record.blocked == true then
        return "waf_block"
      end
      return event
    end
  end

  local event_field = record.event
  if type(event_field) == "string" and ALLOWED_EVENT_FIELDS[event_field] then
    if (event_field == "waf_match" or event_field == "waf_block") and record.blocked == true then
      return "waf_block"
    end
    return event_field
  end

  local method = record.method
  if type(method) == "string" and ALLOWED_METHODS[method] and status ~= nil then
    return "http_request"
  end
  return "unclassified"
end

local function status_outcome(status)
  if status == nil then
    return nil
  end
  if status >= 100 and status <= 399 then
    return "SUCCESS"
  end
  if status == 401 or status == 403 or status == 429 then
    return "DENIED"
  end
  if status >= 400 and status <= 499 then
    return "FAILURE"
  end
  if status >= 500 and status <= 599 then
    return "ERROR"
  end
  return nil
end

local function map_outcome_field(value)
  if type(value) ~= "string" then
    return nil
  end
  return OUTCOME_FIELDS[string.lower(value)]
end

local function resolve_outcome(record, status, severity)
  local outcome = status_outcome(status)
  if outcome then
    return outcome
  end
  if record.blocked == true then
    return "DENIED"
  end
  outcome = map_outcome_field(record.outcome)
  if outcome then
    return outcome
  end
  if severity == "ERROR" or severity == "FATAL" then
    return "ERROR"
  end
  return "UNKNOWN"
end

function cb_normalize(tag, timestamp, record)
  if not valid_timestamp(timestamp) then
    return -1, timestamp, nil
  end

  local service, source = resolve_service(tag, record)
  if service == nil then
    return -1, timestamp, nil
  end
  if source == "cnpg-database" then
    return normalize_cnpg_database(timestamp, service, record)
  end
  if source == "cnpg-operator" then
    return normalize_cnpg_operator(timestamp, service, record)
  end

  -- Kubernetes metadata stays outside the untrusted parsed log body.
  -- The pipeline first deletes any preexisting schema marker and routes only
  -- records bearing our generated marker to the normalized sink.
  local fields = type(record) == "table" and record.log_fields or nil
  if not is_structured_record(fields) then
    local raw_severity, raw_event = derive_raw_event(service, record)
    if raw_severity then
      return 1, timestamp, {
        vault_siem_schema = "v1",
        timestamp = timestamp,
        severity = raw_severity,
        service = service,
        event = raw_event,
        outcome = outcome_for_raw_severity(raw_severity),
      }
    end
    return 1, timestamp, {
      vault_siem_schema = "v1",
      timestamp = timestamp,
      severity = "UNKNOWN",
      service = service,
      event = "malformed",
      outcome = "UNKNOWN",
    }
  end

  local severity = resolve_severity(fields)
  local status = valid_status(fields.status)
  local event = classify_event(fields, status)
  local outcome = resolve_outcome(fields, status, severity)
  -- The role-denial event grants no actor field to other services or to
  -- records that do not match the fixed authenticated handler event.
  if event == "room_role_change_denied" and (service ~= "chat"
    or fields.msg ~= "room member role change denied" or severity ~= "WARN"
    or fields.outcome ~= "denied" or outcome ~= "DENIED" or fields.status ~= nil) then
    event = "unclassified"
  end

  local out = {
    vault_siem_schema = "v1",
    timestamp = timestamp,
    severity = severity,
    service = service,
    event = event,
    outcome = outcome,
  }

  if valid_request_id(fields.request_id) then
    out.request_id = fields.request_id
  end

  if APP_SERVICES[service] and APPROVED_ACTOR_EVENTS[event]
    and is_canonical_uuid(fields.actor_id) then
    out.actor_id = fields.actor_id
  end

  if status ~= nil then
    out.status = status
  end

  return 1, timestamp, out
end
