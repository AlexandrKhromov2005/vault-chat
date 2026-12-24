package waf

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

const (
	// strictQuotaWindow is the exact rolling window for the opt-in demo quota.
	strictQuotaWindow = 60 * time.Second
	// strictQuotaLimit is the maximum number of admitted requests per source
	// in one rolling window.
	strictQuotaLimit = 10
	// strictQuotaGrace keeps state in Redis for one extra second beyond the
	// rolling window so a request at the exact boundary cannot race expiry.
	strictQuotaGrace = time.Second

	strictQuotaWindowMicros = int64(strictQuotaWindow / time.Microsecond)
	strictQuotaGraceMicros  = int64(strictQuotaGrace / time.Microsecond)

	// strictQuotaKeyPrefix namespaces one key per canonical client source.
	strictQuotaKeyPrefix = "waf:strict:quota:"
)

var (
	// ErrStrictQuotaRedisUnavailable reports that the dedicated quota Redis
	// could not be reached or did not answer a command. It carries no address
	// or connection details.
	ErrStrictQuotaRedisUnavailable = errors.New("strict quota Redis unavailable")
	// ErrStrictQuotaRedisPolicy reports that the dedicated quota Redis does not
	// satisfy the required noeviction, bounded maxmemory and durable
	// persistence policy.
	ErrStrictQuotaRedisPolicy = errors.New("strict quota Redis requires noeviction, bounded maxmemory and appendonly with appendfsync always")
	// ErrStrictQuotaState reports malformed quota state in Redis. The request
	// is refused rather than resetting the quota.
	ErrStrictQuotaState = errors.New("strict quota state invalid")

	errStrictQuotaAddress = errors.New("strict quota requires a valid client address")
)

// strictQuotaScript atomically prunes, checks and appends timestamps for one
// source. The only key it touches is KEYS[1], derived from the validated
// client address; callers never supply arbitrary keys. Redis TIME is the
// clock shared by all Gateway replicas.
//
// The state is a list of canonical decimal microsecond timestamps, with one
// entry per admitted request (duplicates in the same microsecond remain
// separate entries). Entries at least 60 seconds old are removed; entries are
// appended only when the request is admitted. Existing entries are validated
// before any mutation so corrupt state fails closed. A backwards Redis clock
// leaves future-stamped entries counted and extends the TTL at least until
// those entries leave the window instead of expiring them prematurely.
//
// Returns {1, 0} when admitted, {0, retry_after_seconds} when denied (rounded
// up to whole seconds), or {-1, 0} for corrupt state.
var strictQuotaScript = redis.NewScript(`
local key = KEYS[1]
local window_us = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local grace_us = tonumber(ARGV[3])
local max_safe_us = 9000000000000000

if window_us == nil or limit == nil or grace_us == nil or
   window_us <= 0 or limit <= 0 or grace_us <= 0 then
  return {-1, 0}
end

local t = redis.call('TIME')
if type(t) ~= 'table' or #t < 2 then
  return {-1, 0}
end
local sec = tonumber(t[1])
local usec = tonumber(t[2])
if sec == nil or usec == nil or sec < 0 or usec < 0 or usec >= 1000000 then
  return {-1, 0}
end
local now = sec * 1000000 + usec
if now < 0 or now > max_safe_us then
  return {-1, 0}
end

-- Check cardinality before reading any list elements. A corrupt huge list
-- must not consume unbounded server memory.
local count = redis.call('LLEN', key)
if count > limit then
  return {-1, 0}
end
local raw = redis.call('LRANGE', key, 0, limit - 1)
if #raw ~= count then return {-1, 0} end
local pttl = -2
if count > 0 then
  pttl = tonumber(redis.call('PTTL', key))
  if pttl == nil or pttl < 0 then return {-1, 0} end
end

local expired = 0
local first_live = nil
local last = 0
for i = 1, count do
  local s = raw[i]
  if type(s) ~= 'string' or #s == 0 or #s > 16 or string.match(s, '%D') then
    return {-1, 0}
  end
  if #s > 1 and string.sub(s, 1, 1) == '0' then return {-1, 0} end
  local ts = tonumber(s)
  if ts == nil or ts < 1 or ts > max_safe_us or ts < last then
    return {-1, 0}
  end
  last = ts
  if ts + window_us <= now then
    expired = expired + 1
  elseif first_live == nil then
    first_live = ts
  end
end

-- Keep only the expired prefix out of the list. Never delete or reconstruct
-- live entries: an OOM/error during RPUSH cannot erase acknowledged quota.
if expired > 0 then redis.call('LTRIM', key, expired, -1) end
local remaining = count - expired
if remaining >= limit then
  local retry_s = math.max(1, math.ceil((first_live + window_us - now) / 1000000))
  -- Extend only if needed (e.g. Redis wall clock moved backwards).
  local required_ms = math.ceil((last + window_us + grace_us - now) / 1000)
  if pttl < required_ms then
    redis.call('PEXPIRE', key, string.format('%.0f', required_ms))
  end
  return {0, retry_s}
end

-- A backwards wall-clock step cannot move an appended timestamp in front of
-- previous admissions. Use the raw TIME only to determine expired entries.
local stamp = math.max(now, last)
redis.call('RPUSH', key, string.format('%.0f', stamp))
local ttl_ms = math.ceil((stamp + window_us + grace_us - now) / 1000)
redis.call('PEXPIRE', key, string.format('%.0f', ttl_ms))
return {1, 0}
`)

// StrictQuota is the opt-in durable demo request quota for the WAF. It admits
// at most 10 requests per canonical client IPv4 address or IPv6 /64 in an
// exact rolling 60 second window. It has no token refill and no refund path:
// a denied request is never counted, and an admitted request keeps its slot
// until it is outside the window.
//
// Every request passed to Middleware counts, including static files and
// WebSocket upgrades; the router decides whether probes bypass the WAF. The
// dedicated Redis instance must use maxmemory-policy noeviction, a positive
// bounded maxmemory, and durable persistence so quota state cannot be evicted
// or lost, and must not be the shared evicting rate-limit Redis. Wiring and
// startup validation are done by the Gateway startup step.
type StrictQuota struct {
	client *redis.Client
	logger *slog.Logger
}

// StrictQuotaResult is the decision for one client request.
type StrictQuotaResult struct {
	Allowed    bool
	RetryAfter time.Duration
}

// NewStrictQuota creates the strict quota component on the dedicated quota
// Redis client. The caller validates that Redis with ValidateStrictQuotaRedis
// during startup.
func NewStrictQuota(client *redis.Client, logger *slog.Logger) (*StrictQuota, error) {
	if client == nil {
		return nil, ErrStrictQuotaRedisUnavailable
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &StrictQuota{client: client, logger: logger}, nil
}

// ValidateStrictQuotaRedis verifies the dedicated strict-quota Redis before
// Gateway starts serving: it must answer PING, CONFIG GET maxmemory-policy
// must report noeviction, CONFIG GET maxmemory must report a positive
// base-10 uint64 byte limit (zero, missing or malformed replies fail closed),
// and appendonly must be yes with appendfsync always. The durable demo quota
// needs a non-evicting, bounded, persistent instance; never use the shared
// evicting rate-limit Redis. This helper only reads configuration and never
// mutates it. Errors are generic sentinels and omit connection details,
// configuration values and Redis replies.
func ValidateStrictQuotaRedis(ctx context.Context, client *redis.Client) error {
	if client == nil {
		return ErrStrictQuotaRedisUnavailable
	}
	if err := client.Ping(ctx).Err(); err != nil {
		return ErrStrictQuotaRedisUnavailable
	}
	config, err := client.ConfigGet(ctx, "maxmemory-policy").Result()
	if err != nil {
		return ErrStrictQuotaRedisUnavailable
	}
	if config["maxmemory-policy"] != "noeviction" {
		return ErrStrictQuotaRedisPolicy
	}
	limits, err := client.ConfigGet(ctx, "maxmemory").Result()
	if err != nil {
		return ErrStrictQuotaRedisUnavailable
	}
	rawMaxMemory, ok := limits["maxmemory"]
	if !ok {
		return ErrStrictQuotaRedisPolicy
	}
	maxMemory, err := strconv.ParseUint(rawMaxMemory, 10, 64)
	if err != nil || maxMemory == 0 {
		return ErrStrictQuotaRedisPolicy
	}
	durability, err := client.ConfigGet(ctx, "append*").Result()
	if err != nil {
		return ErrStrictQuotaRedisUnavailable
	}
	if durability["appendonly"] != "yes" || durability["appendfsync"] != "always" {
		return ErrStrictQuotaRedisPolicy
	}
	return nil
}

// strictQuotaKey returns the single namespaced Redis key for a validated
// client address. IPv4-mapped IPv6 addresses use their IPv4 key, zones are
// removed, and IPv6 addresses are masked to their /64 network.
func strictQuotaKey(addr netip.Addr) (string, bool) {
	if !addr.IsValid() {
		return "", false
	}
	addr = addr.Unmap().WithZone("")
	switch {
	case addr.Is4():
		return strictQuotaKeyPrefix + addr.String(), true
	case addr.Is6():
		return strictQuotaKeyPrefix + netip.PrefixFrom(addr, 64).Masked().String(), true
	default:
		return "", false
	}
}

// Allow checks and records one request for addr. The address is canonicalized
// before deriving the only key the script may touch; callers cannot supply
// arbitrary Redis keys. Any Redis error or corrupt state returns an error so
// the request fails closed.
func (q *StrictQuota) Allow(ctx context.Context, addr netip.Addr) (StrictQuotaResult, error) {
	if q == nil || q.client == nil {
		return StrictQuotaResult{}, ErrStrictQuotaRedisUnavailable
	}
	key, ok := strictQuotaKey(addr)
	if !ok {
		return StrictQuotaResult{}, errStrictQuotaAddress
	}
	values, err := strictQuotaScript.Run(ctx, q.client, []string{key},
		strictQuotaWindowMicros,
		int64(strictQuotaLimit),
		strictQuotaGraceMicros,
	).Int64Slice()
	if err != nil {
		return StrictQuotaResult{}, ErrStrictQuotaRedisUnavailable
	}
	if len(values) != 2 {
		return StrictQuotaResult{}, ErrStrictQuotaState
	}
	switch values[0] {
	case 1:
		return StrictQuotaResult{Allowed: true}, nil
	case 0:
		retrySeconds := max(int64(1), values[1])
		return StrictQuotaResult{RetryAfter: time.Duration(retrySeconds) * time.Second}, nil
	case -1:
		return StrictQuotaResult{}, ErrStrictQuotaState
	default:
		return StrictQuotaResult{}, ErrStrictQuotaState
	}
}

// Middleware guards every request handed to it, including static files and
// WebSocket upgrades. It counts before CRS inspection when placed ahead of
// the firewall; probe exemptions belong to the router wiring, not this
// component. Denied requests get a generic 429 with Retry-After; failures and
// malformed client addresses fail closed with a generic 503 and Retry-After: 1.
func (q *StrictQuota) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addrPort, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			q.unavailable(w, r)
			return
		}
		result, err := q.Allow(r.Context(), addrPort.Addr())
		if err != nil {
			q.unavailable(w, r)
			return
		}
		if !result.Allowed {
			retrySeconds := retryAfterSeconds(result.RetryAfter)
			q.warn(r, "waf strict quota denied", slog.Int("status", http.StatusTooManyRequests), slog.Int("retry_after", retrySeconds))
			w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (q *StrictQuota) unavailable(w http.ResponseWriter, r *http.Request) {
	q.warn(r, "waf strict quota unavailable", slog.Int("status", http.StatusServiceUnavailable))
	w.Header().Set("Retry-After", "1")
	response.Error(w, http.StatusServiceUnavailable, "unavailable", "server busy, retry later")
}

func (q *StrictQuota) warn(r *http.Request, message string, attrs ...slog.Attr) {
	logger := slog.Default()
	if q != nil && q.logger != nil {
		logger = q.logger
	}
	all := make([]slog.Attr, 0, len(attrs)+1)
	all = append(all, slog.String("request_id", requestid.FromContext(r.Context())))
	all = append(all, attrs...)
	logger.LogAttrs(r.Context(), slog.LevelWarn, message, all...)
}

func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	return max(1, int((d+time.Second-1)/time.Second))
}
