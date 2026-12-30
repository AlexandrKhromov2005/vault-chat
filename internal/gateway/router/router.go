// Package router defines the routes of the API gateway and the middleware
// each of them runs through.
package router

import (
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ipacl"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/transfer"
)

// Deps are the collaborators and settings the routes are built from.
type Deps struct {
	Auth               *handler.AuthHandler
	Chat               *handler.ChatHandler
	Media              *handler.MediaHandler
	Calls              *handler.CallsHandler
	CallsLimiter       middleware.Limiter
	CallsCreateLimiter middleware.Limiter
	Health             *handler.Health
	TokenValidator     middleware.TokenValidator
	Limiter            middleware.Limiter
	// AuthLimiter enforces the shared credential quota per client IP and
	// subject, AuthIPLimiter the one per client IP; both fail closed.
	// RefreshLimiter is the shared refresh quota per client IP and fails
	// open. The process-local quotas are always enforced as well. See
	// docs/gateway/rate-limits.md.
	AuthLimiter               middleware.Limiter
	AuthIPLimiter             middleware.Limiter
	RefreshLimiter            middleware.Limiter
	AuthRateLimitPerMinute    uint32
	AuthRateLimitBurst        uint32
	AuthIPRateLimitPerMinute  uint32
	AuthIPRateLimitBurst      uint32
	RefreshRateLimitPerMinute uint32
	RefreshRateLimitBurst     uint32
	Logger                    *slog.Logger
	CORSAllowedOrigins        []string
	MaxBodyBytes              int64
	RequestTimeout            time.Duration
	// Presence serves room presence; nil disables the route.
	Presence *handler.PresenceHandler
	// PresenceLimiter is the presence route's own per-user quota, which
	// bounds how closely a member can follow another's connections.
	PresenceLimiter middleware.Limiter
	// Realtime serves WebSocket connections; nil disables the route.
	Realtime http.Handler
	// Web serves the browser client at "/" and "/app/"; nil disables it.
	Web http.Handler
	// WAF screens every request except the probes before routing
	// (docs/gateway/waf.md); nil disables it.
	WAF *waf.Firewall
	// StrictQuota enforces the opt-in per-source quota before WAF
	// inspection, routing and every rate limit; nil disables it
	// (docs/gateway/waf.md).
	StrictQuota *waf.StrictQuota
	// IPACL filters requests by client address before the WAF, rate limits
	// and handlers (docs/gateway/ip-acl.md); nil disables it.
	IPACL *ipacl.Policy
}

// New returns the gateway's root handler.
//
// Every request gets a request id, an access log line, panic recovery, and
// security headers. An enabled IP ACL then filters requests except exact GET
// and HEAD probes before the strict quota, WAF, rate limits and handlers
// (docs/gateway/ip-acl.md). Probes (/health, /ready) and the web client's static
// files stop before rate limiting, so orchestrators and page loads are never
// rate limited.
// API routes (/api/) additionally run within the request timeout and go
// through CORS, per-IP rate limiting, and the body size limit; protected
// routes also require a valid access token, which returns the per-IP token,
// and are rate limited per user. Credential and refresh routes have quotas
// of their own (docs/gateway/rate-limits.md). The WebSocket route is
// long-lived, so it bypasses the request timeout and body limit; its upgrade
// is rate limited per IP, and the connection authenticates in-band and
// checks origins itself.
func New(d Deps) http.Handler {
	// Tokens taken under these names are returned once a request proves a
	// credential, so users sharing an address are limited by what they get
	// wrong, not by how many they are.
	const (
		ipCharge      = "ip"
		authIPCharge  = "auth-ip"
		refreshCharge = "refresh-ip"
	)
	clientIP := middleware.Refundable(ipCharge)
	authIPKey := func(r *http.Request) string { return "auth-ip:" + middleware.ByClientIP(r) }
	subjectKey := func(r *http.Request) string { return "auth:" + middleware.ByCredentialSubject(r) }
	refreshKey := func(r *http.Request) string { return "refresh-ip:" + middleware.ByClientIP(r) }
	authIPLocal := localLimiter(d.AuthIPRateLimitPerMinute, d.AuthIPRateLimitBurst, 10, 4096)
	subjectLocal := localLimiter(d.AuthRateLimitPerMinute, d.AuthRateLimitBurst, 5, 16384)
	refreshLocal := localLimiter(d.RefreshRateLimitPerMinute, d.RefreshRateLimitBurst, 30, 4096)

	// credentials limits a credential route per client IP and per client IP
	// and subject; success, when nonzero, is the status that proves the
	// credential and refunds the per-IP tokens.
	credentials := func(h http.HandlerFunc, success int) http.Handler {
		limits := []func(http.Handler) http.Handler{
			middleware.RateLimit(authIPLocal, authIPKey, d.Logger, middleware.Refundable(authIPCharge)),
		}
		if d.AuthIPLimiter != nil {
			limits = append(limits, middleware.RateLimitRequired(d.AuthIPLimiter, authIPKey, d.Logger, middleware.Refundable(authIPCharge)))
		}
		limits = append(limits, middleware.CaptureCredentialSubject(h), middleware.RateLimit(subjectLocal, subjectKey, d.Logger))
		if d.AuthLimiter != nil {
			limits = append(limits, middleware.RateLimitRequired(d.AuthLimiter, subjectKey, d.Logger))
		}
		if success != 0 {
			limits = append(limits, middleware.RefundOnStatus(success, d.Logger, ipCharge, authIPCharge))
		}
		return middleware.Chain(h, limits...)
	}
	refresh := func(h http.HandlerFunc) http.Handler {
		limits := []func(http.Handler) http.Handler{
			middleware.RateLimit(refreshLocal, refreshKey, d.Logger, middleware.Refundable(refreshCharge)),
		}
		if d.RefreshLimiter != nil {
			limits = append(limits, middleware.RateLimit(d.RefreshLimiter, refreshKey, d.Logger, middleware.Refundable(refreshCharge)))
		}
		limits = append(limits, middleware.RefundOnStatus(http.StatusOK, d.Logger, ipCharge, refreshCharge))
		return middleware.Chain(h, limits...)
	}
	authenticated := []func(http.Handler) http.Handler{
		middleware.Authenticate(d.TokenValidator),
		middleware.RefundAuthenticated(d.Logger, ipCharge),
		middleware.RateLimit(d.Limiter, middleware.ByUserID, d.Logger),
	}
	protected := func(h http.HandlerFunc) http.Handler {
		return middleware.Chain(h, authenticated...)
	}
	protectedCredentials := func(h http.HandlerFunc) http.Handler {
		return middleware.Chain(credentials(h, 0), authenticated...)
	}

	api := http.NewServeMux()
	// Email and recovery requests are acknowledged whatever the account,
	// so their answers prove nothing and refund nothing.
	api.Handle("POST /api/v1/auth/register", credentials(d.Auth.Register, http.StatusCreated))
	api.Handle("POST /api/v1/auth/login", credentials(d.Auth.Login, http.StatusOK))
	api.Handle("POST /api/v1/auth/email/verification/request", credentials(d.Auth.RequestEmailVerification, 0))
	api.Handle("POST /api/v1/auth/email/verification/confirm", credentials(d.Auth.ConfirmEmailVerification, 0))
	api.Handle("POST /api/v1/auth/password/reset/request", credentials(d.Auth.RequestPasswordReset, 0))
	api.Handle("POST /api/v1/auth/password/reset/confirm", credentials(d.Auth.ConfirmPasswordReset, 0))
	api.Handle("POST /api/v1/auth/email/change/request", protectedCredentials(d.Auth.RequestEmailChange))
	api.Handle("POST /api/v1/auth/email/change/confirm", credentials(d.Auth.ConfirmEmailChange, 0))
	api.Handle("GET /api/v1/auth/account", protected(d.Auth.Account))
	api.Handle("POST /api/v1/auth/refresh", refresh(d.Auth.Refresh))
	api.HandleFunc("POST /api/v1/auth/logout", d.Auth.Logout)
	api.Handle("GET /api/v1/auth/me", protected(d.Auth.Me))
	api.Handle("DELETE /api/v1/auth/sessions", protected(d.Auth.RevokeAllSessions))
	api.Handle("PUT /api/v1/push/token", protected(d.Auth.RegisterPushToken))
	api.Handle("DELETE /api/v1/push/token", protected(d.Auth.UnregisterPushToken))
	api.Handle("POST /api/v1/devices/enrollment/challenge", protected(d.Auth.BeginDeviceEnrollment))
	api.Handle("POST /api/v1/devices/enrollment/complete", protected(d.Auth.CompleteDeviceEnrollment))
	api.Handle("PUT /api/v1/devices/trust", protected(d.Auth.PublishDeviceTrust))
	api.Handle("PUT /api/v1/devices/{device_id}/key-packages/{ref}", protected(d.Auth.PublishKeyPackage))
	api.Handle("GET /api/v1/users/{user_id}/device-trust", protected(d.Auth.GetDeviceTrust))
	api.Handle("GET /api/v1/devices/{device_id}", protected(d.Auth.GetDevice))
	api.Handle("DELETE /api/v1/devices/{device_id}", protected(d.Auth.RevokeDevice))
	api.Handle("GET /api/v1/users", protected(d.Auth.Users))
	api.Handle("GET /api/v1/users/{user_id}", protected(d.Auth.User))
	if d.Chat != nil {
		api.Handle("POST /api/v1/rooms/{room_id}/messages", protected(d.Chat.SendMessage))
		api.Handle("POST /api/v1/rooms/{room_id}/messages/encrypted", protected(d.Chat.SendEncryptedMessage))
		api.Handle("POST /api/v1/rooms/{room_id}/key-packages/take", protected(d.Chat.TakeKeyPackageForRoom))
		api.Handle("GET /api/v1/rooms/{room_id}/messages", protected(d.Chat.Messages))
		api.Handle("POST /api/v1/rooms/{room_id}/messages/search", protected(d.Chat.SearchMessages))
		api.Handle("PUT /api/v1/rooms/{room_id}/messages/{message_id}/reactions/{reaction}", protected(d.Chat.PutReaction))
		api.Handle("DELETE /api/v1/rooms/{room_id}/messages/{message_id}/reactions/{reaction}", protected(d.Chat.DeleteReaction))
		api.Handle("PATCH /api/v1/rooms/{room_id}/messages/{message_id}", protected(d.Chat.EditMessage))
		api.Handle("DELETE /api/v1/rooms/{room_id}/messages/{message_id}", protected(d.Chat.DeleteMessage))
		api.Handle("GET /api/v1/rooms/{room_id}/messages/{message_id}/replies", protected(d.Chat.ThreadReplies))
		api.Handle("POST /api/v1/rooms/direct", protected(d.Chat.Direct))
		api.Handle("POST /api/v1/rooms/encrypted/direct", protected(d.Chat.EncryptedDirect))
		api.Handle("POST /api/v1/rooms/channels", protected(d.Chat.CreateChannel))
		api.Handle("POST /api/v1/rooms/encrypted/channels", protected(d.Chat.EncryptedChannel))
		api.Handle("GET /api/v1/rooms", protected(d.Chat.Rooms))
		api.Handle("GET /api/v1/rooms/{room_id}", protected(d.Chat.Room))
		api.Handle("PUT /api/v1/rooms/{room_id}/members/{user_id}", protected(d.Chat.AddMember))
		api.Handle("PUT /api/v1/rooms/{room_id}/members/{user_id}/role", protected(d.Chat.SetMemberRole))
		api.Handle("GET /api/v1/rooms/{room_id}/members", protected(d.Chat.Members))
		api.Handle("DELETE /api/v1/rooms/{room_id}/members/{user_id}", protected(d.Chat.RemoveMember))
		// The literal segment takes precedence over {user_id}, which must be a UUID.
		api.Handle("DELETE /api/v1/rooms/{room_id}/members/me", protected(d.Chat.LeaveRoom))
	}
	if d.Presence != nil {
		room := http.Handler(http.HandlerFunc(d.Presence.Room))
		if d.PresenceLimiter != nil {
			// After Authenticate, so that the quota is the user's.
			room = middleware.RateLimit(d.PresenceLimiter, prefixed("presence:", middleware.ByUserID), d.Logger)(room)
		}
		api.Handle("GET /api/v1/rooms/{room_id}/presence", middleware.Chain(room, authenticated...))
	}
	if d.Media != nil {
		api.Handle("GET /api/v1/files/{file_id}", protected(d.Media.File))
	}
	var callsAPI http.Handler
	if d.Calls != nil {
		callsQuota := d.CallsLimiter
		if callsQuota == nil {
			callsQuota = d.Limiter
		}
		// Limiters with different budgets must never share a bucket: the
		// one refilling faster would refill the other's.
		callsAuthenticated := []func(http.Handler) http.Handler{
			middleware.Authenticate(d.TokenValidator),
			middleware.RefundAuthenticated(d.Logger, ipCharge),
			middleware.RateLimit(callsQuota, prefixed("calls:", middleware.ByUserID), d.Logger),
		}
		call := func(h http.HandlerFunc, limits ...func(http.Handler) http.Handler) http.Handler {
			chain := append(slices.Clone(callsAuthenticated), limits...)
			return middleware.Chain(middleware.Chain(h, chain...), middleware.BodyLimit(16<<10))
		}
		create := call(d.Calls.Create)
		if d.CallsCreateLimiter != nil {
			// After Authenticate, so that the quota is the user's.
			create = call(d.Calls.Create,
				middleware.RateLimit(d.CallsCreateLimiter, prefixed("calls-create:", middleware.ByUserID), d.Logger))
		}
		mux := http.NewServeMux()
		mux.Handle("POST /api/v1/calls", create)
		mux.Handle("GET /api/v1/calls", call(d.Calls.Active))
		mux.Handle("GET /api/v1/calls/{call_id}", call(d.Calls.Get))
		mux.Handle("GET /api/v1/calls/{call_id}/signals", call(d.Calls.Signals))
		mux.Handle("POST /api/v1/calls/{call_id}/accept", call(d.Calls.Accept))
		mux.Handle("POST /api/v1/calls/{call_id}/reject", call(d.Calls.Reject))
		mux.Handle("POST /api/v1/calls/{call_id}/cancel", call(d.Calls.Cancel))
		mux.Handle("POST /api/v1/calls/{call_id}/connected", call(d.Calls.Connected))
		mux.Handle("POST /api/v1/calls/{call_id}/end", call(d.Calls.End))
		mux.Handle("POST /api/v1/calls/{call_id}/signal", call(d.Calls.Signal))
		mux.Handle("POST /api/v1/calls/{call_id}/heartbeat", call(d.Calls.Heartbeat))
		mux.Handle("POST /api/v1/calls/{call_id}/turn", call(d.Calls.Turn))
		callsAPI = mux
	}
	api.HandleFunc("/", notFound)

	root := http.NewServeMux()
	root.HandleFunc("GET /health", d.Health.Live)
	root.HandleFunc("GET /ready", d.Health.Ready)
	if d.Web != nil {
		// Static files of the client: no rate limit or request budget, like
		// the probes; the API it calls has its own.
		root.Handle("GET /{$}", d.Web)
		root.Handle("GET /app/", d.Web)
	}
	if d.Realtime != nil {
		// More specific than "/api/", so the API chain does not apply.
		root.Handle("GET /api/v1/ws", middleware.Chain(d.Realtime, middleware.RateLimit(d.Limiter, middleware.ByClientIP, d.Logger)))
	}
	// Timeout comes first so that the whole request, rate limiting
	// included, runs within one budget.
	if d.Media != nil {
		root.Handle("POST /api/v1/rooms/{room_id}/files", middleware.Chain(protected(d.Media.Upload),
			middleware.FileTransfer(transfer.MaxDuration, transfer.IdleTimeout), middleware.CORS(d.CORSAllowedOrigins),
			middleware.RateLimit(d.Limiter, middleware.ByClientIP, d.Logger, clientIP)))
		root.Handle("GET /api/v1/files/{file_id}/content", middleware.Chain(protected(d.Media.Download),
			middleware.FileTransfer(transfer.MaxDuration, transfer.IdleTimeout), middleware.CORS(d.CORSAllowedOrigins),
			middleware.RateLimit(d.Limiter, middleware.ByClientIP, d.Logger, clientIP)))
		root.Handle("GET /api/v1/files/{file_id}/preview", middleware.Chain(protected(d.Media.Preview),
			middleware.FileTransfer(transfer.MaxDuration, transfer.IdleTimeout), middleware.CORS(d.CORSAllowedOrigins),
			middleware.RateLimit(d.Limiter, middleware.ByClientIP, d.Logger, clientIP)))
	}
	if callsAPI != nil {
		callsQuota := d.CallsLimiter
		if callsQuota == nil {
			callsQuota = d.Limiter
		}
		handler := middleware.Chain(callsAPI,
			middleware.Timeout(d.RequestTimeout),
			middleware.CORS(d.CORSAllowedOrigins),
			middleware.RateLimit(callsQuota, prefixed("calls:", middleware.ByClientIP), d.Logger, clientIP),
			middleware.BodyLimit(d.MaxBodyBytes),
		)
		root.Handle("/api/v1/calls", handler)
		root.Handle("/api/v1/calls/", handler)
	}
	root.Handle("/api/", middleware.Chain(api,
		middleware.Timeout(d.RequestTimeout),
		middleware.CORS(d.CORSAllowedOrigins),
		middleware.RateLimit(d.Limiter, middleware.ByClientIP, d.Logger, clientIP),
		middleware.BodyLimit(d.MaxBodyBytes),
	))
	root.HandleFunc("/", notFound)

	ipACL := func(next http.Handler) http.Handler { return next }
	if d.IPACL != nil {
		ipACL = d.IPACL.Middleware(d.Logger)
	}
	return middleware.Chain(screened(root, d),
		middleware.RequestID,
		middleware.Logging(d.Logger),
		middleware.Recover(d.Logger),
		middleware.SecurityHeaders,
		ipACL,
	)
}

// screened puts the strict quota before the WAF in front of everything but
// the probes, before routing, so a rejected request costs no CRS inspection
// or rate limit token. Only exact GET and HEAD requests on the literal,
// unescaped probe paths bypass both. HAProxy checks over HTTP/1.0 without
// Host, and liveness must not depend on a false positive
// (docs/gateway/waf.md).
func screened(routes http.Handler, d Deps) http.Handler {
	if d.StrictQuota == nil {
		// Preserve the existing production routing and WAF behavior when
		// the optional demonstration profile is disabled.
		if d.WAF == nil {
			return routes
		}
		edge := http.NewServeMux()
		edge.HandleFunc("GET /health", d.Health.Live)
		edge.HandleFunc("GET /ready", d.Health.Ready)
		edge.Handle("/", d.WAF.Middleware(routes))
		return edge
	}
	guarded := routes
	if d.WAF != nil {
		guarded = d.WAF.Middleware(guarded)
	}
	guarded = d.StrictQuota.Middleware(guarded)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isProbe(r) {
			switch r.URL.Path {
			case "/health":
				d.Health.Live(w, r)
			case "/ready":
				d.Health.Ready(w, r)
			}
			return
		}
		guarded.ServeHTTP(w, r)
	})
}

// isProbe reports whether r is one of the two exact probe requests: GET or
// HEAD on an unescaped literal "/health" or "/ready" path. Encoded,
// traversal and lookalike paths are not exempt.
func isProbe(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL.RawPath != "" {
		return false
	}
	return r.URL.Path == "/health" || r.URL.Path == "/ready"
}

// localLimiter is a process-local bucket; zero settings take the defaults.
func localLimiter(perMinute, burst uint32, fallback uint32, maxKeys int) *ratelimit.MemoryLimiter {
	if perMinute == 0 {
		perMinute = fallback
	}
	if burst == 0 {
		burst = fallback
	}
	return ratelimit.NewMemoryLimiter(time.Minute/time.Duration(perMinute), int(burst), maxKeys)
}

// prefixed keeps the buckets of one limiter apart from those of another
// limiter on the same Redis.
func prefixed(prefix string, key middleware.KeyFunc) middleware.KeyFunc {
	return func(r *http.Request) string { return prefix + key(r) }
}

func notFound(w http.ResponseWriter, _ *http.Request) {
	response.Error(w, http.StatusNotFound, "not_found", "route not found")
}
