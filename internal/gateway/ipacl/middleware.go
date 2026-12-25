package ipacl

import (
	"log/slog"
	"net/http"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

// Middleware rejects requests from remote addresses the policy does not allow.
// A nil policy disables the filter. Only exact GET and HEAD requests to
// /health and /ready bypass it; escaped paths, lookalikes and traversal keep
// running through the policy. The decision uses Request.RemoteAddr only, never
// forwarding headers.
func (p *Policy) Middleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if p == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isProbe(r) && !p.AllowsRemoteAddr(r.RemoteAddr) {
				if logger != nil {
					logger.LogAttrs(r.Context(), slog.LevelWarn, "IP ACL deny",
						slog.String("request_id", requestid.FromContext(r.Context())),
						slog.Int("status", http.StatusForbidden))
				}
				response.Error(w, http.StatusForbidden, "ip_acl_denied", "request denied by IP access control list")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// isProbe reports whether r is an exact probe request. The path must be
// unescaped and literal so that encoded aliases and traversal never bypass
// the policy.
func isProbe(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL == nil {
		return false
	}
	switch r.URL.Path {
	case "/health", "/ready":
	default:
		return false
	}
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		return false
	}
	return r.URL.EscapedPath() == r.URL.Path
}
