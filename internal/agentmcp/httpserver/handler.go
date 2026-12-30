// Package httpserver provides an opt-in, read-only remote MCP transport boundary.
// It does not open a listener, issue tokens or implement an OAuth verifier.
package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// ReadScope is the only supported remote MCP permission in this slice.
const ReadScope = "mcp:read"

const (
	maxBodyBytes           = 32 << 10
	maxTokenBytes          = 4096
	maxConcurrent          = 8
	maxPrincipalConcurrent = 2
	requestTimeout         = 10 * time.Second
)

var bearerValue = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+={0,2}$`)

// Config is deliberately explicit: remote MCP is disabled unless opted in.
// ResourceURL is the canonical HTTPS OAuth resource, with path /mcp. The
// handler requires TLS on the request itself, not untrusted forwarding headers.
type Config struct {
	Enabled        bool
	ResourceURL    string
	Issuer         string
	AllowedOrigins []string
	// ProtectedResourceDiscovery advertises only the configured issuer and
	// read scope. It is separate opt-in and does not implement an AS or
	// register any public listener.
	ProtectedResourceDiscovery bool
}

// Principal identifies an authenticated user and OAuth client, not a Vault
// account chosen by an incoming request.
type Principal struct{ Issuer, Subject, ClientID string }

// Claims are returned only after Auth validates the token
// with its trusted issuer (cryptographic signature verification or authenticated
// online introspection). The handler independently checks the exact
// resource/audience, expiry, scope, issuance time and exact grant/agent binding.
// The issuer must attest AgentID from its trusted consent record, never copy a
// client-supplied identity.
type Claims struct {
	Principal Principal
	GrantID   string
	AgentID   string
	Audience  string
	Resource  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Scopes    []string
}

// Binding is the identity of a delegated grant and its distinct Vault account.
type Binding struct {
	Principal Principal
	GrantID   string
	AgentID   string
}

// Grant is a current authorization record, not a cached token claim. The
// Auth reads current state, including revocation, on every request.
// CreatedAt is the persisted Auth grant creation timestamp, not a resolver
// observation time or caller-supplied value. OwnerID is from the same
// immutable Auth grant binding, not the OAuth request.
type Grant struct {
	Binding     Binding
	OwnerID     string
	RoomIDs     []string
	ReadAllowed bool
	Revoked     bool
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type requestServerKey struct{}
type principalKey struct{ issuer, subject string }

// Handler owns the private bridge connections and the stateless MCP transport.
type Handler struct {
	bridge            *roomBridge
	resource          string
	issuer            string
	host              string
	origins           map[string]struct{}
	transport         http.Handler
	discovery         *protectedResourceDiscovery
	inflight          chan struct{}
	mu                sync.Mutex
	principalInflight map[principalKey]int
}

// NewHandler creates a stateless read-only HTTPS MCP handler. It never starts
// a listener. A new tool server is constructed for every verified request,
// avoiding grant/session/cached-profile reuse across principals. Sending and
// persistent HTTP sessions are deliberately not supported by this first slice.
func NewHandler(config Config, tlsConfig *rpctls.Config, authAddress, chatAddress string) (*Handler, error) {
	if !config.Enabled {
		return nil, errors.New("remote MCP is disabled")
	}
	bridge, err := newRoomBridge(tlsConfig, authAddress, chatAddress)
	if err != nil {
		return nil, err
	}
	h, err := newHandler(config, bridge)
	if err != nil {
		_ = bridge.close()
		return nil, err
	}
	return h, nil
}

// Close releases both private RPC connections; it does not start or stop a listener.
func (h *Handler) Close() error { return h.bridge.close() }

func newHandler(config Config, bridge *roomBridge) (*Handler, error) {
	if !config.Enabled {
		return nil, errors.New("remote MCP is disabled")
	}
	if bridge == nil || bridge.auth == nil || bridge.chat == nil {
		return nil, errors.New("remote MCP requires private Auth admission and Chat read bridge")
	}
	resource, err := parseHTTPS(config.ResourceURL)
	if err != nil || len(config.ResourceURL) > 512 || resource.Path != "/mcp" || resource.RawPath != "" {
		return nil, errors.New("remote MCP requires an exact HTTPS resource URL ending in /mcp")
	}
	if _, err := parseHTTPS(config.Issuer); err != nil || len(config.Issuer) > 512 {
		return nil, errors.New("remote MCP requires a valid HTTPS issuer")
	}
	h := &Handler{bridge: bridge, resource: config.ResourceURL, issuer: config.Issuer, host: resource.Host,
		origins: make(map[string]struct{}), inflight: make(chan struct{}, maxConcurrent),
		principalInflight: make(map[principalKey]int)}
	if config.ProtectedResourceDiscovery {
		h.discovery, err = newProtectedResourceDiscovery(resource, config.Issuer)
		if err != nil {
			return nil, err
		}
	}
	if len(config.AllowedOrigins) > 32 {
		return nil, errors.New("remote MCP supports at most 32 allowed origins")
	}
	for _, origin := range config.AllowedOrigins {
		parsed, err := parseHTTPS(origin)
		if err != nil || parsed.Path != "" || parsed.RawPath != "" {
			return nil, errors.New("remote MCP allowed origins must be explicit HTTPS origins")
		}
		h.origins[origin] = struct{}{}
	}
	h.transport = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		server, _ := r.Context().Value(requestServerKey{}).(*mcp.Server)
		return server
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxBodyBytes,
		PropagateRequestCancellation: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return h, nil
}

func parseHTTPS(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || len(value) > 2048 || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" ||
		strings.ContainsAny(value, "?#") || strings.Contains(parsed.Host, "*") || parsed.String() != value {
		return nil, errors.New("invalid HTTPS URL")
	}
	return parsed, nil
}

func bearerToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || len(values[0]) > maxTokenBytes+7 {
		return "", false
	}
	scheme, value, ok := strings.Cut(values[0], " ")
	return value, ok && strings.EqualFold(scheme, "Bearer") && len(value) <= maxTokenBytes && bearerValue.MatchString(value)
}

func validIdentity(value string) bool {
	return value != "" && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}

func canonicalUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func (h *Handler) validClaims(claims Claims, now time.Time) bool {
	return claims.Principal.Issuer == h.issuer && validIdentity(claims.Principal.Subject) && validIdentity(claims.Principal.ClientID) &&
		canonicalUUID(claims.GrantID) && canonicalUUID(claims.AgentID) &&
		claims.Audience == h.resource && claims.Resource == h.resource && !claims.IssuedAt.IsZero() &&
		!claims.IssuedAt.After(now) && claims.ExpiresAt.After(now) && claims.ExpiresAt.After(claims.IssuedAt) &&
		claims.ExpiresAt.Sub(claims.IssuedAt) <= 5*time.Minute && len(claims.Scopes) == 1 && claims.Scopes[0] == ReadScope
}

func validGrant(grant Grant, claims Claims, now time.Time) bool {
	// Introspection iat has whole-second precision while Auth's grant creation
	// timestamp can have fractional seconds. Do not truncate the grant time or
	// add a skew allowance: an ambiguous same-second pre-grant token is denied.
	// The AS must issue at or after the persisted creation instant (at the next
	// whole second if necessary). This is a conservative availability tradeoff.
	return grant.Binding.Principal == claims.Principal && grant.Binding.GrantID == claims.GrantID &&
		grant.Binding.AgentID == claims.AgentID && canonicalUUID(grant.Binding.AgentID) &&
		canonicalUUID(grant.OwnerID) && grant.OwnerID != grant.Binding.AgentID &&
		grant.ReadAllowed && !grant.Revoked && !grant.CreatedAt.IsZero() &&
		!grant.CreatedAt.After(now) && !claims.IssuedAt.Before(grant.CreatedAt) && grant.ExpiresAt.After(now)
}

func (h *Handler) principalAcquire(key principalKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.principalInflight[key] >= maxPrincipalConcurrent {
		return false
	}
	h.principalInflight[key]++
	return true
}

func (h *Handler) principalRelease(key principalKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.principalInflight[key]--
	if h.principalInflight[key] == 0 {
		delete(h.principalInflight, key)
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || !strings.EqualFold(r.Host, h.host) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "invalid MCP endpoint", http.StatusForbidden)
		return
	}
	isMetadata := r.URL.Path == protectedResourceMetadataPath && h.discovery != nil
	if r.URL.Path != "/mcp" && !isMetadata {
		http.Error(w, "invalid MCP endpoint", http.StatusForbidden)
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) != 0 {
		_, allowed := h.origins[origins[0]]
		if len(origins) != 1 || !allowed {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}
	}
	if isMetadata {
		if r.URL.IsAbs() && (r.URL.Scheme != "https" || !strings.EqualFold(r.URL.Host, h.host)) {
			http.Error(w, "invalid MCP endpoint", http.StatusForbidden)
			return
		}
		h.discovery.serve(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Mcp-Session-Id")) != 0 {
		http.Error(w, "persistent sessions are not supported", http.StatusBadRequest)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > maxBodyBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	default:
		http.Error(w, "MCP capacity reached", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	// The stateless grant is resolved once per operation, not for an arbitrary
	// JSON-RPC batch. A bounded single request also limits parsing allocations.
	if r.Body == nil {
		http.Error(w, "one JSON-RPC object required", http.StatusBadRequest)
		return
	}
	bodyReader := http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(bodyReader)
	_ = bodyReader.Close()
	var sizeError *http.MaxBytesError
	if errors.As(err, &sizeError) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	trimmed := bytes.TrimSpace(body)
	if err != nil || len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		http.Error(w, "one JSON-RPC object required", http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	token, ok := bearerToken(r)
	if !ok {
		h.unauthorized(w)
		return
	}
	// The only admission path is a typed private Auth call carrying the
	// external bearer in its one request field. The global inflight bound
	// applies before Auth identifies the principal; per-principal capacity
	// limits admitted request work once the verified identity is known.
	admitted, err := h.bridge.admit(ctx, token)
	if errors.Is(err, errAdmissionDenied) {
		// Auth deliberately masks an invalid token and a denied/revoked grant.
		// Both need new authorization; do not reveal which check failed.
		h.unauthorized(w)
		return
	}
	if err != nil || ctx.Err() != nil {
		http.Error(w, "MCP admission unavailable", http.StatusServiceUnavailable)
		return
	}
	claims, grant := admitted.claims, admitted.grant
	if !h.validClaims(claims, time.Now()) || !validGrant(grant, claims, time.Now()) {
		http.Error(w, "MCP admission unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := agentmcp.NewRoomPolicy(grant.RoomIDs); err != nil || hasDuplicateRooms(grant.RoomIDs) {
		http.Error(w, "MCP admission unavailable", http.StatusServiceUnavailable)
		return
	}
	key := principalKey{claims.Principal.Issuer, claims.Principal.Subject}
	if !h.principalAcquire(key) {
		http.Error(w, "MCP principal capacity reached", http.StatusTooManyRequests)
		return
	}
	defer h.principalRelease(key)
	grant.RoomIDs = append([]string(nil), grant.RoomIDs...)
	ctx, cancelGrant := context.WithDeadline(ctx, minTime(claims.ExpiresAt, grant.ExpiresAt))
	defer cancelGrant()
	if ctx.Err() != nil {
		h.unauthorized(w)
		return
	}
	// No capability is minted on initialize, discovery or an unknown tool.
	// The request-local closure cannot expose the external credential to Chat.
	server := mcp.NewServer(&mcp.Implementation{Name: "vault-chat", Version: "0.1.0"}, nil)
	var used atomic.Bool
	mcp.AddTool(server, &mcp.Tool{Name: "rooms_list", Description: "List granted plain rooms with current owner and agent membership"}, func(callCtx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, agentmcp.RoomsOutput, error) {
		if !used.CompareAndSwap(false, true) {
			return nil, agentmcp.RoomsOutput{}, errBackend
		}
		callCtx, cancel := context.WithCancel(callCtx)
		stop := context.AfterFunc(ctx, cancel)
		defer func() { stop(); cancel() }()
		if ctx.Err() != nil {
			return nil, agentmcp.RoomsOutput{}, errBackend
		}
		out, err := h.bridge.list(callCtx, token, grant, claims.ExpiresAt)
		if err != nil || ctx.Err() != nil {
			return nil, agentmcp.RoomsOutput{}, errBackend
		}
		return nil, out, nil
	})
	// Strip the HTTP Authorization header before passing the request to SDK.
	r = r.Clone(ctx)
	r.Header.Del("Authorization")
	h.transport.ServeHTTP(w, r.WithContext(context.WithValue(ctx, requestServerKey{}, server)))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (h *Handler) unauthorized(w http.ResponseWriter) {
	challenge := "Bearer"
	if h.discovery != nil {
		challenge = h.discovery.challenge
	}
	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "invalid MCP credentials", http.StatusUnauthorized)
}

func hasDuplicateRooms(roomIDs []string) bool {
	seen := make(map[string]struct{}, len(roomIDs))
	for _, id := range roomIDs {
		if _, ok := seen[id]; ok {
			return true
		}
		seen[id] = struct{}{}
	}
	return false
}
