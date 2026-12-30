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
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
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
}

// Principal identifies an authenticated user and OAuth client, not a Vault
// account chosen by an incoming request.
type Principal struct{ Issuer, Subject, ClientID string }

// Claims are returned only after the injected verifier validates the token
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
// resolver must read current state, including revocation, on every request.
// CreatedAt is the persisted Auth grant creation timestamp, not a resolver
// observation time or caller-supplied value.
type Grant struct {
	Binding     Binding
	RoomIDs     []string
	ReadAllowed bool
	Revoked     bool
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// AuthenticatedChatClient exposes the actual current backend account identity,
// independently of the provider's grant metadata.
type AuthenticatedChatClient interface {
	agentmcp.ChatClient
	UserID() string
}

// DelegatedClient is a separately brokered backend client for the exact grant.
// Its provider must not reuse credentials across different bindings. Incoming
// MCP access tokens are intentionally never passed to that provider.
type DelegatedClient struct {
	Binding Binding
	Client  AuthenticatedChatClient
}

// Dependencies are mandatory trust-boundary implementations. This package
// supplies no permissive verifier, password store or shared backend session.
type Dependencies struct {
	VerifyToken    func(context.Context, string) (Claims, error)
	ResolveGrant   func(context.Context, Principal, string) (Grant, error)
	ClientForGrant func(context.Context, Binding) (DelegatedClient, error)
}

type requestServerKey struct{}
type principalKey struct{ issuer, subject string }

type handler struct {
	resource          string
	issuer            string
	host              string
	origins           map[string]struct{}
	deps              Dependencies
	transport         http.Handler
	inflight          chan struct{}
	mu                sync.Mutex
	principalInflight map[principalKey]int
}

// NewHandler creates a stateless read-only HTTPS MCP handler. It never starts
// a listener. A new tool server is constructed for every verified request,
// avoiding grant/session/cached-profile reuse across principals. Sending and
// persistent HTTP sessions are deliberately not supported by this first slice.
func NewHandler(config Config, deps Dependencies) (http.Handler, error) {
	if !config.Enabled {
		return nil, errors.New("remote MCP is disabled")
	}
	if deps.VerifyToken == nil || deps.ResolveGrant == nil || deps.ClientForGrant == nil {
		return nil, errors.New("remote MCP requires verifier, current grant resolver and delegated client provider")
	}
	resource, err := parseHTTPS(config.ResourceURL)
	if err != nil || resource.Path != "/mcp" || resource.RawPath != "" {
		return nil, errors.New("remote MCP requires an exact HTTPS resource URL ending in /mcp")
	}
	if _, err := parseHTTPS(config.Issuer); err != nil {
		return nil, errors.New("remote MCP requires a valid HTTPS issuer")
	}
	h := &handler{resource: config.ResourceURL, issuer: config.Issuer, host: resource.Host,
		origins: make(map[string]struct{}), deps: deps, inflight: make(chan struct{}, maxConcurrent),
		principalInflight: make(map[principalKey]int)}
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

func (h *handler) validClaims(claims Claims, now time.Time) bool {
	return claims.Principal.Issuer == h.issuer && validIdentity(claims.Principal.Subject) && validIdentity(claims.Principal.ClientID) &&
		canonicalUUID(claims.GrantID) && canonicalUUID(claims.AgentID) &&
		claims.Audience == h.resource && claims.Resource == h.resource && !claims.IssuedAt.IsZero() &&
		!claims.IssuedAt.After(now) && claims.ExpiresAt.After(now) && claims.ExpiresAt.After(claims.IssuedAt)
}

func validGrant(grant Grant, claims Claims, now time.Time) bool {
	// Introspection iat has whole-second precision while Auth's grant creation
	// timestamp can have fractional seconds. Do not truncate the grant time or
	// add a skew allowance: an ambiguous same-second pre-grant token is denied.
	// The AS must issue at or after the persisted creation instant (at the next
	// whole second if necessary). This is a conservative availability tradeoff.
	return grant.Binding.Principal == claims.Principal && grant.Binding.GrantID == claims.GrantID &&
		grant.Binding.AgentID == claims.AgentID && canonicalUUID(grant.Binding.AgentID) &&
		grant.ReadAllowed && !grant.Revoked && !grant.CreatedAt.IsZero() &&
		!grant.CreatedAt.After(now) && !claims.IssuedAt.Before(grant.CreatedAt) && grant.ExpiresAt.After(now)
}

func (h *handler) principalAcquire(key principalKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.principalInflight[key] >= maxPrincipalConcurrent {
		return false
	}
	h.principalInflight[key]++
	return true
}

func (h *handler) principalRelease(key principalKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.principalInflight[key]--
	if h.principalInflight[key] == 0 {
		delete(h.principalInflight, key)
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || !strings.EqualFold(r.Host, h.host) || r.URL.Path != "/mcp" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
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
		unauthorized(w)
		return
	}
	claims, err := h.deps.VerifyToken(ctx, token)
	if err != nil || !h.validClaims(claims, time.Now()) {
		unauthorized(w)
		return
	}
	if !slices.Contains(claims.Scopes, ReadScope) {
		http.Error(w, "insufficient scope", http.StatusForbidden)
		return
	}
	key := principalKey{claims.Principal.Issuer, claims.Principal.Subject}
	if !h.principalAcquire(key) {
		http.Error(w, "MCP principal capacity reached", http.StatusTooManyRequests)
		return
	}
	defer h.principalRelease(key)
	grant, err := h.deps.ResolveGrant(ctx, claims.Principal, claims.GrantID)
	if err != nil || !validGrant(grant, claims, time.Now()) {
		http.Error(w, "grant denied", http.StatusForbidden)
		return
	}
	policy, err := agentmcp.NewRoomPolicy(grant.RoomIDs)
	if err != nil {
		http.Error(w, "grant denied", http.StatusForbidden)
		return
	}
	ctx, cancelGrant := context.WithDeadline(ctx, minTime(claims.ExpiresAt, grant.ExpiresAt))
	defer cancelGrant()
	delegated, err := h.deps.ClientForGrant(ctx, grant.Binding)
	if err != nil || delegated.Binding != grant.Binding || delegated.Client == nil || delegated.Client.UserID() != grant.Binding.AgentID {
		http.Error(w, "delegated client unavailable", http.StatusServiceUnavailable)
		return
	}
	if ctx.Err() != nil || !claims.ExpiresAt.After(time.Now()) || !grant.ExpiresAt.After(time.Now()) {
		http.Error(w, "grant denied", http.StatusForbidden)
		return
	}
	server := agentmcp.NewServer(&boundedClient{delegate: delegated.Client, requestCtx: ctx}, policy, grant.Binding.AgentID)
	h.transport.ServeHTTP(w, r.WithContext(context.WithValue(ctx, requestServerKey{}, server)))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "invalid MCP credentials", http.StatusUnauthorized)
}

// boundedClient prevents backend error content crossing the remote trust
// boundary and keeps backend calls tied to the current HTTP request lifetime.
type boundedClient struct {
	delegate   agentmcp.ChatClient
	requestCtx context.Context
}

func (c *boundedClient) callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.requestCtx, cancel)
	if c.requestCtx.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}

var errBackend = errors.New("delegated Gateway operation failed")

func (c *boundedClient) ListRooms(ctx context.Context) ([]agentconnector.Room, error) {
	ctx, cancel := c.callContext(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return nil, errBackend
	}
	rooms, err := c.delegate.ListRooms(ctx)
	if err != nil || ctx.Err() != nil {
		return nil, errBackend
	}
	return rooms, nil
}

func (c *boundedClient) Messages(ctx context.Context, roomID, cursor string, limit int) ([]agentconnector.Message, string, error) {
	ctx, cancel := c.callContext(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return nil, "", errBackend
	}
	messages, next, err := c.delegate.Messages(ctx, roomID, cursor, limit)
	if err != nil || ctx.Err() != nil {
		return nil, "", errBackend
	}
	return messages, next, nil
}

func (c *boundedClient) User(ctx context.Context, userID string) (agentconnector.UserProfile, error) {
	ctx, cancel := c.callContext(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return agentconnector.UserProfile{}, errBackend
	}
	profile, err := c.delegate.User(ctx, userID)
	if err != nil || ctx.Err() != nil {
		return agentconnector.UserProfile{}, errBackend
	}
	return profile, nil
}

func (*boundedClient) SendMessage(context.Context, string, string, string) (agentconnector.Message, error) {
	return agentconnector.Message{}, errors.New("remote MCP is read-only")
}
