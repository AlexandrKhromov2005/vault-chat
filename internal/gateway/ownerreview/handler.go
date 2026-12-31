// Package ownerreview implements an unregistered, opt-in browser boundary for
// the existing Auth owner-review flow. It is not a public router or listener.
package ownerreview

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const (
	Prefix       = "/api/v1/mcp/owner-review/"
	maxBodyBytes = 12 * 1024
)

// Backend is the restricted Auth owner facade; a future production adapter
// must use private authenticated mTLS RPC, not an Auth DB connection.
// Errors use gRPC status codes, not the owning service's implementation types.
type Backend interface {
	PrepareMCPReview(context.Context, string, string, domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error)
	ConfirmMCPReviewForOwner(context.Context, string, string, string, string, string) (*domain.MCPReviewStatus, error)
	MCPReviewStatus(context.Context, string, string, string) (*domain.MCPReviewStatus, error)
	CancelMCPReview(context.Context, string, string, string) error
}

type Handler struct {
	origin, host string
	backend      Backend
	boundBackend *RPCBackend
	slots        chan struct{}
}

// New creates only an isolated handler with a configured browser origin.
// It never trusts Host/forwarded values to choose an origin.
func New(origin string, backend Backend) (*Handler, error) {
	if backend == nil {
		return nil, errors.New("owner review requires configured canonical HTTPS origin and Auth backend")
	}
	h, err := newHandler(origin)
	if err != nil {
		return nil, err
	}
	h.backend = backend
	return h, nil
}

func newHandler(origin string) (*Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || len(origin) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != origin || strings.ContainsAny(origin, "*?#") || strings.ToLower(u.Host) != u.Host || u.Port() == "443" {
		return nil, errors.New("owner review requires configured canonical HTTPS origin and Auth backend")
	}
	return &Handler{origin: origin, host: u.Host, slots: make(chan struct{}, 8)}, nil
}

func oneHeader(r *http.Request, name, value string) bool {
	v := r.Header.Values(name)
	return len(v) == 1 && v[0] == value
}

func bearer(r *http.Request) (string, bool) {
	v := r.Header.Values("Authorization")
	if len(v) != 1 || !strings.HasPrefix(v[0], "Bearer ") {
		return "", false
	}
	token := strings.TrimPrefix(v[0], "Bearer ")
	if token == "" || len(token) > jwt.MaxTokenLength {
		return "", false
	}
	for _, c := range token {
		if c <= ' ' || c >= 0x7f || c == ',' {
			return "", false
		}
	}
	return token, true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		reject(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if r.TLS == nil || r.Host != h.host || r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" ||
		!oneHeader(r, "Origin", h.origin) || !oneHeader(r, "Sec-Fetch-Site", "same-origin") || !oneHeader(r, "Sec-Fetch-Mode", "same-origin") || !oneHeader(r, "Sec-Fetch-Dest", "empty") || !oneHeader(r, "X-Vault-MCP-Review", "1") {
		reject(w, http.StatusForbidden, "browser_boundary_denied")
		return
	}
	for _, name := range []string{"Cookie", "Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "X-HTTP-Method-Override", "Content-Encoding"} {
		if len(r.Header.Values(name)) != 0 {
			reject(w, http.StatusForbidden, "browser_boundary_denied")
			return
		}
	}
	if !oneHeader(r, "Content-Type", "application/json") {
		reject(w, http.StatusUnsupportedMediaType, "invalid_content_type")
		return
	}
	token, ok := bearer(r)
	if !ok {
		reject(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	if r.ContentLength > maxBodyBytes {
		reject(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			reject(w, http.StatusRequestEntityTooLarge, "body_too_large")
		} else {
			reject(w, http.StatusBadRequest, "invalid_request")
		}
		return
	}
	defer clear(body)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if h.boundBackend != nil {
		h.serveBound(ctx, w, r.URL.Path, body, token)
		return
	}
	switch r.URL.Path {
	case Prefix + "prepare":
		h.prepare(ctx, w, body, token)
	case Prefix + "confirm":
		h.confirm(ctx, w, body, token)
	case Prefix + "status", Prefix + "cancel":
		h.status(ctx, w, body, token, r.URL.Path == Prefix+"cancel")
	default:
		reject(w, http.StatusNotFound, "not_found")
	}
}

func reject(w http.ResponseWriter, status int, code string) {
	response.Error(w, status, code, "Owner review request could not be completed.")
}

func backendError(w http.ResponseWriter, err error) {
	switch status.Code(err) {
	case codes.Unauthenticated:
		reject(w, http.StatusUnauthorized, "unauthenticated")
	case codes.PermissionDenied, codes.InvalidArgument:
		reject(w, http.StatusForbidden, "review_denied")
	case codes.ResourceExhausted:
		reject(w, http.StatusTooManyRequests, "rate_limited")
	default:
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
	}
}

// All wire objects are flat except the room string array. Decode exact
// case-sensitive field names and reject duplicates, nulls, trailing values,
// unknown/missing fields, invalid UTF-8 before typed decoding. No error
// includes supplied password, challenge, bearer, principal or JSON text.
func decode(body []byte, dst any, fields ...string) bool {
	if !utf8.Valid(body) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || !slices.Contains(fields, name) || seen[name] {
			return false
		}
		seen[name] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || string(value) == "null" {
			return false
		}
	}
	closeObject, err := d.Token()
	if err != nil || closeObject != json.Delim('}') || len(seen) != len(fields) {
		return false
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	return json.Unmarshal(body, dst) == nil
}

func id(value string) bool {
	u, err := uuid.Parse(value)
	return err == nil && u != uuid.Nil && u.String() == value
}
func challenge(value string) bool {
	const prefix = "mcp-review1."
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value[len(prefix):]
}

type snapshot struct {
	AgentID        string    `json:"agent_id"`
	Issuer         string    `json:"issuer"`
	Subject        string    `json:"subject"`
	ClientID       string    `json:"client_id"`
	Resource       string    `json:"resource"`
	RoomIDs        []string  `json:"room_ids"`
	Scope          string    `json:"scope"`
	GrantExpiresAt time.Time `json:"grant_expires_at"`
	PriorGrantID   string    `json:"prior_grant_id"`
	PriorEpoch     string    `json:"prior_epoch"`
	PriorVersion   string    `json:"prior_version"`
}

func (s snapshot) request() (domain.MCPReviewRequest, bool) {
	var req domain.MCPReviewRequest
	if !id(s.AgentID) || s.Scope != "mcp:read" || len(s.RoomIDs) < 1 || len(s.RoomIDs) > 32 || s.GrantExpiresAt.IsZero() || len(s.Issuer) == 0 || len(s.Issuer) > 512 || len(s.Resource) == 0 || len(s.Resource) > 512 || len(s.Subject) == 0 || len(s.Subject) > 256 || len(s.ClientID) == 0 || len(s.ClientID) > 256 {
		return req, false
	}
	seen := make(map[string]bool, len(s.RoomIDs))
	for _, room := range s.RoomIDs {
		if !id(room) || seen[room] {
			return req, false
		}
		seen[room] = true
	}
	req.Consent = domain.MCPConsentRequest{AgentID: s.AgentID, Principal: domain.MCPPrincipal{Issuer: s.Issuer, Subject: s.Subject, ClientID: s.ClientID, Resource: s.Resource}, RoomIDs: append([]string(nil), s.RoomIDs...), Scope: s.Scope, GrantExpiresAt: s.GrantExpiresAt.Truncate(time.Microsecond)}
	if s.PriorGrantID == "" && s.PriorEpoch == "" && s.PriorVersion == "" {
		return req, true
	}
	epoch, err := strconv.ParseInt(s.PriorEpoch, 10, 64)
	version, err2 := strconv.ParseInt(s.PriorVersion, 10, 64)
	if !id(s.PriorGrantID) || err != nil || err2 != nil || epoch <= 0 || epoch == 1<<63-1 || strconv.FormatInt(epoch, 10) != s.PriorEpoch || strconv.FormatInt(version, 10) != s.PriorVersion || (version != 1 && version != 2) {
		return req, false
	}
	req.Prior = domain.MCPConsentRenewal{PriorGrantID: s.PriorGrantID, PriorEpoch: epoch, PriorVersion: version}
	return req, true
}

func sameRequest(a, b domain.MCPReviewRequest) bool {
	return a.Prior == b.Prior && a.Consent.AgentID == b.Consent.AgentID && a.Consent.Principal == b.Consent.Principal && slices.Equal(a.Consent.RoomIDs, b.Consent.RoomIDs) && a.Consent.Scope == b.Consent.Scope && a.Consent.GrantExpiresAt.Equal(b.Consent.GrantExpiresAt)
}

type reviewResponse struct {
	ReviewID  string    `json:"review_id"`
	Snapshot  snapshot  `json:"snapshot"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Challenge string    `json:"challenge"`
}

func (h *Handler) prepare(ctx context.Context, w http.ResponseWriter, body []byte, token string) {
	var s snapshot
	if !decode(body, &s, "agent_id", "issuer", "subject", "client_id", "resource", "room_ids", "scope", "grant_expires_at", "prior_grant_id", "prior_epoch", "prior_version") {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	req, ok := s.request()
	if !ok {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	sent := req
	sent.Consent.RoomIDs = append([]string(nil), req.Consent.RoomIDs...)
	review, proof, err := h.backend.PrepareMCPReview(ctx, token, h.origin, sent)
	if err != nil {
		backendError(w, err)
		return
	}
	if review == nil || !id(review.ID) || !challenge(proof) || !sameRequest(req, review.Request) || review.CreatedAt.IsZero() || !review.ExpiresAt.After(review.CreatedAt) || review.ExpiresAt.Sub(review.CreatedAt) > 2*time.Minute || !review.ExpiresAt.After(time.Now()) || review.ExpiresAt.After(req.Consent.GrantExpiresAt) {
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	// Echo only the exact server-approved immutable snapshot, never an
	// arbitrary backend JSON projection or a credential.
	s.GrantExpiresAt = review.Request.Consent.GrantExpiresAt
	response.JSON(w, http.StatusOK, reviewResponse{ReviewID: review.ID, Snapshot: s, CreatedAt: review.CreatedAt, ExpiresAt: review.ExpiresAt, Challenge: proof})
}

type confirmRequest struct {
	ReviewID  string `json:"review_id"`
	Challenge string `json:"challenge"`
	Password  string `json:"password"`
}
type statusRequest struct {
	ReviewID string `json:"review_id"`
}
type statusResponse struct {
	State     string `json:"state"`
	PendingID string `json:"pending_id,omitempty"`
}

func writeStatus(w http.ResponseWriter, status *domain.MCPReviewStatus, requirePending bool) {
	if status == nil || (requirePending && status.State != "pending") {
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	switch status.State {
	case "pending":
		if !id(status.PendingID) {
			reject(w, http.StatusServiceUnavailable, "review_unavailable")
			return
		}
	case "ready", "claimed", "cancelled", "expired":
		if status.PendingID != "" {
			reject(w, http.StatusServiceUnavailable, "review_unavailable")
			return
		}
	default:
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	response.JSON(w, http.StatusOK, statusResponse{State: status.State, PendingID: status.PendingID})
}

func (h *Handler) confirm(ctx context.Context, w http.ResponseWriter, body []byte, token string) {
	var req confirmRequest
	if !decode(body, &req, "review_id", "challenge", "password") || !id(req.ReviewID) || !challenge(req.Challenge) || len(req.Password) == 0 || len(req.Password) > 128 {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	status, err := h.backend.ConfirmMCPReviewForOwner(ctx, token, req.Password, h.origin, req.ReviewID, req.Challenge)
	if err != nil {
		backendError(w, err)
		return
	}
	writeStatus(w, status, true)
}

func (h *Handler) status(ctx context.Context, w http.ResponseWriter, body []byte, token string, cancel bool) {
	var req statusRequest
	if !decode(body, &req, "review_id") || !id(req.ReviewID) {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if cancel {
		if err := h.backend.CancelMCPReview(ctx, token, h.origin, req.ReviewID); err != nil {
			backendError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	status, err := h.backend.MCPReviewStatus(ctx, token, h.origin, req.ReviewID)
	if err != nil {
		backendError(w, err)
		return
	}
	writeStatus(w, status, false)
}
