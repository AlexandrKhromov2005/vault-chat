package backchannel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// ContextPath is a distinct, read-only AS context probe. ProofPath remains an
// admission-only probe and no authorization or token endpoint is registered.
const ContextPath = "/internal/mcp/consent/context"
const maxContextBytes = 512

type ContextConfig struct {
	Trust    Config
	Resource string
}

type ContextEnvelope struct {
	issuer               string
	peerPin, transaction [32]byte
	verified             bool
}

func (e ContextEnvelope) Issuer() string              { return e.issuer }
func (e ContextEnvelope) TransactionDigest() [32]byte { return e.transaction }
func (e ContextEnvelope) Verified() bool {
	return e.verified && e.peerPin != ([32]byte{}) && e.transaction != ([32]byte{})
}
func (ContextEnvelope) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS context envelope]")
}
func (ContextEnvelope) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

// ContextPayload contains only the fields needed for an exactly bound signed
// AS proof. The digest is persisted challenge evidence, not the raw nonce.
// This type is never logged or serialized implicitly.
type ContextPayload struct {
	TransactionID    string    `json:"transaction_id"`
	IntentID         string    `json:"intent_id"`
	ProposedGrantID  string    `json:"proposed_grant_id"`
	OwnerID          string    `json:"owner_id"`
	AgentID          string    `json:"agent_id"`
	Issuer           string    `json:"issuer"`
	Subject          string    `json:"subject"`
	ClientID         string    `json:"client_id"`
	Resource         string    `json:"resource"`
	Scope            string    `json:"scope"`
	RoomIDs          []string  `json:"room_ids"`
	GrantExpiresAt   time.Time `json:"grant_expires_at"`
	PendingCreatedAt time.Time `json:"pending_created_at"`
	PendingExpiresAt time.Time `json:"pending_expires_at"`
	NonceDigest      string    `json:"nonce_digest"`
	PriorGrantID     string    `json:"prior_grant_id,omitempty"`
	PriorEpoch       int64     `json:"prior_epoch,omitempty"`
	PriorVersion     int64     `json:"prior_version,omitempty"`
}

func (ContextPayload) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS proof context]")
}
func (ContextPayload) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

type ContextResult struct{ payload ContextPayload }

func (ContextResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS context result]")
}
func (ContextResult) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

func NewContextResult(p ContextPayload) (*ContextResult, error) {
	canonicalID := func(s string) bool { u, err := uuid.Parse(s); return err == nil && u != uuid.Nil && u.String() == s }
	for _, id := range []string{p.TransactionID, p.IntentID, p.ProposedGrantID, p.OwnerID, p.AgentID} {
		if !canonicalID(id) {
			return nil, ErrUnavailable
		}
	}
	if p.OwnerID == p.AgentID || p.IntentID == p.ProposedGrantID || p.Scope != "mcp:read" || len(p.RoomIDs) < 1 || len(p.RoomIDs) > 32 {
		return nil, ErrUnavailable
	}
	seen := map[string]bool{}
	for _, id := range p.RoomIDs {
		if !canonicalID(id) || seen[id] {
			return nil, ErrUnavailable
		}
		seen[id] = true
	}
	for _, s := range []string{p.Subject, p.ClientID} {
		if len(s) < 1 || len(s) > 256 {
			return nil, ErrUnavailable
		}
		for _, r := range s {
			if unicode.IsControl(r) || unicode.IsSpace(r) || r == unicode.ReplacementChar {
				return nil, ErrUnavailable
			}
		}
	}
	if _, ok := canonicalHTTPS(p.Issuer); !ok {
		return nil, ErrUnavailable
	}
	resource, ok := canonicalHTTPS(p.Resource)
	if !ok || resource.Path != "/mcp" {
		return nil, ErrUnavailable
	}
	now := time.Now()
	if p.PendingCreatedAt.IsZero() || p.PendingCreatedAt.After(now) || !p.PendingExpiresAt.After(now) || p.PendingExpiresAt.After(p.PendingCreatedAt.Add(5*time.Minute)) || p.GrantExpiresAt.Before(p.PendingExpiresAt) {
		return nil, ErrUnavailable
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(p.NonceDigest)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != p.NonceDigest {
		return nil, ErrUnavailable
	}
	if p.PriorGrantID == "" {
		if p.PriorEpoch != 0 || p.PriorVersion != 0 {
			return nil, ErrUnavailable
		}
	} else if !canonicalID(p.PriorGrantID) || p.PriorEpoch < 1 || p.PriorEpoch >= 1<<63-1 || (p.PriorVersion != 1 && p.PriorVersion != 2) {
		return nil, ErrUnavailable
	}
	p.RoomIDs = append([]string(nil), p.RoomIDs...)
	return &ContextResult{payload: p}, nil
}

// ContextReader is read-only. No grant, redemption, token or state mutation.
type ContextReader interface {
	ReadContext(context.Context, ContextEnvelope) (*ContextResult, error)
}
type ContextHandler struct {
	trust    trust
	resource string
	reader   ContextReader
	slots    chan struct{}
}

func NewContextHandler(config ContextConfig, reader ContextReader) (*ContextHandler, error) {
	t, ok := newTrustForPath(config.Trust, ContextPath)
	r, valid := canonicalHTTPS(config.Resource)
	if !ok || !valid || r.Path != "/mcp" || reader == nil {
		return nil, ErrUnavailable
	}
	return &ContextHandler{trust: t, resource: config.Resource, reader: reader, slots: make(chan struct{}, maxInFlight)}, nil
}
func (h *ContextHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != h.trust.host || r.URL == nil || r.URL.Path != ContextPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.IsAbs() || r.URL.Opaque != "" || r.RequestURI != ContextPath {
		reject(w, 404, "backchannel_denied")
		return
	}
	if r.Method != http.MethodPost {
		reject(w, 405, "backchannel_denied")
		return
	}
	if !safeHeaders(r.Header) {
		reject(w, 400, "backchannel_denied")
		return
	}
	if !jsonContentType(r.Header.Values("Content-Type")) {
		reject(w, 415, "backchannel_denied")
		return
	}
	if r.ContentLength > maxContextBytes {
		reject(w, 413, "backchannel_denied")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		reject(w, 503, "backchannel_unavailable")
		return
	}
	pin, ok := h.trust.authenticate(r.TLS, time.Now())
	if !ok {
		reject(w, 401, "backchannel_denied")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), admissionTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(deadline) != nil {
		reject(w, 503, "backchannel_unavailable")
		return
	}
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	if r.Body == nil {
		reject(w, 400, "backchannel_denied")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxContextBytes+1))
	defer clear(raw)
	if len(raw) > maxContextBytes {
		reject(w, 413, "backchannel_denied")
		return
	}
	if err != nil {
		reject(w, 400, "backchannel_denied")
		return
	}
	handle, ok := exactContextHandle(raw)
	if !ok {
		reject(w, 400, "backchannel_denied")
		return
	}
	digest, ok := DigestTransaction(h.trust.issuer, handle)
	if !ok {
		reject(w, 400, "backchannel_denied")
		return
	}
	result, err := h.reader.ReadContext(ctx, ContextEnvelope{issuer: h.trust.issuer, peerPin: pin, transaction: digest, verified: true})
	if errors.Is(err, ErrDenied) {
		reject(w, 403, "backchannel_denied")
		return
	}
	if err != nil || ctx.Err() != nil || result == nil {
		reject(w, 503, "backchannel_unavailable")
		return
	}
	if _, err = NewContextResult(result.payload); err != nil || result.payload.Issuer != h.trust.issuer || result.payload.Resource != h.resource {
		reject(w, 503, "backchannel_unavailable")
		return
	}
	// Explicit wire projection of the validated minimal fields only.
	type contextWire ContextPayload
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(contextWire(result.payload))
}
func exactContextHandle(raw []byte) (string, bool) {
	if !utf8.Valid(raw) {
		return "", false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return "", false
	}
	key, err := d.Token()
	if err != nil || key != "transaction_handle" {
		return "", false
	}
	var handle string
	if err = d.Decode(&handle); err != nil || handle == "" {
		return "", false
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return "", false
	}
	_, err = d.Token()
	return handle, errors.Is(err, io.EOF)
}
