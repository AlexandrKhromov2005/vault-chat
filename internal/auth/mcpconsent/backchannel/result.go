package backchannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// ResultPath is a distinct, read-only committed-result observation; no
// listener is registered, and ProofPath remains admission-only.
const ResultPath = "/internal/mcp/consent/result"
const maxResultBytes = 512

type ResultConfig struct {
	Trust    Config
	Resource string
}

// ResultEnvelope is concrete authenticated AS transport, not a credential
// or permission to write. Resource and issuer come only from configuration.
// The dedicated transport discards the raw handle before calling a reader.
type ResultEnvelope struct {
	issuer, resource     string
	peerPin, transaction [32]byte
	verified             bool
}

func (e ResultEnvelope) Issuer() string              { return e.issuer }
func (e ResultEnvelope) Resource() string            { return e.resource }
func (e ResultEnvelope) TransactionDigest() [32]byte { return e.transaction }
func (e ResultEnvelope) Verified() bool {
	return e.verified && e.issuer != "" && e.resource != "" && e.peerPin != ([32]byte{}) && e.transaction != ([32]byte{})
}
func (ResultEnvelope) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS result envelope]")
}
func (ResultEnvelope) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

// ResultPayload explicitly contains only the nine C11a database observation
// fields. A result is neither durable authorization nor a bearer credential;
// revocation and expiry must be independently checked at later use.
type ResultPayload struct {
	TransactionID  string    `json:"transaction_id"`
	GrantID        string    `json:"grant_id"`
	AgentID        string    `json:"agent_id"`
	GrantVersion   int64     `json:"grant_version"`
	Scope          string    `json:"scope"`
	GrantCreatedAt time.Time `json:"grant_created_at"`
	GrantExpiresAt time.Time `json:"grant_expires_at"`
	ObservedAt     time.Time `json:"observed_at"`
	ValidUntil     time.Time `json:"valid_until"`
}

func (ResultPayload) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS result payload]")
}
func (ResultPayload) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

// Result binds the observed payload to the exact authenticated request,
// including the handle digest, resource, issuer and verified peer pin.
type Result struct {
	envelope ResultEnvelope
	payload  ResultPayload
}

func (Result) Format(w fmt.State, _ rune)   { _, _ = io.WriteString(w, "[redacted MCP AS result]") }
func (Result) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

func NewResult(e ResultEnvelope, p ResultPayload) (*Result, error) {
	if !e.Verified() {
		return nil, ErrDenied
	}
	for _, id := range []string{p.TransactionID, p.GrantID, p.AgentID} {
		u, err := uuid.Parse(id)
		if err != nil || u == uuid.Nil || u.String() != id {
			return nil, ErrUnavailable
		}
	}
	// C11a PostgreSQL instants are exact to microseconds; never silently
	// normalize additional precision in a supposedly stored observation.
	for _, instant := range []time.Time{p.GrantCreatedAt, p.GrantExpiresAt, p.ObservedAt, p.ValidUntil} {
		if instant.Nanosecond()%1000 != 0 {
			return nil, ErrUnavailable
		}
	}
	now := time.Now()
	if p.GrantVersion != 1 || p.Scope != "mcp:read" || p.GrantCreatedAt.IsZero() || p.ObservedAt.IsZero() ||
		p.GrantCreatedAt.After(p.ObservedAt) || p.ObservedAt.After(now) || !p.ValidUntil.After(now) ||
		!p.ValidUntil.After(p.ObservedAt) || p.ValidUntil.After(p.ObservedAt.Add(10*time.Second)) || p.ValidUntil.After(p.GrantExpiresAt) {
		return nil, ErrUnavailable
	}
	// PostgreSQL/driver local offsets must not change the exact UTC wire instant.
	p.GrantCreatedAt, p.GrantExpiresAt, p.ObservedAt, p.ValidUntil = p.GrantCreatedAt.UTC(), p.GrantExpiresAt.UTC(), p.ObservedAt.UTC(), p.ValidUntil.UTC()
	return &Result{envelope: e, payload: p}, nil
}

// ResultReader is read-only. It may not redeem, create a grant or issue a code.
type ResultReader interface {
	ReadResult(context.Context, ResultEnvelope) (*Result, error)
}

type ResultHandler struct {
	trust    trust
	resource string
	reader   ResultReader
	slots    chan struct{}
}

func NewResultHandler(config ResultConfig, reader ResultReader) (*ResultHandler, error) {
	t, ok := newTrustForPath(config.Trust, ResultPath)
	r, valid := canonicalHTTPS(config.Resource)
	if !ok || !valid || r.Path != "/mcp" || reader == nil {
		return nil, ErrUnavailable
	}
	return &ResultHandler{trust: t, resource: config.Resource, reader: reader, slots: make(chan struct{}, maxInFlight)}, nil
}

func (h *ResultHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != h.trust.host || r.URL == nil || r.URL.Path != ResultPath || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
		r.URL.IsAbs() || r.URL.Opaque != "" || r.RequestURI != ResultPath {
		reject(w, http.StatusNotFound, "backchannel_denied")
		return
	}
	if r.Method != http.MethodPost {
		reject(w, http.StatusMethodNotAllowed, "backchannel_denied")
		return
	}
	if !safeHeaders(r.Header) {
		reject(w, http.StatusBadRequest, "backchannel_denied")
		return
	}
	if !jsonContentType(r.Header.Values("Content-Type")) {
		reject(w, http.StatusUnsupportedMediaType, "backchannel_denied")
		return
	}
	if r.ContentLength > maxResultBytes {
		reject(w, http.StatusRequestEntityTooLarge, "backchannel_denied")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
		return
	}
	pin, ok := h.trust.authenticate(r.TLS, time.Now())
	if !ok {
		reject(w, http.StatusUnauthorized, "backchannel_denied")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), admissionTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(deadline) != nil {
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
		return
	}
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	if r.Body == nil {
		reject(w, http.StatusBadRequest, "backchannel_denied")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxResultBytes+1))
	defer clear(raw)
	if len(raw) > maxResultBytes {
		reject(w, http.StatusRequestEntityTooLarge, "backchannel_denied")
		return
	}
	if err != nil {
		reject(w, http.StatusBadRequest, "backchannel_denied")
		return
	}
	// Reuse only the strict one-field JSON parser, never ContextPath's
	// transport, envelope or pending-context response.
	handle, ok := exactContextHandle(raw)
	if !ok {
		reject(w, http.StatusBadRequest, "backchannel_denied")
		return
	}
	digest, ok := DigestTransaction(h.trust.issuer, handle)
	if !ok {
		reject(w, http.StatusBadRequest, "backchannel_denied")
		return
	}
	if ctx.Err() != nil {
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
		return
	}
	envelope := ResultEnvelope{issuer: h.trust.issuer, resource: h.resource, peerPin: pin, transaction: digest, verified: true}
	result, err := h.reader.ReadResult(ctx, envelope)
	if errors.Is(err, ErrDenied) {
		reject(w, http.StatusForbidden, "backchannel_denied")
		return
	}
	if err != nil || ctx.Err() != nil || result == nil || result.envelope != envelope {
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
		return
	}
	validated, err := NewResult(envelope, result.payload)
	if err != nil || ctx.Err() != nil {
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
		return
	}
	// Explicit nine-field projection, never envelope, private proof or token.
	type resultWire ResultPayload
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resultWire(validated.payload))
}
