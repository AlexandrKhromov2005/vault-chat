package backchannel

import (
	"bytes"
	"context"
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

// StartPath is a distinct pre-consent AS transaction transport, never a proof
// submission, authorization endpoint or browser API.
const StartPath = "/internal/mcp/consent/start"
const maxStartBytes = 2048

// StartConfig binds one exact AS issuer/client certificate policy and resource.
// A trusted AS attests the external subject/client of its own pending OAuth
// request; Auth resolves the existing owner link, not an AS-provided owner ID.
type StartConfig struct {
	Trust    Config
	Resource string
}

type StartEnvelope struct {
	issuer, subject, client, resource string
	peerPin                           [32]byte
	verified                          bool
}

func (s StartEnvelope) Issuer() string   { return s.issuer }
func (s StartEnvelope) Subject() string  { return s.subject }
func (s StartEnvelope) ClientID() string { return s.client }
func (s StartEnvelope) Resource() string { return s.resource }
func (s StartEnvelope) Verified() bool   { return s.verified && s.peerPin != ([32]byte{}) }
func (StartEnvelope) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS start envelope]")
}
func (StartEnvelope) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

// StartResult is returned only to this authenticated AS transport. Only the
// handle digest may be persisted; the raw handle is never a browser token.
type StartResult struct {
	id, handle string
	expires    time.Time
}

func NewStartResult(issuer, id, handle string, expires time.Time) (*StartResult, error) {
	u, err := uuid.Parse(id)
	_, ok := DigestTransaction(issuer, handle)
	if err != nil || u == uuid.Nil || u.String() != id || !ok || !expires.After(time.Now()) || expires.After(time.Now().Add(5*time.Minute)) {
		return nil, ErrUnavailable
	}
	return &StartResult{id: id, handle: handle, expires: expires}, nil
}
func (StartResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[redacted MCP AS start result]")
}
func (StartResult) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

// Starter creates only a nonauthorizing, finite Auth-owned transaction.
// No review, pending consent, grant, ordinary credential or OAuth token.
type Starter interface {
	Start(context.Context, StartEnvelope) (*StartResult, error)
}
type StartHandler struct {
	trust    trust
	resource string
	starter  Starter
	slots    chan struct{}
}

func NewStartHandler(config StartConfig, starter Starter) (*StartHandler, error) {
	t, ok := newTrustForPath(config.Trust, StartPath)
	r, valid := canonicalHTTPS(config.Resource)
	if !ok || !valid || r.Path != "/mcp" || starter == nil {
		return nil, ErrUnavailable
	}
	return &StartHandler{trust: t, resource: config.Resource, starter: starter, slots: make(chan struct{}, maxInFlight)}, nil
}

func (h *StartHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != h.trust.host || r.URL == nil || r.URL.Path != StartPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.IsAbs() || r.URL.Opaque != "" || r.RequestURI != StartPath {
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
	if r.ContentLength > maxStartBytes {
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
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxStartBytes+1))
	defer clear(raw)
	if len(raw) > maxStartBytes {
		reject(w, 413, "backchannel_denied")
		return
	}
	if err != nil {
		reject(w, 400, "backchannel_denied")
		return
	}
	subject, client, resource, ok := exactStart(raw)
	if !ok || resource != h.resource {
		reject(w, 400, "backchannel_denied")
		return
	}
	result, err := h.starter.Start(ctx, StartEnvelope{issuer: h.trust.issuer, subject: subject, client: client, resource: resource, peerPin: pin, verified: true})
	if errors.Is(err, ErrDenied) {
		reject(w, 403, "backchannel_denied")
		return
	}
	if err != nil || ctx.Err() != nil || result == nil {
		reject(w, 503, "backchannel_unavailable")
		return
	}
	if _, err = NewStartResult(h.trust.issuer, result.id, result.handle, result.expires); err != nil {
		reject(w, 503, "backchannel_unavailable")
		return
	}
	// Explicit projection, never marshal the internal result or log its fields.
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		TransactionID string    `json:"transaction_id"`
		Handle        string    `json:"transaction_handle"`
		ExpiresAt     time.Time `json:"expires_at"`
	}{result.id, result.handle, result.expires})
}

func exactStart(raw []byte) (string, string, string, bool) {
	if !utf8.Valid(raw) {
		return "", "", "", false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return "", "", "", false
	}
	fields := make(map[string]string, 4)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return "", "", "", false
		}
		if _, exists := fields[name]; exists {
			return "", "", "", false
		}
		switch name {
		case "subject", "client_id", "resource", "scope":
		default:
			return "", "", "", false
		}
		var value string
		if err = d.Decode(&value); err != nil || value == "" {
			return "", "", "", false
		}
		fields[name] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(fields) != 4 {
		return "", "", "", false
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return "", "", "", false
	}
	validIdentity := func(v string) bool {
		if len(v) < 1 || len(v) > 256 {
			return false
		}
		for _, r := range v {
			if unicode.IsControl(r) || unicode.IsSpace(r) || r == unicode.ReplacementChar {
				return false
			}
		}
		return true
	}
	s, c, r := fields["subject"], fields["client_id"], fields["resource"]
	u, ok := canonicalHTTPS(r)
	return s, c, r, validIdentity(s) && validIdentity(c) && ok && u.Path == "/mcp" && fields["scope"] == "mcp:read"
}
