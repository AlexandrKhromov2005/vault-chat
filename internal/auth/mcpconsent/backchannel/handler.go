package backchannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxEnvelopeBytes  = 10 << 10
	maxAssertionBytes = 8 << 10
	maxHeaderBytes    = 16 << 10
	maxInFlight       = 8
	admissionTimeout  = 3 * time.Second
	transactionPrefix = "mcp-as1."
)

var (
	// ErrUnavailable signals absent trust or a failed nonauthorizing admission.
	ErrUnavailable = errors.New("MCP AS backchannel unavailable")
	// ErrDenied deliberately masks peer/transaction/context details.
	ErrDenied = errors.New("MCP AS backchannel denied")
)

// ProofEnvelope is an authenticated transport envelope, not signed assertion
// verification or authorization. It is never safe to treat it as a grant.
// The raw transaction handle is discarded; only its digest is retained.
// Assertion is visible only to the internal admission adapter; never log it.
type ProofEnvelope struct {
	issuer      string
	peerPin     [32]byte
	transaction [32]byte
	assertion   string
	verified    bool
}

// Issuer returns the configured AS identity, never an unverified claim.
func (p ProofEnvelope) Issuer() string { return p.issuer }

// PeerSPKI returns the verified active client key pin.
func (p ProofEnvelope) PeerSPKI() [32]byte { return p.peerPin }

// TransactionDigest returns the domain-separated digest used by the future
// exact AS transaction lookup. It is not a bearer token or owner identity.
func (p ProofEnvelope) TransactionDigest() [32]byte { return p.transaction }

// Assertion returns the unverified signed proof for the trusted Auth adapter.
// It must be verified against a current exact DB context before any mutation.
func (p ProofEnvelope) Assertion() string { return p.assertion }

// Verified indicates authenticated transport only, never signed consent authority.
func (p ProofEnvelope) Verified() bool {
	return p.verified && p.issuer != "" && p.peerPin != ([32]byte{}) && p.transaction != ([32]byte{}) && p.assertion != ""
}

// Format prevents accidental fmt/log formatting from disclosing the raw proof.
func (ProofEnvelope) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[redacted MCP AS proof envelope]")
}

// MarshalJSON rejects accidental serialization of this internal envelope.
func (ProofEnvelope) MarshalJSON() ([]byte, error) { return nil, ErrDenied }

// ContextAdmission is a NONAUTHORIZING check of exact transaction context.
// No production implementation is wired here. A future adapter must bind the
// handle to the same configured issuer, external principal/client/resource
// and owner-reviewed intent before independently verifying signed evidence.
// It must honor ctx and must not redeem, issue, write or expose a grant.
type ContextAdmission interface {
	Check(context.Context, ProofEnvelope) error
}

// Handler is a bounded transport/admission probe only. No listener or route
// registration is provided, and even successful admission returns 501, not
// a success-receipt or grant ID. A separate reviewed end-to-end activation
// requires real one-use owner review, shared password/AS quotas, exact
// transaction binding, safe status readback and verified atomic redemption.
type Handler struct {
	trust     trust
	admission ContextAdmission
	slots     chan struct{}
}

// NewHandler requires explicit enabled inbound AS trust and a nonauthorizing
// context admission adapter. No anonymous/default/redirect/key-discovery mode.
func NewHandler(config Config, admission ContextAdmission) (*Handler, error) {
	t, ok := newTrust(config)
	if !ok || admission == nil {
		return nil, ErrUnavailable
	}
	return &Handler{trust: t, admission: admission, slots: make(chan struct{}, maxInFlight)}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != h.trust.host || r.URL == nil || r.URL.Path != ProofPath || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
		r.URL.IsAbs() || r.URL.Opaque != "" || r.RequestURI != ProofPath {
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
	if r.ContentLength > maxEnvelopeBytes {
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
	// A future listener also needs bounded handshake/header/write timeouts.
	// Refuse a writer that cannot enforce this request's bounded body read.
	deadline, _ := ctx.Deadline()
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil {
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
		return
	}
	if r.Body == nil {
		reject(w, http.StatusBadRequest, "backchannel_denied")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxEnvelopeBytes+1))
	if len(raw) > maxEnvelopeBytes {
		reject(w, http.StatusRequestEntityTooLarge, "backchannel_denied")
		return
	}
	if err != nil {
		if ctx.Err() != nil {
			reject(w, http.StatusRequestTimeout, "backchannel_denied")
		} else {
			reject(w, http.StatusBadRequest, "backchannel_denied")
		}
		return
	}
	handle, assertion, ok := exactEnvelope(raw)
	if !ok || !canonicalAssertion(assertion) {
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
	err = h.admission.Check(ctx, ProofEnvelope{issuer: h.trust.issuer, peerPin: pin, transaction: digest, assertion: assertion, verified: true})
	switch {
	case ctx.Err() != nil:
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
	case errors.Is(err, ErrDenied):
		reject(w, http.StatusForbidden, "backchannel_denied")
	case err != nil:
		reject(w, http.StatusServiceUnavailable, "backchannel_unavailable")
	default:
		// Admission only, no signed assertion authorization or grant. A
		// real AS must never treat this reserved probe as committed consent.
		reject(w, http.StatusNotImplemented, "backchannel_not_activated")
	}
}

func reject(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"`+code+`"}`)
}

func safeHeaders(headers http.Header) bool {
	if len(headers) > 32 {
		return false
	}
	total, count := 0, 0
	for name, values := range headers {
		lower := strings.ToLower(name)
		switch lower {
		case "authorization", "proxy-authorization", "cookie", "origin", "referer", "forwarded",
			"x-client-cert", "x-ssl-client-cert", "x-real-ip", "content-encoding":
			return false
		}
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "sec-fetch-") {
			return false
		}
		total += len(name)
		for _, value := range values {
			total += len(value)
			count++
		}
		if total > maxHeaderBytes || count > 32 {
			return false
		}
	}
	return true
}

func jsonContentType(values []string) bool {
	if len(values) != 1 {
		return false
	}
	kind, params, err := mime.ParseMediaType(values[0])
	return err == nil && kind == "application/json" && (len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))
}

// DigestTransaction shares only the deterministic domain-separated lookup
// encoding with the future bounded transaction store. It does not create or
// validate existence/ownership of a transaction. The handle is random 256-bit
// canonical base64url, not a Vault session or external bearer.
func DigestTransaction(issuer, handle string) ([32]byte, bool) {
	var zero [32]byte
	if _, ok := canonicalHTTPS(issuer); !ok || !strings.HasPrefix(handle, transactionPrefix) {
		return zero, false
	}
	secret, ok := decodeCanonical(strings.TrimPrefix(handle, transactionPrefix), 32)
	if !ok || len(secret) != 32 || bytes.Equal(secret, make([]byte, 32)) {
		return zero, false
	}
	return sha256.Sum256(append([]byte("vault-chat:mcp-as-transaction:v1\x00"+issuer+"\x00"), secret...)), true
}

func exactEnvelope(raw []byte) (handle, assertion string, ok bool) {
	if !utf8.Valid(raw) {
		return "", "", false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return "", "", false
	}
	seen := map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		name, isString := token.(string)
		if err != nil || !isString || seen[name] {
			return "", "", false
		}
		seen[name] = true
		var field string
		if err = dec.Decode(&field); err != nil || field == "" {
			return "", "", false
		}
		switch name {
		case "transaction_handle":
			handle = field
		case "assertion":
			assertion = field
		default:
			return "", "", false
		}
	}
	last, err := dec.Token()
	if err != nil || last != json.Delim('}') || handle == "" || assertion == "" {
		return "", "", false
	}
	var extra json.RawMessage
	if err = dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", "", false
	}
	return handle, assertion, true
}

// This is structural bounding only. The existing pinned AS verifier must
// independently verify the EdDSA signature/claims against exact DB context.
func canonicalAssertion(assertion string) bool {
	if len(assertion) == 0 || len(assertion) > maxAssertionBytes {
		return false
	}
	header, rest, ok := strings.Cut(assertion, ".")
	if !ok {
		return false
	}
	payload, signature, ok := strings.Cut(rest, ".")
	if !ok {
		return false
	}
	if _, ok = decodeCanonical(header, 512); !ok {
		return false
	}
	if _, ok = decodeCanonical(payload, maxAssertionBytes); !ok {
		return false
	}
	sig, ok := decodeCanonical(signature, 64)
	return ok && len(sig) == 64
}

func decodeCanonical(value string, limit int) ([]byte, bool) {
	if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(limit) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return raw, err == nil && len(raw) <= limit && base64.RawURLEncoding.EncodeToString(raw) == value
}
