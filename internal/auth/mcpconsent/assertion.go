// Package mcpconsent verifies Auth-only evidence from a configured external
// authorization server. It is not owner authentication, consent redemption,
// OAuth access-token issuance, or a public endpoint.
package mcpconsent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const (
	assertionType            = "vault-mcp-consent+jwt"
	assertionAudience        = "urn:vault-chat:auth:mcp-consent:v1"
	assertionPurpose         = "vault-mcp-consent:v1"
	renewalAssertionType     = "vault-mcp-consent-renewal+jwt"
	renewalAssertionAudience = "urn:vault-chat:auth:mcp-consent-renewal:v1"
	renewalAssertionPurpose  = "vault-mcp-consent-renewal:v1"
	assertionScope           = "mcp:read"
	maxAssertionBytes        = 8 << 10
	maxAssertionHeader       = 512
	maxAssertionLifetime     = 5 * time.Minute
	maxAssertionKeys         = 8
)

var (
	// ErrAssertionDenied deliberately reveals no token or binding details.
	ErrAssertionDenied = errors.New("MCP consent assertion denied")
	// ErrAssertionUnavailable denotes missing explicitly configured AS trust.
	ErrAssertionUnavailable = errors.New("MCP consent assertion verifier unavailable")
	keyIDPattern            = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	replayIDPattern         = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// Config is an explicit trust snapshot for the AS's dedicated signed consent
// assertions. Ed25519 keys are distinct from Vault ordinary JWT keys and AS
// introspection client certificates. There is no key URL or network lookup.
type Config struct {
	Enabled             bool
	Issuer, ResourceURL string
	Keys                map[string]ed25519.PublicKey
}

// Expected is a trusted snapshot from Auth's password-confirmed pending consent DB record. The
// nonce digest is the persisted domain-separated digest, NOT caller supplied
// assertion metadata. A future atomic redemption must reload and lock the
// current matching record and verify owner step-up before creating a grant.
type Expected struct {
	Pending     domain.MCPPendingConsent
	NonceDigest [32]byte
}

// AssertionEvidence represents authenticated AS assertion evidence only. It
// does not prove a fresh human step-up, grant authority or one-use redemption.
// The raw assertion, nonce and replay identifier are never returned or stored.
type AssertionEvidence struct {
	pending                   domain.MCPPendingConsent
	nonceDigest, replayDigest [32]byte
	issuedAt, expiresAt       time.Time
}

// Pending returns a defensive copy of the exact bound pending intention.
func (e *AssertionEvidence) Pending() domain.MCPPendingConsent {
	result := e.pending
	result.RoomIDs = append([]string(nil), e.pending.RoomIDs...)
	return result
}

// NonceDigest is the expected persisted challenge digest, for future atomic
// comparison against the locked Auth consent record.
func (e *AssertionEvidence) NonceDigest() [32]byte { return e.nonceDigest }

// ReplayDigest hashes the exact issuer+jti with separate domain separation;
// future redemption must persist unique replay evidence in the same commit.
func (e *AssertionEvidence) ReplayDigest() [32]byte { return e.replayDigest }

// IssuedAt is the verified AS whole-second issue time.
func (e *AssertionEvidence) IssuedAt() time.Time { return e.issuedAt }

// ExpiresAt is the verified AS assertion expiry, bounded by pending expiry.
func (e *AssertionEvidence) ExpiresAt() time.Time { return e.expiresAt }

// Verifier validates one fixed signed-AS profile, not ordinary OAuth bearer
// access or refresh tokens. Only Auth should own this verifier configuration.
type Verifier struct {
	issuer, resource string
	keys             map[string]ed25519.PublicKey
}

// NewVerifier validates and copies a trusted AS key snapshot. Rotation is an
// explicit new snapshot with overlapping keys if desired, never token-directed
// network discovery or acceptance of an unknown key.
func NewVerifier(config Config) (*Verifier, error) {
	if !config.Enabled || !validHTTPS(config.Issuer, false) || !validHTTPS(config.ResourceURL, true) || len(config.Keys) < 1 || len(config.Keys) > maxAssertionKeys {
		return nil, ErrAssertionUnavailable
	}
	keys := make(map[string]ed25519.PublicKey, len(config.Keys))
	for kid, key := range config.Keys {
		if !keyIDPattern.MatchString(kid) || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
			return nil, ErrAssertionUnavailable
		}
		keys[kid] = append(ed25519.PublicKey(nil), key...)
	}
	return &Verifier{issuer: config.Issuer, resource: config.ResourceURL, keys: keys}, nil
}

type wireClaims struct {
	jwtv5.RegisteredClaims
	Purpose          string   `json:"purpose"`
	ClientID         string   `json:"client_id"`
	Resource         string   `json:"resource"`
	IntentID         string   `json:"intent_id"`
	ProposedGrantID  string   `json:"proposed_grant_id"`
	OwnerID          string   `json:"owner_id"`
	AgentID          string   `json:"agent_id"`
	RoomIDs          []string `json:"room_ids"`
	Scope            string   `json:"scope"`
	GrantExpiresAt   string   `json:"grant_expires_at"`
	NonceDigest      string   `json:"nonce_digest"`
	PriorGrantID     string   `json:"prior_grant_id"`
	PriorEpoch       int64    `json:"prior_epoch"`
	PriorVersion     int64    `json:"prior_version"`
	TransactionID    string   `json:"transaction_id"`
	PendingCreatedAt string   `json:"pending_created_at"`
	PendingExpiresAt string   `json:"pending_expires_at"`
}

// Verify uses the pinned JWT library for signature/authenticated claim
// verification and strict structural checks around its standard parser.
// Expected MUST have been derived by Auth from a current pending DB record;
// no caller-controlled projection of that record may be substituted. This
// method deliberately does not consume, create, link or renew anything.
func (v *Verifier) Verify(ctx context.Context, assertion string, expected Expected) (*AssertionEvidence, error) {
	return v.verify(ctx, assertion, expected, "")
}

func (v *Verifier) verify(ctx context.Context, assertion string, expected Expected, transactionID string) (*AssertionEvidence, error) {
	now := time.Now()
	if ctx.Err() != nil || !v.validExpected(expected, now) || len(assertion) == 0 || len(assertion) > maxAssertionBytes {
		return nil, ErrAssertionDenied
	}
	header, rest, ok := strings.Cut(assertion, ".")
	if !ok {
		return nil, ErrAssertionDenied
	}
	payload, signature, ok := strings.Cut(rest, ".")
	if !ok {
		return nil, ErrAssertionDenied
	}
	hRaw, ok := decodeSegment(header, maxAssertionHeader)
	if !ok {
		return nil, ErrAssertionDenied
	}
	pRaw, ok := decodeSegment(payload, maxAssertionBytes)
	if !ok {
		return nil, ErrAssertionDenied
	}
	sigRaw, ok := decodeSegment(signature, ed25519.SignatureSize)
	if !ok || len(sigRaw) != ed25519.SignatureSize {
		return nil, ErrAssertionDenied
	}
	// The expected DB snapshot selects the profile, never a token's type,
	// purpose, audience or unverified claim. Initial and renewal proofs are
	// not interchangeable even for the same owner/agent/rooms.
	profileType, audience, _ := selectedProfile(expected.Pending.Renewal, transactionID)
	/* Authentication header is exactly alg/kid/typ. Reject crit, jku, jwk,
	   x5u, embedded keys, b64 extensions and any duplicate member. */
	h, ok := exactObject(hRaw, []string{"alg", "kid", "typ"})
	if !ok {
		return nil, ErrAssertionDenied
	}
	alg, kid, typ := stringField(h["alg"]), stringField(h["kid"]), stringField(h["typ"])
	key, known := v.keys[kid]
	if alg != "EdDSA" || typ != profileType || !known {
		return nil, ErrAssertionDenied
	}
	required := []string{"iss", "sub", "aud", "iat", "exp", "jti", "purpose", "client_id", "resource", "intent_id", "proposed_grant_id", "owner_id", "agent_id", "room_ids", "scope", "grant_expires_at", "nonce_digest"}
	if expected.Pending.Renewal != (domain.MCPConsentRenewal{}) {
		required = append(required, "prior_grant_id", "prior_epoch", "prior_version")
	}
	if transactionID != "" {
		required = append(required, "transaction_id", "pending_created_at", "pending_expires_at")
	}
	fields, ok := exactObject(pRaw, required)
	if !ok {
		return nil, ErrAssertionDenied
	}
	issued, ok := wholeSecond(fields["iat"])
	if !ok {
		return nil, ErrAssertionDenied
	}
	expiry, ok := wholeSecond(fields["exp"])
	if !ok {
		return nil, ErrAssertionDenied
	}
	var claims wireClaims
	token, err := jwtv5.ParseWithClaims(assertion, &claims, func(t *jwtv5.Token) (any, error) {
		if t.Method != jwtv5.SigningMethodEdDSA || t.Header["alg"] != alg || t.Header["kid"] != kid || t.Header["typ"] != typ {
			return nil, ErrAssertionDenied
		}
		return key, nil
	}, jwtv5.WithValidMethods([]string{"EdDSA"}), jwtv5.WithIssuer(v.issuer), jwtv5.WithAudience(audience), jwtv5.WithExpirationRequired(), jwtv5.WithIssuedAt(), jwtv5.WithStrictDecoding(), jwtv5.WithTimeFunc(func() time.Time { return now }))
	if err != nil || token == nil || !token.Valid || ctx.Err() != nil || !v.validClaims(claims, expected, issued, expiry, time.Now(), transactionID) {
		return nil, ErrAssertionDenied
	}
	pending := expected.Pending
	pending.RoomIDs = append([]string(nil), pending.RoomIDs...)
	replay := sha256.Sum256([]byte("vault-chat:mcp-consent-assertion-replay:v1\x00" + v.issuer + "\x00" + claims.ID))
	return &AssertionEvidence{pending: pending, nonceDigest: expected.NonceDigest, replayDigest: replay, issuedAt: issued, expiresAt: expiry}, nil
}

func (v *Verifier) validExpected(e Expected, now time.Time) bool {
	p := e.Pending
	if !validRenewal(p) || e.NonceDigest == ([32]byte{}) || !canonicalID(p.ID) || !canonicalID(p.ProposedGrantID) || p.ID == p.ProposedGrantID || !canonicalID(p.OwnerID) || !canonicalID(p.AgentID) || p.OwnerID == p.AgentID ||
		p.Principal.Issuer != v.issuer || p.Principal.Resource != v.resource || !validIdentity(p.Principal.Subject) || !validIdentity(p.Principal.ClientID) || p.Scope != assertionScope ||
		p.CreatedAt.IsZero() || p.CreatedAt.After(now) || !p.ExpiresAt.After(now) || p.ExpiresAt.Sub(p.CreatedAt) > maxAssertionLifetime ||
		p.OwnerConfirmationMethod != domain.MCPCurrentPasswordConfirmation || p.OwnerPasswordVerifiedAt.IsZero() || !p.OwnerConfirmedAt.Equal(p.CreatedAt) ||
		p.OwnerPasswordVerifiedAt.After(p.OwnerConfirmedAt) || p.OwnerConfirmedAt.Sub(p.OwnerPasswordVerifiedAt) >= 30*time.Second ||
		!p.GrantExpiresAt.After(now) || p.GrantExpiresAt.Sub(p.CreatedAt) > 720*time.Hour || p.ExpiresAt.After(p.GrantExpiresAt) || len(p.RoomIDs) < 1 || len(p.RoomIDs) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(p.RoomIDs))
	for _, id := range p.RoomIDs {
		if !canonicalID(id) {
			return false
		}
		if _, ok := seen[id]; ok {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}

func (v *Verifier) validClaims(c wireClaims, e Expected, issued, expiry, now time.Time, transactionID string) bool {
	p := e.Pending
	_, audience, purpose := selectedProfile(p.Renewal, transactionID)
	if transactionID != "" && (c.TransactionID != transactionID || c.PendingCreatedAt != p.CreatedAt.UTC().Format(time.RFC3339Nano) || c.PendingExpiresAt != p.ExpiresAt.UTC().Format(time.RFC3339Nano)) {
		return false
	}
	if c.PriorGrantID != p.Renewal.PriorGrantID || c.PriorEpoch != p.Renewal.PriorEpoch || c.PriorVersion != p.Renewal.PriorVersion {
		return false
	}
	if !v.validExpected(e, now) || c.Issuer != v.issuer || c.Subject != p.Principal.Subject || len(c.Audience) != 1 || c.Audience[0] != audience || !replayIDPattern.MatchString(c.ID) ||
		c.Purpose != purpose || c.ClientID != p.Principal.ClientID || c.Resource != p.Principal.Resource || c.IntentID != p.ID || c.ProposedGrantID != p.ProposedGrantID ||
		c.OwnerID != p.OwnerID || c.AgentID != p.AgentID || c.Scope != p.Scope || c.IssuedAt == nil || c.ExpiresAt == nil || !c.IssuedAt.Equal(issued) || !c.ExpiresAt.Equal(expiry) ||
		issued.Before(p.CreatedAt) || issued.After(now) || !expiry.After(now) || !expiry.After(issued) || expiry.Sub(issued) > maxAssertionLifetime || expiry.After(p.ExpiresAt) ||
		c.GrantExpiresAt != p.GrantExpiresAt.UTC().Format(time.RFC3339Nano) || len(c.RoomIDs) != len(p.RoomIDs) {
		return false
	}
	// Equal order is intentional: AS attests exactly the owner-approved
	// persisted array, not a string-concatenated or ambiguous set representation.
	for i, id := range c.RoomIDs {
		if id != p.RoomIDs[i] {
			return false
		}
	}
	digest, ok := decodeSegment(c.NonceDigest, sha256.Size)
	return ok && len(digest) == sha256.Size && subtle.ConstantTimeCompare(digest, e.NonceDigest[:]) == 1
}

func proofProfile(renewal domain.MCPConsentRenewal) (typ, audience, purpose string) {
	if renewal == (domain.MCPConsentRenewal{}) {
		return assertionType, assertionAudience, assertionPurpose
	}
	return renewalAssertionType, renewalAssertionAudience, renewalAssertionPurpose
}

func validRenewal(p domain.MCPPendingConsent) bool {
	r := p.Renewal
	if r == (domain.MCPConsentRenewal{}) {
		return true
	}
	return canonicalID(r.PriorGrantID) && r.PriorGrantID != p.ProposedGrantID && r.PriorGrantID != p.ID &&
		r.PriorEpoch > 0 && r.PriorEpoch < 1<<63-1 && (r.PriorVersion == 1 || r.PriorVersion == 2)
}

func canonicalID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed != uuid.Nil && parsed.String() == value
}
func validIdentity(value string) bool {
	return value != "" && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool { return r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}
func validHTTPS(value string, resource bool) bool {
	u, err := url.Parse(value)
	if err != nil || len(value) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(value, "?#") || strings.Contains(u.Host, "*") || u.String() != value {
		return false
	}
	return !resource || (u.Path == "/mcp" && u.RawPath == "")
}

func decodeSegment(encoded string, limit int) ([]byte, bool) {
	if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(limit) {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return decoded, err == nil && len(decoded) <= limit && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

// exactObject is intentionally a small structural guard, not a signature
// implementation. The library still authenticates the original compact JWS.
func exactObject(raw []byte, required []string) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	allowed := make(map[string]struct{}, len(required))
	for _, name := range required {
		allowed[name] = struct{}{}
	}
	fields := make(map[string]json.RawMessage, len(required))
	dec := json.NewDecoder(bytes.NewReader(raw))
	opening, err := dec.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, ok = allowed[name]; !ok {
			return nil, false
		}
		delete(allowed, name)
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return nil, false
		}
		fields[name] = value
	}
	closing, err := dec.Token()
	if err != nil || closing != json.Delim('}') || len(allowed) != 0 {
		return nil, false
	}
	var extra json.RawMessage
	if err = dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return fields, true
}
func stringField(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
func wholeSecond(raw json.RawMessage) (time.Time, bool) {
	seconds, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || seconds <= 0 || seconds > 253402300799 || strconv.FormatInt(seconds, 10) != string(raw) {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}
