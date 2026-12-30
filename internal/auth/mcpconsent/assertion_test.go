package mcpconsent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/json"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const (
	testIssuer   = "https://issuer.example.test"
	testResource = "https://mcp.example.test/mcp"
	testIntent   = "11111111-1111-4111-8111-111111111111"
	testGrant    = "22222222-2222-4222-8222-222222222222"
	testOwner    = "33333333-3333-4333-8333-333333333333"
	testAgent    = "44444444-4444-4444-8444-444444444444"
	testRoom     = "55555555-5555-4555-8555-555555555555"
	testRoom2    = "66666666-6666-4666-8666-666666666666"
	testOther    = "77777777-7777-4777-8777-777777777777"
)

type assertionFixture struct {
	expected Expected
	config   Config
	key      ed25519.PrivateKey
	claims   jwtv5.MapClaims
}

func newAssertionFixture(t *testing.T) assertionFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	p := domain.MCPPendingConsent{ID: testIntent, ProposedGrantID: testGrant, OwnerID: testOwner, AgentID: testAgent, Principal: domain.MCPPrincipal{Issuer: testIssuer, Subject: "synthetic-subject", ClientID: "synthetic-client", Resource: testResource}, RoomIDs: []string{testRoom, testRoom2}, Scope: assertionScope, CreatedAt: now.Add(-time.Minute), OwnerConfirmedAt: now.Add(-time.Minute), OwnerPasswordVerifiedAt: now.Add(-time.Minute - time.Second), OwnerConfirmationMethod: domain.MCPCurrentPasswordConfirmation, ExpiresAt: now.Add(2 * time.Minute), GrantExpiresAt: now.Add(time.Hour + 123*time.Microsecond)}
	// Test-only digest mirrors a prior Auth consent challenge record; no raw
	// nonce is needed by the assertion verifier.
	digest := sha256.Sum256([]byte("synthetic-pending-consent-digest"))
	expected := Expected{Pending: p, NonceDigest: digest}
	claims := jwtv5.MapClaims{"iss": testIssuer, "sub": p.Principal.Subject, "aud": []string{assertionAudience}, "iat": now.Add(-time.Second).Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "synthetic-assertion-1",
		"purpose": assertionPurpose, "client_id": p.Principal.ClientID, "resource": p.Principal.Resource, "intent_id": p.ID, "proposed_grant_id": p.ProposedGrantID, "owner_id": p.OwnerID, "agent_id": p.AgentID, "room_ids": append([]string(nil), p.RoomIDs...), "scope": p.Scope,
		"grant_expires_at": p.GrantExpiresAt.UTC().Format(time.RFC3339Nano), "nonce_digest": base64.RawURLEncoding.EncodeToString(digest[:])}
	return assertionFixture{expected: expected, config: Config{Enabled: true, Issuer: testIssuer, ResourceURL: testResource, Keys: map[string]ed25519.PublicKey{"test-key": pub}}, key: key, claims: claims}
}

func (f assertionFixture) sign(t *testing.T, kid string, changeHeader func(map[string]any)) string {
	t.Helper()
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, f.claims)
	token.Header["typ"] = assertionType
	token.Header["kid"] = kid
	if changeHeader != nil {
		changeHeader(token.Header)
	}
	raw, err := token.SignedString(f.key)
	require.NoError(t, err)
	return raw
}

func TestConsentAssertionVerifiedExactBindingAndNoAuthority(t *testing.T) {
	f := newAssertionFixture(t)
	v, err := NewVerifier(f.config)
	require.NoError(t, err)
	raw := f.sign(t, "test-key", nil)
	evidence, err := v.Verify(t.Context(), raw, f.expected)
	require.NoError(t, err)
	require.Equal(t, f.expected.Pending, evidence.Pending())
	// Protect the opaque evidence contract structurally: encoding/json must
	// have no exported field or custom JSON/text marshaling path to expose.
	evidenceType := reflect.TypeOf(*evidence)
	for _, field := range reflect.VisibleFields(evidenceType) {
		require.False(t, field.IsExported(), field.Name)
	}
	for _, typ := range []reflect.Type{evidenceType, reflect.TypeOf(evidence)} {
		require.False(t, typ.Implements(reflect.TypeFor[json.Marshaler]()))
		require.False(t, typ.Implements(reflect.TypeFor[encoding.TextMarshaler]()))
	}
	require.Equal(t, f.expected.NonceDigest, evidence.NonceDigest())
	require.Equal(t, sha256.Sum256([]byte("vault-chat:mcp-consent-assertion-replay:v1\x00"+testIssuer+"\x00synthetic-assertion-1")), evidence.ReplayDigest())
	require.True(t, evidence.IssuedAt().Equal(time.Unix(f.claims["iat"].(int64), 0)))
	require.True(t, evidence.ExpiresAt().Equal(time.Unix(f.claims["exp"].(int64), 0)))
	// Evidence is immutable to callers and deliberately NOT a redemption. A
	// repeat verification yields the same replay digest for future one-use DB
	// enforcement; no verifier method creates/consumes any grant or session.
	copyOfPending := evidence.Pending()
	copyOfPending.RoomIDs[0] = testOther
	require.Equal(t, []string{testRoom, testRoom2}, evidence.Pending().RoomIDs)
	again, err := v.Verify(t.Context(), raw, f.expected)
	require.NoError(t, err)
	require.Equal(t, evidence.ReplayDigest(), again.ReplayDigest())
	f.expected.Pending.RoomIDs[0] = testOther
	_, err = v.Verify(t.Context(), raw, f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
}

func TestConsentAssertionRejectsEveryForeignOrStaleSignedClaim(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*assertionFixture)
	}{
		{"wrong issuer", func(f *assertionFixture) { f.claims["iss"] = "https://other.example.test" }},
		{"wrong subject", func(f *assertionFixture) { f.claims["sub"] = "other" }},
		{"wrong audience", func(f *assertionFixture) { f.claims["aud"] = "vault-chat-auth" }},
		{"extra audience", func(f *assertionFixture) { f.claims["aud"] = []string{assertionAudience, "other"} }},
		{"wrong purpose", func(f *assertionFixture) { f.claims["purpose"] = "access" }},
		{"wrong client", func(f *assertionFixture) { f.claims["client_id"] = "other" }},
		{"wrong resource", func(f *assertionFixture) { f.claims["resource"] = "https://other.example.test/mcp" }},
		{"wrong intent", func(f *assertionFixture) { f.claims["intent_id"] = testOther }},
		{"wrong proposed grant", func(f *assertionFixture) { f.claims["proposed_grant_id"] = testOther }},
		{"wrong owner", func(f *assertionFixture) { f.claims["owner_id"] = testOther }},
		{"wrong agent", func(f *assertionFixture) { f.claims["agent_id"] = testOther }},
		{"missing owner", func(f *assertionFixture) { delete(f.claims, "owner_id") }},
		{"other room", func(f *assertionFixture) { f.claims["room_ids"] = []string{testRoom, testOther} }},
		{"duplicate room", func(f *assertionFixture) { f.claims["room_ids"] = []string{testRoom, testRoom} }},
		{"reordered rooms", func(f *assertionFixture) { f.claims["room_ids"] = []string{testRoom2, testRoom} }},
		{"wildcard rooms", func(f *assertionFixture) { f.claims["room_ids"] = []string{"*"} }},
		{"wrong scope", func(f *assertionFixture) { f.claims["scope"] = "mcp:send" }},
		{"extra scope", func(f *assertionFixture) { f.claims["scope"] = "mcp:read mcp:send" }},
		{"wrong grant expiry", func(f *assertionFixture) {
			f.claims["grant_expires_at"] = f.expected.Pending.GrantExpiresAt.Add(time.Microsecond).UTC().Format(time.RFC3339Nano)
		}},
		{"wrong nonce", func(f *assertionFixture) {
			f.claims["nonce_digest"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		}},
		{"padded nonce", func(f *assertionFixture) { f.claims["nonce_digest"] = f.claims["nonce_digest"].(string) + "=" }},
		{"missing replay id", func(f *assertionFixture) { delete(f.claims, "jti") }},
		{"bad replay id", func(f *assertionFixture) { f.claims["jti"] = "a b" }},
		{"missing issue time", func(f *assertionFixture) { delete(f.claims, "iat") }},
		{"fractional iat", func(f *assertionFixture) { f.claims["iat"] = float64(f.claims["iat"].(int64)) + 0.25 }},
		{"future iat", func(f *assertionFixture) { f.claims["iat"] = time.Now().Add(time.Minute).Unix() }},
		{"pre-consent iat", func(f *assertionFixture) { f.claims["iat"] = f.expected.Pending.CreatedAt.Add(-time.Second).Unix() }},
		{"ambiguous same-second iat", func(f *assertionFixture) {
			f.expected.Pending.CreatedAt = time.Unix(f.claims["iat"].(int64), 0).Add(time.Microsecond)
			f.expected.Pending.OwnerConfirmedAt = f.expected.Pending.CreatedAt
			f.expected.Pending.OwnerPasswordVerifiedAt = f.expected.Pending.CreatedAt.Add(-time.Second)
		}},
		{"expired assertion", func(f *assertionFixture) { f.claims["exp"] = time.Now().Add(-time.Second).Unix() }},
		{"expires after pending", func(f *assertionFixture) { f.claims["exp"] = f.expected.Pending.ExpiresAt.Add(time.Second).Unix() }},
		{"too long assertion", func(f *assertionFixture) { f.claims["exp"] = time.Now().Add(6 * time.Minute).Unix() }},
		{"unrecognized claim", func(f *assertionFixture) { f.claims["ordinary_user_id"] = testOwner }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAssertionFixture(t)
			tc.change(&f)
			v, err := NewVerifier(f.config)
			require.NoError(t, err)
			got, err := v.Verify(t.Context(), f.sign(t, "test-key", nil), f.expected)
			require.ErrorIs(t, err, ErrAssertionDenied)
			require.Nil(t, got)
		})
	}
}

func TestConsentAssertionRejectsUnknownKeyWrongAlgorithmAndHeader(t *testing.T) {
	f := newAssertionFixture(t)
	v, err := NewVerifier(f.config)
	require.NoError(t, err)
	pub, foreignKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	foreign := f
	foreign.key = foreignKey
	for _, raw := range []string{
		f.sign(t, "unknown", nil),
		foreign.sign(t, "test-key", nil),
		f.sign(t, "test-key", func(h map[string]any) { h["typ"] = "JWT" }),
		f.sign(t, "test-key", func(h map[string]any) { h["jku"] = "https://attacker.example.test/key" }),
		f.sign(t, "test-key", func(h map[string]any) { h["jwk"] = map[string]string{"kty": "OKP"} }),
		f.sign(t, "test-key", func(h map[string]any) { h["crit"] = []string{"b64"}; h["b64"] = false }),
	} {
		got, err := v.Verify(t.Context(), raw, f.expected)
		require.ErrorIs(t, err, ErrAssertionDenied)
		require.Nil(t, got)
	}
	hs := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, f.claims)
	hs.Header["kid"] = "test-key"
	hs.Header["typ"] = assertionType
	raw, err := hs.SignedString([]byte(pub))
	require.NoError(t, err)
	got, err := v.Verify(t.Context(), raw, f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
	require.Nil(t, got)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ordinaryRSA := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, f.claims)
	ordinaryRSA.Header["kid"] = "test-key"
	ordinaryRSA.Header["typ"] = assertionType
	rsaRaw, err := ordinaryRSA.SignedString(rsaKey)
	require.NoError(t, err)
	got, err = v.Verify(t.Context(), rsaRaw, f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
	require.Nil(t, got)
	// Rotation snapshot can use overlapping dedicated keys, then remove old.
	rotatedConfig := f.config
	rotatedConfig.Keys = map[string]ed25519.PublicKey{"test-key": f.config.Keys["test-key"], "new-key": pub}
	rotated, err := NewVerifier(rotatedConfig)
	require.NoError(t, err)
	_, err = rotated.Verify(t.Context(), foreign.sign(t, "new-key", nil), f.expected)
	require.NoError(t, err)
	_, err = rotated.Verify(t.Context(), f.sign(t, "test-key", nil), f.expected)
	require.NoError(t, err)
	delete(rotatedConfig.Keys, "test-key")
	_, err = rotated.Verify(t.Context(), f.sign(t, "test-key", nil), f.expected)
	require.NoError(t, err, "snapshot must not alias config")
	retired, err := NewVerifier(rotatedConfig)
	require.NoError(t, err)
	_, err = retired.Verify(t.Context(), f.sign(t, "test-key", nil), f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
	_, err = retired.Verify(t.Context(), foreign.sign(t, "new-key", nil), f.expected)
	require.NoError(t, err)
}

func TestConsentAssertionRejectsDuplicateMembersAndMalformedCompactJWS(t *testing.T) {
	f := newAssertionFixture(t)
	v, err := NewVerifier(f.config)
	require.NoError(t, err)
	raw := f.sign(t, "test-key", nil)
	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	// Re-sign duplicate-field compact JWS using standard Ed25519 to prove
	// rejection cannot be attributed to an invalid signature.
	signRaw := func(h, p []byte) string {
		body := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		return body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, []byte(body)))
	}
	duplicateHeader := append(append([]byte(nil), header[:len(header)-1]...), []byte(`,"kid":"test-key"}`)...)
	duplicatePayload := append(append([]byte(nil), payload[:len(payload)-1]...), []byte(`,"owner_id":"`+testOwner+`"}`)...)
	escapedDuplicate := append(append([]byte(nil), payload[:len(payload)-1]...), []byte(`,"\u006fwner_id":"`+testOwner+`"}`)...)
	invalidUTF8 := append(append([]byte(nil), payload[:len(payload)-1]...), []byte{0x2c, 0x22, 0xff, 0x22, 0x3a, 0x22, 0x78, 0x22, 0x7d}...)
	// A valid signed token with trailing top-level JSON is also invalid.
	for _, bad := range []string{signRaw(duplicateHeader, payload), signRaw(header, duplicatePayload), signRaw(header, escapedDuplicate), signRaw(header, invalidUTF8), signRaw(header, append(payload, []byte("{}")...)),
		raw + ".", parts[0] + "=." + parts[1] + "." + parts[2], parts[0] + "." + parts[1] + "." + parts[2] + "=", strings.Repeat("x", maxAssertionBytes+1), ""} {
		got, err := v.Verify(t.Context(), bad, f.expected)
		require.ErrorIs(t, err, ErrAssertionDenied)
		require.Nil(t, got)
	}
}

func TestConsentAssertionConfigAndPendingFailClosed(t *testing.T) {
	f := newAssertionFixture(t)
	for _, config := range []Config{{}, {Enabled: true, Issuer: "http://issuer.example.test", ResourceURL: testResource, Keys: f.config.Keys},
		{Enabled: true, Issuer: testIssuer, ResourceURL: "https://mcp.example.test/other", Keys: f.config.Keys}, {Enabled: true, Issuer: testIssuer, ResourceURL: testResource},
		{Enabled: true, Issuer: testIssuer, ResourceURL: testResource, Keys: map[string]ed25519.PublicKey{"bad key": f.config.Keys["test-key"]}},
		{Enabled: true, Issuer: testIssuer, ResourceURL: testResource, Keys: map[string]ed25519.PublicKey{"k": make([]byte, ed25519.PublicKeySize)}}} {
		got, err := NewVerifier(config)
		require.ErrorIs(t, err, ErrAssertionUnavailable)
		require.Nil(t, got)
	}
	v, err := NewVerifier(f.config)
	require.NoError(t, err)
	raw := f.sign(t, "test-key", nil)
	for _, change := range []func(*Expected){
		func(e *Expected) { e.NonceDigest = [32]byte{} },
		func(e *Expected) { e.Pending.OwnerID = e.Pending.AgentID },
		func(e *Expected) { e.Pending.Principal.Issuer = "https://other.example.test" },
		func(e *Expected) { e.Pending.ExpiresAt = time.Now().Add(-time.Second) },
		func(e *Expected) { e.Pending.ExpiresAt = e.Pending.CreatedAt.Add(6 * time.Minute) },
		func(e *Expected) { e.Pending.GrantExpiresAt = time.Now().Add(-time.Second) },
		func(e *Expected) { e.Pending.OwnerConfirmationMethod = "" },
		func(e *Expected) { e.Pending.OwnerPasswordVerifiedAt = time.Time{} },
		func(e *Expected) { e.Pending.OwnerConfirmedAt = time.Time{} },
		func(e *Expected) {
			e.Pending.OwnerPasswordVerifiedAt = e.Pending.OwnerConfirmedAt.Add(-31 * time.Second)
		},
		func(e *Expected) { e.Pending.Scope = "mcp:send" },
		func(e *Expected) { e.Pending.RoomIDs = []string{testRoom, testRoom} },
	} {
		e := f.expected
		change(&e)
		got, err := v.Verify(t.Context(), raw, e)
		require.ErrorIs(t, err, ErrAssertionDenied)
		require.Nil(t, got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := v.Verify(ctx, raw, f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
	require.Nil(t, got)
	// A normal JWT has no purpose-specific header or complete exact claims.
	ordinary := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, jwtv5.MapClaims{"sub": testOwner, "iss": testIssuer, "exp": time.Now().Add(time.Minute).Unix()})
	ordinary.Header["kid"] = "test-key"
	ordinaryRaw, err := ordinary.SignedString(f.key)
	require.NoError(t, err)
	got, err = v.Verify(t.Context(), ordinaryRaw, f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
	require.Nil(t, got)
	// Compact assertion bytes and replay ID are never returned or included in errors.
	denied, err := v.Verify(t.Context(), raw, Expected{})
	require.Nil(t, denied)
	require.NotContains(t, err.Error(), raw)
}

func renewalAssertionFixture(t *testing.T) assertionFixture {
	t.Helper()
	f := newAssertionFixture(t)
	f.expected.Pending.Renewal = domain.MCPConsentRenewal{PriorGrantID: testOther, PriorEpoch: 1, PriorVersion: 2}
	f.claims["purpose"] = renewalAssertionPurpose
	f.claims["aud"] = []string{renewalAssertionAudience}
	f.claims["prior_grant_id"] = testOther
	f.claims["prior_epoch"] = int64(1)
	f.claims["prior_version"] = int64(2)
	return f
}

func (f assertionFixture) signRenewal(t *testing.T) string {
	t.Helper()
	return f.sign(t, "test-key", func(h map[string]any) { h["typ"] = renewalAssertionType })
}

func TestConsentAssertionRenewalExactPriorBinding(t *testing.T) {
	f := renewalAssertionFixture(t)
	v, err := NewVerifier(f.config)
	require.NoError(t, err)
	evidence, err := v.Verify(t.Context(), f.signRenewal(t), f.expected)
	require.NoError(t, err)
	require.Equal(t, f.expected.Pending, evidence.Pending())
	copyPending := evidence.Pending()
	copyPending.Renewal.PriorEpoch = 5
	require.EqualValues(t, 1, evidence.Pending().Renewal.PriorEpoch)
	// The same issuer/JTI remains one global replay domain across profiles.
	initial := f
	initialExpected := f.expected
	initialExpected.Pending.Renewal = domain.MCPConsentRenewal{}
	initial.claims = maps.Clone(f.claims)
	delete(initial.claims, "prior_grant_id")
	delete(initial.claims, "prior_epoch")
	delete(initial.claims, "prior_version")
	initial.claims["purpose"] = assertionPurpose
	initial.claims["aud"] = []string{assertionAudience}
	initial.key = f.key
	raw := initial.sign(t, "test-key", nil)
	initialEvidence, err := v.Verify(t.Context(), raw, initialExpected)
	require.NoError(t, err)
	require.Equal(t, evidence.ReplayDigest(), initialEvidence.ReplayDigest())
	_, err = v.Verify(t.Context(), raw, f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
	_, err = v.Verify(t.Context(), f.signRenewal(t), initialExpected)
	require.ErrorIs(t, err, ErrAssertionDenied)
}

func TestConsentAssertionRenewalRejectsPartialForeignAndWrongProfile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*assertionFixture)
	}{
		{"missing prior grant", func(f *assertionFixture) { delete(f.claims, "prior_grant_id") }},
		{"missing prior epoch", func(f *assertionFixture) { delete(f.claims, "prior_epoch") }},
		{"missing prior version", func(f *assertionFixture) { delete(f.claims, "prior_version") }},
		{"wrong prior grant", func(f *assertionFixture) { f.claims["prior_grant_id"] = testOwner }},
		{"wrong prior epoch", func(f *assertionFixture) { f.claims["prior_epoch"] = 2 }},
		{"wrong prior version", func(f *assertionFixture) { f.claims["prior_version"] = 1 }},
		{"fractional epoch", func(f *assertionFixture) { f.claims["prior_epoch"] = 1.5 }},
		{"string epoch", func(f *assertionFixture) { f.claims["prior_epoch"] = "1" }},
		{"null version", func(f *assertionFixture) { f.claims["prior_version"] = nil }},
		{"initial purpose", func(f *assertionFixture) { f.claims["purpose"] = assertionPurpose }},
		{"initial audience", func(f *assertionFixture) { f.claims["aud"] = []string{assertionAudience} }},
		{"foreign owner", func(f *assertionFixture) { f.claims["owner_id"] = testOther }},
		{"foreign agent", func(f *assertionFixture) { f.claims["agent_id"] = testOther }},
		{"foreign client", func(f *assertionFixture) { f.claims["client_id"] = "foreign" }},
		{"foreign resource", func(f *assertionFixture) { f.claims["resource"] = "https://foreign.example.test/mcp" }},
		{"foreign subject", func(f *assertionFixture) { f.claims["sub"] = "foreign" }},
		{"other rooms", func(f *assertionFixture) { f.claims["room_ids"] = []string{testOther} }},
		{"partial expected", func(f *assertionFixture) { f.expected.Pending.Renewal.PriorVersion = 0 }},
		{"prior equals new", func(f *assertionFixture) {
			f.expected.Pending.Renewal.PriorGrantID = testGrant
			f.claims["prior_grant_id"] = testGrant
		}},
		{"no next epoch", func(f *assertionFixture) {
			f.expected.Pending.Renewal.PriorEpoch = 1<<63 - 1
			f.claims["prior_epoch"] = int64(1<<63 - 1)
		}},
		{"unexpected member", func(f *assertionFixture) { f.claims["next_epoch"] = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := renewalAssertionFixture(t)
			tc.change(&f)
			v, err := NewVerifier(f.config)
			require.NoError(t, err)
			evidence, err := v.Verify(t.Context(), f.signRenewal(t), f.expected)
			require.ErrorIs(t, err, ErrAssertionDenied)
			require.Nil(t, evidence)
		})
	}
	f := renewalAssertionFixture(t)
	v, err := NewVerifier(f.config)
	require.NoError(t, err)
	_, err = v.Verify(t.Context(), f.sign(t, "test-key", nil), f.expected)
	require.ErrorIs(t, err, ErrAssertionDenied)
}
