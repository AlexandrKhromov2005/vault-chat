package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

type syntheticConsentAS struct {
	private  ed25519.PrivateKey
	verifier *mcpconsent.Verifier
}

func newSyntheticConsentAS(t *testing.T) syntheticConsentAS {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	verifier, err := mcpconsent.NewVerifier(mcpconsent.Config{Enabled: true, Issuer: mcpTestIssuer, ResourceURL: mcpTestResource, Keys: map[string]ed25519.PublicKey{"synthetic-key": public}})
	require.NoError(t, err)
	return syntheticConsentAS{private: private, verifier: verifier}
}
func (a syntheticConsentAS) sign(t *testing.T, i *domain.MCPPendingConsent, nonce, jti string, lifetime time.Duration, change func(jwtv5.MapClaims)) string {
	t.Helper()
	if delay := time.Until(i.CreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	now := time.Now().Truncate(time.Second)
	expiry := now.Add(lifetime)
	if expiry.After(i.ExpiresAt) {
		expiry = i.ExpiresAt.Truncate(time.Second)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(nonce, "mcp-consent1."))
	require.NoError(t, err)
	require.Len(t, raw, 32)
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), raw...))
	claims := jwtv5.MapClaims{"iss": i.Principal.Issuer, "sub": i.Principal.Subject, "aud": []string{"urn:vault-chat:auth:mcp-consent:v1"}, "iat": now.Unix(), "exp": expiry.Unix(), "jti": jti,
		"purpose": "vault-mcp-consent:v1", "client_id": i.Principal.ClientID, "resource": i.Principal.Resource, "intent_id": i.ID, "proposed_grant_id": i.ProposedGrantID,
		"owner_id": i.OwnerID, "agent_id": i.AgentID, "room_ids": i.RoomIDs, "scope": i.Scope, "grant_expires_at": i.GrantExpiresAt.UTC().Format(time.RFC3339Nano), "nonce_digest": base64.RawURLEncoding.EncodeToString(digest[:])}
	typ := "vault-mcp-consent+jwt"
	if i.Renewal != (domain.MCPConsentRenewal{}) {
		typ = "vault-mcp-consent-renewal+jwt"
		claims["aud"] = []string{"urn:vault-chat:auth:mcp-consent-renewal:v1"}
		claims["purpose"] = "vault-mcp-consent-renewal:v1"
		claims["prior_grant_id"] = i.Renewal.PriorGrantID
		claims["prior_epoch"] = i.Renewal.PriorEpoch
		claims["prior_version"] = i.Renewal.PriorVersion
	}
	if change != nil {
		change(claims)
	}
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, claims)
	token.Header["typ"] = typ
	token.Header["kid"] = "synthetic-key"
	signed, err := token.SignedString(a.private)
	require.NoError(t, err)
	return signed
}
func replayDigestForTest(jti string) [32]byte {
	return sha256.Sum256([]byte("vault-chat:mcp-consent-assertion-replay:v1\x00" + mcpTestIssuer + "\x00" + jti))
}

func newConsentRedeemer(t *testing.T, pool *pgxpool.Pool, a syntheticConsentAS) *repository.MCPConsentRedeemer {
	t.Helper()
	r, err := repository.NewMCPConsentRedeemer(pool, a.verifier)
	require.NoError(t, err)
	return r
}
func requireNoRedemption(t *testing.T, pool *pgxpool.Pool, i *domain.MCPPendingConsent, jti string) {
	t.Helper()
	var grants, replays, agentSessions, capabilities int
	var redeemed bool
	digest := replayDigestForTest(jti)
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1`, i.AgentID).Scan(&grants))
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM mcp_consent_assertion_replays WHERE digest=$1`, digest[:]).Scan(&replays))
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT redeemed_at IS NOT NULL FROM mcp_pending_consents WHERE id=$1`, i.ID).Scan(&redeemed))
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM sessions WHERE user_id=$1`, i.AgentID).Scan(&agentSessions))
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1`, i.AgentID).Scan(&capabilities))
	require.Zero(t, grants)
	require.Zero(t, replays)
	require.False(t, redeemed)
	require.Zero(t, agentSessions)
	require.Zero(t, capabilities)
}

// Actual current password service + real signed synthetic Vault access token,
// then independently signed synthetic AS assertion and actual Auth PG runtime
// repository. No production issuer, credentials, device or public endpoint.
func TestMCPConsentRedemptionActualPasswordAndExactGrant(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	password := "synthetic-current-password1"
	hash, err := hasher.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE users SET password_hash=$2 WHERE id=$1`, f.owner.owner, hash)
	require.NoError(t, err)
	owner, err := repository.NewUserRepository(pool).GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	pending := repository.NewMCPConsentRepository(runtime)
	svc, err := service.NewService(repository.NewUserRepository(runtime), repository.NewSessionRepository(runtime), hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPConsentStore(pending))
	require.NoError(t, err)
	i, nonce, err := svc.ConfirmMCPConsent(ctx, access, password, f.request)
	require.NoError(t, err)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, runtime, a)
	jti := uuid.NewString()
	assertion := a.sign(t, i, nonce, jti, time.Minute, nil)
	requireNoRedemption(t, pool, i, jti)
	g, err := r.Redeem(ctx, i.ID, assertion)
	require.NoError(t, err)
	require.Equal(t, i.ProposedGrantID, g.ID)
	require.Equal(t, i.OwnerID, g.OwnerID)
	require.Equal(t, i.AgentID, g.AgentID)
	require.Equal(t, i.Principal, g.Principal)
	require.Equal(t, i.RoomIDs, g.RoomIDs)
	require.Equal(t, i.Scope, g.Scope)
	require.True(t, i.GrantExpiresAt.Equal(g.ExpiresAt))
	require.EqualValues(t, 1, g.Version)
	resolved, err := repository.NewMCPGrantRepository(runtime).ResolveCurrent(ctx, i.Principal, g.ID, i.Scope)
	require.NoError(t, err)
	require.Equal(t, g, resolved)
	digest := replayDigestForTest(jti)
	var redeemed time.Time
	var stored []byte
	var intentID, grantID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT i.redeemed_at,i.assertion_replay_digest,r.intent_id::text,r.proposed_grant_id::text FROM mcp_pending_consents i JOIN mcp_consent_assertion_replays r ON r.digest=i.assertion_replay_digest WHERE i.id=$1`, i.ID).Scan(&redeemed, &stored, &intentID, &grantID))
	require.Equal(t, digest[:], stored)
	require.Equal(t, i.ID, intentID)
	require.Equal(t, g.ID, grantID)
	require.True(t, redeemed.Equal(g.CreatedAt))
	again, err := r.Redeem(ctx, i.ID, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, again)
	pendingAgain, err := pending.InspectPending(ctx, i.OwnerID, f.session, i.ID, nonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, pendingAgain)
	require.ErrorIs(t, pending.Cancel(ctx, i.OwnerID, f.session, i.ID), repository.ErrMCPConsentDenied)
	// Replay tombstone survives real owner cascade and cannot be changed by runtime.
	for _, q := range []string{`DELETE FROM mcp_consent_assertion_replays WHERE digest=$1`, `UPDATE mcp_consent_assertion_replays SET redeemed_at=clock_timestamp() WHERE digest=$1`, `UPDATE mcp_pending_consents SET redeemed_at=NULL WHERE assertion_replay_digest=$1`} {
		_, err = runtime.Exec(ctx, q, digest[:])
		expectMCPConstraint(t, err)
	}
	_, err = runtime.Exec(ctx, `TRUNCATE mcp_consent_assertion_replays`)
	require.Error(t, err)
	down, err := migrations.AuthFS.ReadFile("auth/0018_mcp_consent_redemption.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	expectMCPConstraint(t, err)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, i.AgentID).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1`, i.AgentID).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, i.OwnerID).Scan(&count))
	require.Equal(t, 1, count)
	renewalAttempt, renewalNonce, err := pending.BeginConfirmed(ctx, f.confirmation(), f.request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, renewalAttempt)
	require.Empty(t, renewalNonce)
	_, err = pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, i.OwnerID)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_consent_assertion_replays WHERE digest=$1`, digest[:]).Scan(&count))
	require.Equal(t, 1, count)
}

func TestMCPConsentRedemptionConcurrentReplayAndIssuerJTIUniqueness(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	pending := repository.NewMCPConsentRepository(pool)
	f := seedPendingConsent(t, pool)
	i, nonce := beginPendingConsent(t, pending, f)
	jti := uuid.NewString()
	signed := a.sign(t, i, nonce, jti, time.Minute, nil)
	type result struct {
		grant *domain.MCPGrant
		err   error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() { g, err := r.Redeem(ctx, i.ID, signed); results <- result{g, err} }()
	}
	success, denied := 0, 0
	for range 2 {
		select {
		case got := <-results:
			if got.err == nil {
				success++
				require.Equal(t, i.ProposedGrantID, got.grant.ID)
			} else {
				denied++
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
				require.Nil(t, got.grant)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("redemption did not finish")
		}
	}
	require.Equal(t, 1, success)
	require.Equal(t, 1, denied)
	// Same issuer+jti cannot be reused for a different perfectly signed intent,
	// even after deleting the original owner/agent grant chain.
	_, err := pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, i.OwnerID)
	require.NoError(t, err)
	other := seedPendingConsent(t, pool)
	second, secondNonce := beginPendingConsent(t, pending, other)
	g, err := r.Redeem(ctx, second.ID, a.sign(t, second, secondNonce, jti, time.Minute, nil))
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, g)
	var grants, replays int
	var redeemed bool
	digest := replayDigestForTest(jti)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1`, second.AgentID).Scan(&grants))
	require.Zero(t, grants)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_consent_assertion_replays WHERE digest=$1`, digest[:]).Scan(&replays))
	require.Equal(t, 1, replays)
	require.NoError(t, pool.QueryRow(ctx, `SELECT redeemed_at IS NOT NULL FROM mcp_pending_consents WHERE id=$1`, second.ID).Scan(&redeemed))
	require.False(t, redeemed)
	// A newly signed assertion with a fresh JTI can redeem the still-pending
	// second intention; failed duplicate assertion did not consume it.
	g, err = r.Redeem(ctx, second.ID, a.sign(t, second, secondNonce, uuid.NewString(), time.Minute, nil))
	require.NoError(t, err)
	require.Equal(t, second.ProposedGrantID, g.ID)
	// Distinct owners use independent advisory locks: the global issuer+jti
	// database uniqueness must still serialize two concurrently valid proofs.
	third, thirdNonce := beginPendingConsent(t, pending, seedPendingConsent(t, pool))
	fourth, fourthNonce := beginPendingConsent(t, pending, seedPendingConsent(t, pool))
	sharedJTI := uuid.NewString()
	thirdSigned := a.sign(t, third, thirdNonce, sharedJTI, time.Minute, nil)
	fourthSigned := a.sign(t, fourth, fourthNonce, sharedJTI, time.Minute, nil)
	go func() { g, err := r.Redeem(ctx, third.ID, thirdSigned); results <- result{g, err} }()
	go func() { g, err := r.Redeem(ctx, fourth.ID, fourthSigned); results <- result{g, err} }()
	success, denied = 0, 0
	for range 2 {
		select {
		case got := <-results:
			if got.err == nil {
				success++
			} else {
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
				denied++
			}
		case <-time.After(10 * time.Second):
			t.Fatal("cross-owner redemption did not finish")
		}
	}
	require.Equal(t, 1, success)
	require.Equal(t, 1, denied)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE id IN ($1,$2)`, third.ProposedGrantID, fourth.ProposedGrantID).Scan(&grants))
	require.Equal(t, 1, grants)
	sharedDigest := replayDigestForTest(sharedJTI)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_consent_assertion_replays WHERE digest=$1`, sharedDigest[:]).Scan(&replays))
	require.Equal(t, 1, replays)

}

func TestMCPConsentRedemptionRollsBackReplayOnGrantConflict(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	pending := repository.NewMCPConsentRepository(pool)
	f := seedPendingConsent(t, pool)
	i, nonce := beginPendingConsent(t, pending, f)
	// Force the insert AFTER replay-digest insertion to fail on existing grant
	// primary key while the expected agent still has no grant. This synthetic
	// conflicting trusted grant is never exposed to the target owner's intent.
	foreign := seedMCPGrant(t, pool)
	foreign.request.ID = i.ProposedGrantID
	_, err := repository.NewMCPGrantRepository(pool).Create(ctx, foreign.owner, foreign.request)
	require.NoError(t, err)
	jti := uuid.NewString()
	signed := a.sign(t, i, nonce, jti, time.Minute, nil)
	digest := replayDigestForTest(jti)
	direct, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = direct.Rollback(ctx) }()
	var foreignCreated time.Time
	require.NoError(t, direct.QueryRow(ctx, `SELECT created_at FROM mcp_grants WHERE id=$1`, i.ProposedGrantID).Scan(&foreignCreated))
	_, err = direct.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at) VALUES($1,$2,$3,$4,$5)`, digest[:], i.ID, i.ProposedGrantID, foreignCreated, foreignCreated.Add(time.Minute))
	require.NoError(t, err)
	_, err = direct.Exec(ctx, `UPDATE mcp_pending_consents SET redeemed_at=$2,assertion_replay_digest=$3 WHERE id=$1`, i.ID, foreignCreated, digest[:])
	expectMCPConstraint(t, err)
	require.NoError(t, direct.Rollback(ctx))
	g, err := r.Redeem(ctx, i.ID, signed)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, g)
	requireNoRedemption(t, pool, i, jti)
	// Genuine foreign owner deletion removes the live conflict, but the
	// permanently assigned epoch ID can never be reused by our agent.
	_, err = pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, foreign.owner)
	require.NoError(t, err)
	g, err = r.Redeem(ctx, i.ID, signed)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, g)
	requireNoRedemption(t, pool, i, jti)
	var matchesForeign bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT agent_user_id=$2::uuid AND owner_user_id=$3::uuid AND epoch=1 FROM mcp_grant_epochs WHERE grant_id=$1::uuid`, i.ProposedGrantID, foreign.agent, foreign.owner).Scan(&matchesForeign))
	require.True(t, matchesForeign)
	// Cancel the now-unusable intent. Fresh owner confirmation and AS signing
	// bind a NEW grant ID and nonce, but deliberately reuse the test JTI:
	// successful redemption proves the failed transaction did not consume it.
	require.NoError(t, pending.Cancel(ctx, i.OwnerID, f.session, i.ID))
	next, nextNonce := beginPendingConsent(t, pending, f)
	require.NotEqual(t, i.ProposedGrantID, next.ProposedGrantID)
	g, err = r.Redeem(ctx, next.ID, a.sign(t, next, nextNonce, jti, time.Minute, nil))
	require.NoError(t, err)
	require.Equal(t, next.ProposedGrantID, g.ID)
}

func TestMCPConsentRedemptionRejectsForeignAssertionBeforeMint(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	f := seedPendingConsent(t, pool)
	i, nonce := beginPendingConsent(t, repository.NewMCPConsentRepository(pool), f)
	for _, tc := range []struct {
		name   string
		change func(jwtv5.MapClaims)
	}{
		{"wrong owner", func(c jwtv5.MapClaims) { c["owner_id"] = uuid.NewString() }},
		{"wrong agent", func(c jwtv5.MapClaims) { c["agent_id"] = uuid.NewString() }},
		{"foreign principal", func(c jwtv5.MapClaims) { c["sub"] = "other" }},
		{"foreign client", func(c jwtv5.MapClaims) { c["client_id"] = "other" }},
		{"wrong rooms", func(c jwtv5.MapClaims) { c["room_ids"] = []string{uuid.NewString()} }},
		{"wrong scope", func(c jwtv5.MapClaims) { c["scope"] = "mcp:send" }},
		{"wrong nonce", func(c jwtv5.MapClaims) { c["nonce_digest"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jti := uuid.NewString()
			g, err := r.Redeem(ctx, i.ID, a.sign(t, i, nonce, jti, time.Minute, tc.change))
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			require.Nil(t, g)
			requireNoRedemption(t, pool, i, jti)
		})
	}
	// Database transition itself also refuses an arbitrary consumed marker.
	jti := uuid.NewString()
	digest := replayDigestForTest(jti)
	_, err := pool.Exec(ctx, `UPDATE mcp_pending_consents SET redeemed_at=clock_timestamp(), assertion_replay_digest=$2 WHERE id=$1`, i.ID, digest[:])
	expectMCPConstraint(t, err)
	requireNoRedemption(t, pool, i, jti)
}

func seedConsentDevice(t *testing.T, pool *pgxpool.Pool, ownerID, family string) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	id := uuid.NewString()
	_, err = pool.Exec(t.Context(), `INSERT INTO devices(user_id,device_id,algorithm,public_key,enrolled_session_id) VALUES($1,$2,'ed25519',$3,$4)`, ownerID, id, []byte(public), family)
	require.NoError(t, err)
	return id
}

func TestMCPConsentRedemptionRechecksRevocationAndCredentialState(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	pending := repository.NewMCPConsentRepository(pool)
	sessions := repository.NewSessionRepository(pool)
	for _, tc := range []struct {
		name   string
		change func(*testing.T, pendingConsentFixture, *domain.MCPPendingConsent)
	}{
		{"logout", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			require.NoError(t, sessions.RevokeFamily(ctx, f.owner.owner, f.session))
		}},
		{"owner credential", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			_, err := pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, f.owner.owner)
			require.NoError(t, err)
		}},
		{"agent credential", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			_, err := pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, f.owner.agent)
			require.NoError(t, err)
		}},
		{"owner verification", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			_, err := pool.Exec(ctx, `UPDATE users SET email_verified_at=NULL WHERE id=$1`, f.owner.owner)
			require.NoError(t, err)
		}},
		{"link revoked", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			_, err := pool.Exec(ctx, `UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.link)
			require.NoError(t, err)
		}},
		{"ownership revoked", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			_, err := pool.Exec(ctx, `UPDATE mcp_agent_accounts SET revoked_at=clock_timestamp() WHERE agent_user_id=$1`, f.owner.agent)
			require.NoError(t, err)
		}},
		{"owner cancels", func(t *testing.T, f pendingConsentFixture, i *domain.MCPPendingConsent) {
			require.NoError(t, pending.Cancel(ctx, f.owner.owner, f.session, i.ID))
		}},
		{"consent-family device revoked", func(t *testing.T, f pendingConsentFixture, _ *domain.MCPPendingConsent) {
			device := seedConsentDevice(t, pool, f.owner.owner, f.family)
			require.NoError(t, sessions.RevokeDevice(ctx, f.owner.owner, device))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			i, nonce := beginPendingConsent(t, pending, f)
			jti := uuid.NewString()
			signed := a.sign(t, i, nonce, jti, time.Minute, nil)
			tc.change(t, f, i)
			got, err := r.Redeem(ctx, i.ID, signed)
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			require.Nil(t, got)
			requireNoRedemption(t, pool, i, jti)
		})
	}
	// A revoked device of a DIFFERENT login family does not invalidate this
	// owner's password-confirmed consent; it is not a global device ban.
	f := seedPendingConsent(t, pool)
	i, nonce := beginPendingConsent(t, pending, f)
	otherFamily := uuid.NewString()
	require.NoError(t, sessions.Create(ctx, &domain.Session{ID: otherFamily, UserID: f.owner.owner, CredentialVersion: 3, ExpiresAt: time.Now().Add(time.Hour)}))
	device := seedConsentDevice(t, pool, f.owner.owner, otherFamily)
	require.NoError(t, sessions.RevokeDevice(ctx, f.owner.owner, device))
	// Rotation of the exact approved login family remains supported.
	next := &domain.Session{ID: uuid.NewString(), UserID: f.owner.owner, CredentialVersion: 3, ExpiresAt: time.Now().Add(time.Hour)}
	_, err := sessions.Rotate(ctx, f.session, next, time.Second)
	require.NoError(t, err)
	got, err := r.Redeem(ctx, i.ID, a.sign(t, i, nonce, uuid.NewString(), time.Minute, nil))
	require.NoError(t, err)
	require.Equal(t, i.ProposedGrantID, got.ID)
}

func TestMCPConsentRedemptionSerializesWithDeviceLogoutAndExpiry(t *testing.T) {
	pool := newTestPool(t)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	pending := repository.NewMCPConsentRepository(pool)
	for _, operation := range []string{"logout", "family-device-revocation", "assertion-expiry"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			f := seedPendingConsent(t, pool)
			i, nonce := beginPendingConsent(t, pending, f)
			var device string
			if operation == "family-device-revocation" {
				device = seedConsentDevice(t, pool, f.owner.owner, f.family)
			}
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:' || ($1::uuid)::text,0))`, i.OwnerID)
			require.NoError(t, err)
			lifetime := time.Minute
			switch operation {
			case "logout":
				_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.session)
			case "family-device-revocation":
				_, err = tx.Exec(ctx, `UPDATE devices SET revoked_at=clock_timestamp() WHERE user_id=$1 AND device_id=$2`, i.OwnerID, device)
			case "assertion-expiry":
				lifetime = 6 * time.Second
			}
			require.NoError(t, err)
			jti := uuid.NewString()
			signed := a.sign(t, i, nonce, jti, lifetime, nil)
			type result struct {
				grant *domain.MCPGrant
				err   error
			}
			finished := make(chan result, 1)
			go func() { g, err := r.Redeem(ctx, i.ID, signed); finished <- result{g, err} }()
			require.Eventually(t, func() bool {
				var waiting bool
				err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%pg_advisory_xact_lock(hashtextextended(''auth.sessions:%')`).Scan(&waiting)
				return err == nil && waiting
			}, 3*time.Second, 30*time.Millisecond)
			if operation == "assertion-expiry" {
				time.Sleep(lifetime + time.Second)
			}
			require.NoError(t, tx.Commit(ctx))
			select {
			case got := <-finished:
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
				require.Nil(t, got.grant)
			case <-ctx.Done():
				t.Fatal("redemption did not finish")
			}
			requireNoRedemption(t, pool, i, jti)
		})
	}
}
