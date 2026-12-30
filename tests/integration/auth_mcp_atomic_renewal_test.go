package integration

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func seedExpiredRenewalGrant(ctx context.Context, t *testing.T, pool *pgxpool.Pool, f pendingConsentFixture) {
	t.Helper()
	_, err := pool.Exec(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,
scope,room_ids,created_at,expires_at)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,'mcp:read',$5::uuid[],clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`,
		f.owner.request.ID, f.owner.owner, f.owner.agent, f.owner.link, f.request.RoomIDs)
	require.NoError(t, err)
}

func beginRenewalProof(t *testing.T, pending *repository.MCPConsentRepository, f pendingConsentFixture, req domain.MCPRenewalConsentRequest) (*domain.MCPPendingConsent, string) {
	t.Helper()
	i, nonce, err := pending.BeginRenewalConfirmed(t.Context(), f.confirmation(), req)
	require.NoError(t, err)
	require.NotNil(t, i)
	require.NotEmpty(t, nonce)
	require.Equal(t, req.Prior, i.Renewal)
	return i, nonce
}

func requireExactGrantEpoch(t *testing.T, pool *pgxpool.Pool, grant *domain.MCPGrant, epoch int64) {
	t.Helper()
	var exact bool
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT g.epoch=$2 AND e.epoch=$2 AND e.owner_user_id=g.owner_user_id AND e.agent_user_id=g.agent_user_id
AND g.owner_user_id=$3::uuid AND g.agent_user_id=$4::uuid AND g.room_ids=$5::uuid[] AND g.scope=$6 AND g.version=1 AND g.revoked_at IS NULL
FROM mcp_grants g JOIN mcp_grant_epochs e ON g.id=e.grant_id WHERE g.id=$1::uuid`, grant.ID, epoch, grant.OwnerID, grant.AgentID, grant.RoomIDs, grant.Scope).Scan(&exact))
	require.True(t, exact)
	var n int
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid AND revoked_at IS NULL", grant.AgentID).Scan(&n))
	require.Equal(t, 1, n)
}

func brokerForRenewalGrant(t *testing.T, pool *pgxpool.Pool, g *domain.MCPGrant) *mcpread.Broker {
	t.Helper()
	if delay := time.Until(g.CreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	iat := time.Now().Truncate(time.Second)
	v := &mcpSyntheticVerifier{claims: httpserver.Claims{Principal: httpserver.Principal{Issuer: g.Principal.Issuer, Subject: g.Principal.Subject, ClientID: g.Principal.ClientID},
		GrantID: g.ID, AgentID: g.AgentID, Resource: g.Principal.Resource, Audience: g.Principal.Resource, IssuedAt: iat, ExpiresAt: iat.Add(time.Minute), Scopes: []string{httpserver.ReadScope}}}
	broker, err := mcpread.NewBroker(v, repository.NewMCPCapabilityRepository(pool), g.Principal.Issuer, g.Principal.Resource)
	require.NoError(t, err)
	return broker
}

func TestMCPAtomicRenewalActualPasswordAndCapabilities(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	password := "synthetic-atomic-renewal-password1"
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	hash, err := hasher.Hash(password)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	grants := repository.NewMCPGrantRepository(runtime)
	old, err := grants.Create(ctx, f.owner.owner, f.owner.request)
	require.NoError(t, err)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	oldBroker := brokerForRenewalGrant(t, runtime, old)
	oldCapability, capExpiry := mcpMint(t, oldBroker)
	require.NoError(t, grants.Revoke(ctx, old.OwnerID, old.ID))
	var oldRevokedAt time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT revoked_at FROM mcp_grants WHERE id=$1::uuid", old.ID).Scan(&oldRevokedAt))

	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	owner, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	pending := repository.NewMCPConsentRepository(runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPRenewalConsentStore(pending))
	require.NoError(t, err)
	req := renewalRequestForFixture(f, 2)
	i, nonce, err := svc.ConfirmMCPRenewalConsent(ctx, access, password, req)
	require.NoError(t, err)
	require.Equal(t, req.Prior, i.Renewal)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, runtime, a)
	jti := uuid.NewString()
	assertion := a.sign(t, i, nonce, jti, time.Minute, nil)
	_, err = r.Redeem(ctx, i.ID, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	g, err := r.RedeemRenewal(ctx, i.ID, assertion)
	require.NoError(t, err)
	require.Equal(t, i.ProposedGrantID, g.ID)
	require.NotEqual(t, old.ID, g.ID)
	require.Equal(t, old.OwnerID, g.OwnerID)
	require.Equal(t, old.AgentID, g.AgentID)
	require.Equal(t, old.Principal, g.Principal)
	require.Equal(t, i.RoomIDs, g.RoomIDs)
	require.True(t, i.GrantExpiresAt.Equal(g.ExpiresAt))
	requireExactGrantEpoch(t, pool, g, 2)
	var after time.Time
	var version int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT version,revoked_at FROM mcp_grants WHERE id=$1::uuid", old.ID).Scan(&version, &after))
	require.EqualValues(t, 2, version)
	require.True(t, oldRevokedAt.Equal(after))
	// The still-unexpired old capability cannot be used against the new
	// same-agent grant. Grant ID/epoch history, not the agent alone, binds it.
	require.True(t, time.Now().Before(capExpiry), "test must check revocation before old capability expiry")
	_, err = oldBroker.Consume(ctx, oldCapability, domain.MCPRoomsList, domain.MCPReadAudience)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	_, _, err = oldBroker.Issue(ctx, "synthetic-oauth-only", domain.MCPRoomsList)
	require.ErrorIs(t, err, mcpread.ErrMCPReadDenied)
	_, err = grants.ResolveCurrent(ctx, old.Principal, old.ID, "mcp:read")
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	resolved, err := grants.ResolveCurrent(ctx, g.Principal, g.ID, "mcp:read")
	require.NoError(t, err)
	require.Equal(t, g, resolved)
	newBroker := brokerForRenewalGrant(t, runtime, g)
	newCapability, _ := mcpMint(t, newBroker)
	decision, err := newBroker.Consume(ctx, newCapability, domain.MCPRoomsList, domain.MCPReadAudience)
	require.NoError(t, err)
	require.Equal(t, g.ID, decision.GrantID)
	require.Equal(t, i.RoomIDs, decision.RoomIDs)
	_, err = r.RedeemRenewal(ctx, i.ID, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	_, err = grants.Create(ctx, g.OwnerID, domain.MCPGrantRequest{ID: uuid.NewString(), AgentID: g.AgentID, Principal: g.Principal, Scope: g.Scope, RoomIDs: g.RoomIDs, ExpiresAt: g.ExpiresAt})
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", i.ID).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", g.AgentID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", g.OwnerID).Scan(&n))
	require.Equal(t, 1, n)
	down, err := migrations.AuthFS.ReadFile("auth/0022_mcp_atomic_grant_renewal.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	expectMCPConstraint(t, err)
}

func TestMCPAtomicRenewalExpiredPriorMonotoneAndCascade(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	seedExpiredRenewalGrant(ctx, t, pool, f)
	pending := repository.NewMCPConsentRepository(pool)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	req := renewalRequestForFixture(f, 1)
	i, nonce := beginRenewalProof(t, pending, f, req)
	g, err := r.RedeemRenewal(ctx, i.ID, a.sign(t, i, nonce, uuid.NewString(), time.Minute, nil))
	require.NoError(t, err)
	requireExactGrantEpoch(t, pool, g, 2)
	var previousRevoked time.Time
	var version int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT version,revoked_at FROM mcp_grants WHERE id=$1::uuid", req.Prior.PriorGrantID).Scan(&version, &previousRevoked))
	require.EqualValues(t, 2, version)
	require.True(t, g.CreatedAt.Equal(previousRevoked), "expired prior retired atomically with next grant")
	grants := repository.NewMCPGrantRepository(pool)
	require.NoError(t, grants.Revoke(ctx, g.OwnerID, g.ID))
	// The old first epoch cannot be chosen after epoch 2 exists, even with
	// its now-current revoked version.
	req.Prior.PriorVersion = 2
	got, _, err := pending.BeginRenewalConfirmed(ctx, f.confirmation(), req)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	req.Prior = domain.MCPConsentRenewal{PriorGrantID: g.ID, PriorEpoch: 2, PriorVersion: 2}
	second, secondNonce := beginRenewalProof(t, pending, f, req)
	third, err := r.RedeemRenewal(ctx, second.ID, a.sign(t, second, secondNonce, uuid.NewString(), time.Minute, nil))
	require.NoError(t, err)
	requireExactGrantEpoch(t, pool, third, 3)
	_, err = pool.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", third.OwnerID)
	require.NoError(t, err)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", third.AgentID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grant_epochs WHERE agent_user_id=$1::uuid", third.AgentID).Scan(&n))
	require.Equal(t, 3, n)
	other := seedMCPGrant(t, pool)
	other.request.ID = third.ID
	_, err = grants.Create(ctx, other.owner, other.request)
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
}

func TestMCPAtomicRenewalRollbackAndReplay(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	seedExpiredRenewalGrant(ctx, t, pool, f)
	pending := repository.NewMCPConsentRepository(pool)
	req := renewalRequestForFixture(f, 1)
	i, nonce := beginRenewalProof(t, pending, f, req)
	foreign := seedMCPGrant(t, pool)
	foreign.request.ID = i.ProposedGrantID
	_, err := repository.NewMCPGrantRepository(pool).Create(ctx, foreign.owner, foreign.request)
	require.NoError(t, err)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	jti := uuid.NewString()
	assertion := a.sign(t, i, nonce, jti, time.Minute, nil)
	g, err := r.RedeemRenewal(ctx, i.ID, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, g)
	var unchanged bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT version=1 AND revoked_at IS NULL FROM mcp_grants WHERE id=$1::uuid", req.Prior.PriorGrantID).Scan(&unchanged))
	require.True(t, unchanged, "retirement rolled back along with failed epoch reservation")
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", i.ID).Scan(&n))
	require.Zero(t, n)
	_, err = pool.Exec(ctx, "DELETE FROM users WHERE id=$1::uuid", foreign.owner)
	require.NoError(t, err)
	_, err = r.RedeemRenewal(ctx, i.ID, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.NoError(t, pending.Cancel(ctx, i.OwnerID, f.session, i.ID))
	next, nextNonce := beginRenewalProof(t, pending, f, req)
	require.NotEqual(t, i.ProposedGrantID, next.ProposedGrantID)
	g, err = r.RedeemRenewal(ctx, next.ID, a.sign(t, next, nextNonce, jti, time.Minute, nil))
	require.NoError(t, err)
	requireExactGrantEpoch(t, pool, g, 2)
}

func TestMCPAtomicRenewalDirectInsertionAndTerminalRollback(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	seedExpiredRenewalGrant(ctx, t, pool, f)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	pending := repository.NewMCPConsentRepository(runtime)
	i, nonce := beginRenewalProof(t, pending, f, renewalRequestForFixture(f, 1))

	// Runtime cannot bypass the dedicated operation by providing epoch=2.
	_, err = runtime.Exec(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,expires_at,epoch)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,'mcp:read',$5::uuid[],$6,2)`, i.ProposedGrantID, i.OwnerID, i.AgentID, f.owner.link, i.RoomIDs, i.GrantExpiresAt)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "42501", pgErr.Code)
	// Even a privileged direct test insert lacks the exact replay context.
	_, err = pool.Exec(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,expires_at,epoch)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,'mcp:read',$5::uuid[],$6,2)`, i.ProposedGrantID, i.OwnerID, i.AgentID, f.owner.link, i.RoomIDs, i.GrantExpiresAt)
	expectMCPConstraint(t, err)
	var absent int64
	missingReplay := replayDigestForTest(uuid.NewString())
	err = runtime.QueryRow(ctx, "SELECT grant_version FROM public.mcp_insert_renewal_grant($1::uuid,$2::bytea,$3::timestamptz)", i.ID, missingReplay[:], time.Now()).Scan(&absent)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	// A synthetic incomplete trusted DB transaction can reserve a grant only
	// tentatively. Commit without the exact terminal pending proof must fail
	// and roll back old grant retirement, epoch reservation and replay.
	jti := uuid.NewString()
	digest := replayDigestForTest(jti)
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var now time.Time
	require.NoError(t, tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
	_, err = tx.Exec(ctx, `INSERT INTO mcp_consent_assertion_replays(digest,intent_id,proposed_grant_id,redeemed_at,assertion_expires_at)
VALUES($1,$2::uuid,$3::uuid,$4,$5)`, digest[:], i.ID, i.ProposedGrantID, now, now.Add(time.Minute))
	require.NoError(t, err)
	var version int64
	require.NoError(t, tx.QueryRow(ctx, `SELECT grant_version FROM public.mcp_insert_renewal_grant($1::uuid,$2::bytea,$3::timestamptz)`, i.ID, digest[:], now).Scan(&version))
	require.EqualValues(t, 1, version)
	expectMCPConstraint(t, tx.Commit(ctx))
	var unchanged bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT version=1 AND revoked_at IS NULL FROM mcp_grants WHERE id=$1::uuid", i.Renewal.PriorGrantID).Scan(&unchanged))
	require.True(t, unchanged)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grant_epochs WHERE grant_id=$1::uuid", i.ProposedGrantID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", i.ID).Scan(&n))
	require.Zero(t, n)
	a := newSyntheticConsentAS(t)
	g, err := newConsentRedeemer(t, runtime, a).RedeemRenewal(ctx, i.ID, a.sign(t, i, nonce, jti, time.Minute, nil))
	require.NoError(t, err)
	requireExactGrantEpoch(t, pool, g, 2)
}

func TestMCPAtomicRenewalConcurrentAndCurrentState(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	pending := repository.NewMCPConsentRepository(pool)
	grants := repository.NewMCPGrantRepository(pool)
	sessions := repository.NewSessionRepository(pool)
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	f := seedPendingConsent(t, pool)
	seedExpiredRenewalGrant(ctx, t, pool, f)
	i, nonce := beginRenewalProof(t, pending, f, renewalRequestForFixture(f, 1))
	signed := a.sign(t, i, nonce, uuid.NewString(), time.Minute, nil)
	type result struct {
		grant *domain.MCPGrant
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			g, err := r.RedeemRenewal(ctx, i.ID, signed)
			results <- result{g, err}
		}()
	}
	close(start)
	var successes int
	for range 2 {
		select {
		case got := <-results:
			if got.err == nil {
				successes++
				requireExactGrantEpoch(t, pool, got.grant, 2)
			} else {
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
				require.Nil(t, got.grant)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("concurrent renewal did not finish")
		}
	}
	require.Equal(t, 1, successes)
	for _, operation := range []string{"logout", "owner-credential", "agent-credential", "link-revoked", "ownership-revoked", "family-device-revoked", "prior-version-changed"} {
		t.Run(operation, func(t *testing.T) {
			f := seedPendingConsent(t, pool)
			seedExpiredRenewalGrant(ctx, t, pool, f)
			req := renewalRequestForFixture(f, 1)
			i, nonce := beginRenewalProof(t, pending, f, req)
			jti := uuid.NewString()
			signed := a.sign(t, i, nonce, jti, time.Minute, nil)
			switch operation {
			case "logout":
				require.NoError(t, sessions.RevokeFamily(ctx, f.owner.owner, f.session))
			case "owner-credential":
				_, err := pool.Exec(ctx, "UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid", f.owner.owner)
				require.NoError(t, err)
			case "agent-credential":
				_, err := pool.Exec(ctx, "UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid", f.owner.agent)
				require.NoError(t, err)
			case "link-revoked":
				_, err := pool.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.owner.link)
				require.NoError(t, err)
			case "ownership-revoked":
				_, err := pool.Exec(ctx, "UPDATE mcp_agent_accounts SET revoked_at=clock_timestamp() WHERE agent_user_id=$1::uuid", f.owner.agent)
				require.NoError(t, err)
			case "family-device-revoked":
				device := seedConsentDevice(t, pool, f.owner.owner, f.family)
				require.NoError(t, sessions.RevokeDevice(ctx, f.owner.owner, device))
			case "prior-version-changed":
				require.NoError(t, grants.Revoke(ctx, f.owner.owner, req.Prior.PriorGrantID))
			}
			g, err := r.RedeemRenewal(ctx, i.ID, signed)
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			require.Nil(t, g)
			requireNoRenewalGrant(t, pool, f, 1)
			var n int
			require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", i.ID).Scan(&n))
			require.Zero(t, n)
		})
	}
}

func TestMCPAtomicRenewalExpiryAfterPriorLock(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	f := seedPendingConsent(t, pool)
	seedExpiredRenewalGrant(ctx, t, pool, f)
	pending := repository.NewMCPConsentRepository(pool)
	i, nonce := beginRenewalProof(t, pending, f, renewalRequestForFixture(f, 1))
	a := newSyntheticConsentAS(t)
	r := newConsentRedeemer(t, pool, a)
	jti := uuid.NewString()
	signed := a.sign(t, i, nonce, jti, 6*time.Second, nil)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	var locked string
	require.NoError(t, tx.QueryRow(ctx, "SELECT id::text FROM mcp_grants WHERE id=$1::uuid FOR UPDATE", i.Renewal.PriorGrantID).Scan(&locked))
	done := make(chan error, 1)
	go func() { _, err := r.RedeemRenewal(ctx, i.ID, signed); done <- err }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT g.id::text FROM mcp_grants g%')`).Scan(&waiting)
		return err == nil && waiting
	}, 4*time.Second, 50*time.Millisecond)
	time.Sleep(7 * time.Second)
	require.NoError(t, tx.Commit(ctx))
	select {
	case err := <-done:
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	case <-ctx.Done():
		t.Fatal("renewal did not finish after releasing prior lock")
	}
	requireNoRenewalGrant(t, pool, f, 1)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", i.ID).Scan(&n))
	require.Zero(t, n)
}
