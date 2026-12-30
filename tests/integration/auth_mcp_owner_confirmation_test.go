package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

func TestMCPPendingConsentLegacyAndStalePasswordConfirmationDenied(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	r := repository.NewMCPConsentRepository(pool)
	// Simulate a pre-0017 intention exactly as C6a stored it. Migration must
	// never treat a prior authenticated session as a fresh password step-up.
	id, proposed := uuid.NewString(), uuid.NewString()
	var secret [32]byte
	secret[0] = 1
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), secret[:]...))
	nonce := "mcp-consent1." + base64.RawURLEncoding.EncodeToString(secret[:])
	_, err := pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_pending_consents(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,scope,room_ids,grant_expires_at,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,'mcp:read',$8::uuid[],ts.now+interval '1 hour',ts.now,ts.now+interval '1 minute' FROM ts`, id, digest[:], proposed, f.owner.owner, f.owner.agent, f.owner.link, f.family, f.request.RoomIDs)
	require.NoError(t, err)
	got, err := r.InspectPending(ctx, f.owner.owner, f.session, id, nonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	_, err = pool.Exec(ctx, `UPDATE mcp_pending_consents SET owner_password_verified_at=created_at,owner_confirmed_at=created_at,owner_confirmation_method='vault-current-password-v1' WHERE id=$1`, id)
	expectMCPConstraint(t, err)
	require.NoError(t, r.Cancel(ctx, f.owner.owner, f.session, id))
	for _, change := range []func(*domain.MCPConsentConfirmation){
		func(c *domain.MCPConsentConfirmation) { c.PasswordVerifiedAt = time.Now().Add(-31 * time.Second) },
		func(c *domain.MCPConsentConfirmation) { c.PasswordVerifiedAt = time.Now().Add(time.Second) },
		func(c *domain.MCPConsentConfirmation) { c.AccessExpiresAt = time.Now().Add(-time.Second) },
		func(c *domain.MCPConsentConfirmation) { c.CredentialVersion-- },
		func(c *domain.MCPConsentConfirmation) { c.SessionFamilyID = uuid.NewString() },
	} {
		c := f.confirmation()
		change(&c)
		got, token, err := r.BeginConfirmed(ctx, c, f.request)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		require.Nil(t, got)
		require.Empty(t, token)
	}
	// Even if an active session row survives an out-of-band version update,
	// stale evidence from a previous verified password cannot authorize it.
	old := f.confirmation()
	_, err = pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1`, f.owner.owner)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE sessions SET credential_version=credential_version+1 WHERE id=$1`, f.session)
	require.NoError(t, err)
	got, token, err := r.BeginConfirmed(ctx, old, f.request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.Empty(t, token)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1 AND cancelled_at IS NULL`, f.owner.owner).Scan(&count))
	require.Zero(t, count)
}

// A bounded Argon2 verifier pauses after evaluating the actual current hash,
// before Service can record the pending intention. It permits deterministic
// session/credential races without introducing any production hook.
type pausedConsentHasher struct {
	base             service.Hasher
	entered, release chan struct{}
}

func (h *pausedConsentHasher) Hash(password string) (string, error) { return h.base.Hash(password) }
func (h *pausedConsentHasher) Verify(password, hash string) (bool, error) {
	match, err := h.base.Verify(password, hash)
	close(h.entered)
	<-h.release
	return match, err
}

func TestMCPConsentActualPasswordProofRacesWithSessionState(t *testing.T) {
	pool := newTestPool(t)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	base := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	password := "synthetic-current-password1"
	hash, err := base.Hash(password)
	require.NoError(t, err)
	for _, operation := range []string{"logout", "password reset", "same-family rotation"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f := seedPendingConsent(t, pool)
			_, err := pool.Exec(ctx, `UPDATE users SET password_hash=$2 WHERE id=$1`, f.owner.owner, hash)
			require.NoError(t, err)
			users := repository.NewUserRepository(pool)
			sessions := repository.NewSessionRepository(pool)
			owner, err := users.GetByID(ctx, f.owner.owner)
			require.NoError(t, err)
			access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
			require.NoError(t, err)
			h := &pausedConsentHasher{base: base, entered: make(chan struct{}), release: make(chan struct{})}
			defer close(h.release)
			svc, err := service.NewService(users, sessions, h, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPConsentStore(repository.NewMCPConsentRepository(pool)))
			require.NoError(t, err)
			type result struct {
				intent *domain.MCPPendingConsent
				nonce  string
				err    error
			}
			finished := make(chan result, 1)
			go func() {
				i, n, err := svc.ConfirmMCPConsent(ctx, access, password, f.request)
				finished <- result{i, n, err}
			}()
			select {
			case <-h.entered:
			case <-ctx.Done():
				t.Fatal("password verification not reached")
			}
			switch operation {
			case "logout":
				require.NoError(t, sessions.RevokeFamily(ctx, owner.ID, f.session))
			case "password reset":
				// Match the existing email reset serialization: exact Auth owner lock,
				// new hash+credential epoch and revoke all sessions in one transaction.
				replacement, err := base.Hash("synthetic-replacement2")
				require.NoError(t, err)
				tx, err := pool.Begin(ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:' || ($1::uuid)::text,0))`, owner.ID)
				require.NoError(t, err)
				_, err = tx.Exec(ctx, `UPDATE users SET password_hash=$2,credential_version=credential_version+1 WHERE id=$1`, owner.ID, replacement)
				require.NoError(t, err)
				_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, owner.ID)
				require.NoError(t, err)
				require.NoError(t, tx.Commit(ctx))
			case "same-family rotation":
				next := &domain.Session{ID: uuid.NewString(), UserID: owner.ID, CredentialVersion: owner.CredentialVersion, ExpiresAt: time.Now().Add(time.Hour)}
				_, err = sessions.Rotate(ctx, f.session, next, time.Second)
				require.NoError(t, err)
				f.session = next.ID
			}
			select {
			case h.release <- struct{}{}:
			case <-ctx.Done():
				t.Fatal("password verification did not release")
			}
			var got result
			select {
			case got = <-finished:
			case <-ctx.Done():
				t.Fatal("consent operation did not finish")
			}
			var pendingCount, grantCount, agentSessions, ownerSessions, capabilities int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_pending_consents WHERE owner_user_id=$1`, owner.ID).Scan(&pendingCount))
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1`, f.owner.agent).Scan(&grantCount))
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, f.owner.agent).Scan(&agentSessions))
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, owner.ID).Scan(&ownerSessions))
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1`, f.owner.agent).Scan(&capabilities))
			require.Zero(t, grantCount)
			require.Zero(t, agentSessions)
			require.Zero(t, capabilities)
			if operation == "same-family rotation" {
				require.Equal(t, 2, ownerSessions, "only the explicit rotation creates a session")
				require.NoError(t, got.err)
				require.NotNil(t, got.intent)
				require.NotEmpty(t, got.nonce)
				require.Equal(t, 1, pendingCount)
				require.Equal(t, domain.MCPCurrentPasswordConfirmation, got.intent.OwnerConfirmationMethod)
				resolved, err := repository.NewMCPConsentRepository(pool).InspectPending(ctx, owner.ID, f.session, got.intent.ID, got.nonce)
				require.NoError(t, err)
				require.Equal(t, got.intent, resolved)
			} else {
				require.Equal(t, 1, ownerSessions, "consent never issues an ordinary login")
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
				require.Nil(t, got.intent)
				require.Empty(t, got.nonce)
				require.Zero(t, pendingCount)
			}
		})
	}
}
