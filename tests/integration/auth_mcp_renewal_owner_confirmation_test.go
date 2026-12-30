package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func renewalRequestForFixture(f pendingConsentFixture, version int64) domain.MCPRenewalConsentRequest {
	req := f.request
	// A fresh owner decision may narrow the immutable finite room set. The
	// future grant must use exactly this set, not infer old granted rooms.
	req.RoomIDs = append([]string(nil), req.RoomIDs[:1]...)
	return domain.MCPRenewalConsentRequest{Consent: req, Prior: domain.MCPConsentRenewal{
		PriorGrantID: f.owner.request.ID, PriorEpoch: 1, PriorVersion: version,
	}}
}

func requireNoRenewalGrant(t *testing.T, pool *pgxpool.Pool, f pendingConsentFixture, wantPending int) {
	t.Helper()
	ctx := t.Context()
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_pending_consents WHERE agent_user_id=$1::uuid AND cancelled_at IS NULL", f.owner.agent).Scan(&n))
	require.Equal(t, wantPending, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grant_epochs WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid AND revoked_at IS NULL AND expires_at>clock_timestamp()", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", f.owner.agent).Scan(&n))
	require.Zero(t, n)
}

func TestMCPRenewalOwnerConfirmationActualPasswordRuntimeRole(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	password := "synthetic-renewal-password1"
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
	_, err = grants.Create(ctx, f.owner.owner, f.owner.request)
	require.NoError(t, err)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users := repository.NewUserRepository(runtime)
	sessions := repository.NewSessionRepository(runtime)
	owner, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
	require.NoError(t, err)
	pending := repository.NewMCPConsentRepository(runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPRenewalConsentStore(pending))
	require.NoError(t, err)

	req := renewalRequestForFixture(f, 1)
	got, nonce, err := svc.ConfirmMCPRenewalConsent(ctx, access, password, req)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.Empty(t, nonce)
	require.NoError(t, grants.Revoke(ctx, f.owner.owner, f.owner.request.ID))
	got, nonce, err = svc.ConfirmMCPRenewalConsent(ctx, access, password, req)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied) // stale version
	require.Nil(t, got)
	require.Empty(t, nonce)
	req.Prior.PriorVersion = 2
	got, nonce, err = svc.ConfirmMCPRenewalConsent(ctx, access, "wrong-synthetic-password", req)
	require.ErrorIs(t, err, service.ErrInvalidCredentials)
	require.Nil(t, got)
	require.Empty(t, nonce)
	requireNoRenewalGrant(t, pool, f, 0)
	foreign := seedMCPGrant(t, pool)
	_, err = grants.Create(ctx, foreign.owner, foreign.request)
	require.NoError(t, err)
	require.NoError(t, grants.Revoke(ctx, foreign.owner, foreign.request.ID))
	other := req
	other.Prior.PriorGrantID = foreign.request.ID
	got, nonce, err = pending.BeginRenewalConfirmed(ctx, f.confirmation(), other)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.Empty(t, nonce)
	// A different verified link under the same owner is not a continuation
	// of the original principal identity even after its grant was revoked.
	otherLink := uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, otherLink, f.owner.owner, req.Consent.Principal.Issuer, "another-"+req.Consent.Principal.Subject, req.Consent.Principal.ClientID, req.Consent.Principal.Resource)
	require.NoError(t, err)
	other = req
	other.Consent.Principal.Subject = "another-" + req.Consent.Principal.Subject
	got, nonce, err = pending.BeginRenewalConfirmed(ctx, f.confirmation(), other)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	require.Empty(t, nonce)

	got, nonce, err = svc.ConfirmMCPRenewalConsent(ctx, access, password, req)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.NotEmpty(t, nonce)
	require.Equal(t, req.Prior, got.Renewal)
	require.Equal(t, req.Consent.RoomIDs, got.RoomIDs)
	require.True(t, req.Consent.GrantExpiresAt.Truncate(time.Microsecond).Equal(got.GrantExpiresAt))
	require.Equal(t, domain.MCPCurrentPasswordConfirmation, got.OwnerConfirmationMethod)
	require.NotEqual(t, req.Prior.PriorGrantID, got.ProposedGrantID)
	var prior domain.MCPConsentRenewal
	var digest []byte
	require.NoError(t, runtime.QueryRow(ctx, `SELECT prior_grant_id::text,prior_epoch,prior_grant_version,nonce_digest FROM mcp_pending_consents WHERE id=$1::uuid`, got.ID).Scan(&prior.PriorGrantID, &prior.PriorEpoch, &prior.PriorVersion, &digest))
	require.Equal(t, req.Prior, prior)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(nonce, "mcp-consent1."))
	require.NoError(t, err)
	require.Len(t, raw, 32)
	expectedDigest := sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), raw...))
	require.Equal(t, expectedDigest[:], digest)
	_, _, err = pending.BeginConfirmed(ctx, f.confirmation(), f.request)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	// Correct internal password proof plus independently signed synthetic AS
	// renewal evidence is still nonauthorizing in this slice.
	a := newSyntheticConsentAS(t)
	jti := uuid.NewString()
	assertion := a.sign(t, got, nonce, jti, time.Minute, nil)
	evidence, err := a.verifier.Verify(ctx, assertion, mcpconsent.Expected{Pending: *got, NonceDigest: expectedDigest})
	require.NoError(t, err)
	require.Equal(t, got.Renewal, evidence.Pending().Renewal)
	_, err = newConsentRedeemer(t, runtime, a).Redeem(ctx, got.ID, assertion)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	requireNoRenewalGrant(t, pool, f, 1)
	var n int
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", got.ID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, runtime.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", owner.ID).Scan(&n))
	require.Equal(t, 1, n)
}

func TestMCPRenewalOwnerConfirmationRaces(t *testing.T) {
	pool := newTestPool(t)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	base := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	password := "synthetic-current-renewal1"
	hash, err := base.Hash(password)
	require.NoError(t, err)
	for _, operation := range []string{"logout", "password reset", "same-family rotation", "family-device-revocation", "prior-version-change", "link-revoked"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f := seedPendingConsent(t, pool)
			_, err := pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
			require.NoError(t, err)
			grants := repository.NewMCPGrantRepository(pool)
			version := int64(2)
			if operation == "prior-version-change" {
				// An expired version 1 grant is eligible for a pending snapshot,
				// but concurrent explicit revoke must invalidate that snapshot.
				_, err = pool.Exec(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,scope,room_ids,created_at,expires_at)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,'mcp:read',$5::uuid[],clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`,
					f.owner.request.ID, f.owner.owner, f.owner.agent, f.owner.link, f.request.RoomIDs)
				require.NoError(t, err)
				version = 1
			} else {
				_, err = grants.Create(ctx, f.owner.owner, f.owner.request)
				require.NoError(t, err)
				require.NoError(t, grants.Revoke(ctx, f.owner.owner, f.owner.request.ID))
			}
			users := repository.NewUserRepository(pool)
			sessions := repository.NewSessionRepository(pool)
			owner, err := users.GetByID(ctx, f.owner.owner)
			require.NoError(t, err)
			access, _, err := tokens.IssueAccessToken(owner.ID, owner.Email, owner.Username, f.session)
			require.NoError(t, err)
			h := &pausedConsentHasher{base: base, entered: make(chan struct{}), release: make(chan struct{})}
			defer close(h.release)
			svc, err := service.NewService(users, sessions, h, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPRenewalConsentStore(repository.NewMCPConsentRepository(pool)))
			require.NoError(t, err)
			var device string
			if operation == "family-device-revocation" {
				device = seedConsentDevice(t, pool, f.owner.owner, f.family)
			}
			type result struct {
				intent *domain.MCPPendingConsent
				nonce  string
				err    error
			}
			req := renewalRequestForFixture(f, version)
			finished := make(chan result, 1)
			go func() {
				i, n, err := svc.ConfirmMCPRenewalConsent(ctx, access, password, req)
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
				replacement, err := base.Hash("synthetic-renewal-replacement2")
				require.NoError(t, err)
				tx, err := pool.Begin(ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:' || ($1::uuid)::text,0))`, owner.ID)
				require.NoError(t, err)
				_, err = tx.Exec(ctx, "UPDATE users SET password_hash=$2,credential_version=credential_version+1 WHERE id=$1::uuid", owner.ID, replacement)
				require.NoError(t, err)
				_, err = tx.Exec(ctx, "UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1::uuid AND revoked_at IS NULL", owner.ID)
				require.NoError(t, err)
				require.NoError(t, tx.Commit(ctx))
			case "same-family rotation":
				next := &domain.Session{ID: uuid.NewString(), UserID: owner.ID, CredentialVersion: owner.CredentialVersion, ExpiresAt: time.Now().Add(time.Hour)}
				_, err = sessions.Rotate(ctx, f.session, next, time.Second)
				require.NoError(t, err)
			case "family-device-revocation":
				require.NoError(t, sessions.RevokeDevice(ctx, owner.ID, device))
			case "prior-version-change":
				require.NoError(t, grants.Revoke(ctx, owner.ID, req.Prior.PriorGrantID))
			case "link-revoked":
				_, err = pool.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.owner.link)
				require.NoError(t, err)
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
				t.Fatal("renewal confirmation did not finish")
			}
			if operation == "same-family rotation" {
				require.NoError(t, got.err)
				require.NotNil(t, got.intent)
				require.NotEmpty(t, got.nonce)
				require.Equal(t, req.Prior, got.intent.Renewal)
				requireNoRenewalGrant(t, pool, f, 1)
			} else {
				require.ErrorIs(t, got.err, repository.ErrMCPConsentDenied)
				require.Nil(t, got.intent)
				require.Empty(t, got.nonce)
				requireNoRenewalGrant(t, pool, f, 0)
			}
		})
	}
}
