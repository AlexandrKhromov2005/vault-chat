package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mail"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

func TestMCPAgentOrdinaryAuthFailsClosed(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	f := seedMCPGrant(t, pool)
	users := repository.NewUserRepository(pool)
	sessions := repository.NewSessionRepository(pool)
	emails := repository.NewEmailRepository(pool)
	agent, err := users.GetByID(ctx, f.agent)
	require.NoError(t, err)
	require.True(t, agent.OrdinaryAuthDisabled)
	require.Equal(t, f.agent, agent.ID, "public agent identity remains resolvable")
	_, err = users.GetByEmail(ctx, strings.ToUpper(agent.Email))
	require.ErrorIs(t, err, repository.ErrNotFound)

	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	box, err := mail.NewBox(bytes.Repeat([]byte{42}, 32))
	require.NoError(t, err)
	accounts, err := service.NewEmailAccounts(emails, box, "https://vault.example.invalid")
	require.NoError(t, err)
	svc, err := service.NewService(users, sessions, service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}), tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithEmailAccounts(accounts))
	require.NoError(t, err)
	for _, email := range []string{agent.Email, strings.ToUpper(agent.Email), "missing@example.invalid"} {
		pair, err := svc.Login(ctx, email, "synthetic-password1")
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
		require.Nil(t, pair)
		require.NoError(t, svc.RequestEmailVerification(ctx, email, "synthetic-password1"))
		require.NoError(t, svc.RequestPasswordReset(ctx, email))
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM email_actions WHERE user_id=$1`, agent.ID).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM email_outbox`).Scan(&count))
	require.Zero(t, count)

	// Exercise defense in depth with a database-seeded session and signed JWT.
	// Neither can be issued via the ordinary Auth service for this account.
	old := newTestSession(agent.ID, time.Hour)
	old.CredentialVersion = agent.CredentialVersion
	require.ErrorIs(t, sessions.Create(ctx, old), repository.ErrSessionRevoked)
	_, err = pool.Exec(ctx, `INSERT INTO sessions(id,user_id,family_id,expires_at,credential_version) VALUES($1,$2,$1,$3,$4)`, old.ID, old.UserID, old.ExpiresAt, old.CredentialVersion)
	require.NoError(t, err)
	next := newTestSession(agent.ID, time.Hour)
	next.CredentialVersion = agent.CredentialVersion
	_, err = sessions.Rotate(ctx, old.ID, next, time.Minute)
	require.ErrorIs(t, err, repository.ErrSessionRevoked)
	access, _, err := tokens.IssueAccessToken(agent.ID, agent.Email, agent.Username, old.ID)
	require.NoError(t, err)
	refresh, _, err := tokens.IssueRefreshToken(old.ID, agent.ID, agent.Email, agent.Username)
	require.NoError(t, err)
	_, err = svc.ValidateToken(ctx, access)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	valid, err := svc.ValidateSession(ctx, agent.ID, old.ID)
	require.NoError(t, err)
	require.False(t, valid)
	pair, err := svc.RefreshToken(ctx, refresh)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	require.Nil(t, pair)
	_, err = svc.GetAccount(ctx, access)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	require.ErrorIs(t, svc.RequestEmailChange(ctx, access, "synthetic-password1", "new@example.invalid"), service.ErrInvalidToken)
	_, err = svc.RevokeAllSessions(ctx, access)
	require.ErrorIs(t, err, service.ErrInvalidToken)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, agent.ID).Scan(&count))
	require.Equal(t, 1, count, "reject refresh without rotating or creating sessions")

	// A normal human still logs in, validates, refreshes and accesses directory identity.
	human, err := svc.Register(ctx, "human@example.invalid", "normalhuman", "synthetic-password1")
	require.NoError(t, err)
	pair, err = svc.Login(ctx, human.Email, "synthetic-password1")
	require.NoError(t, err)
	_, err = svc.ValidateToken(ctx, pair.AccessToken)
	require.NoError(t, err)
	_, err = svc.RefreshToken(ctx, pair.RefreshToken)
	require.NoError(t, err)
	profile, err := svc.GetUser(ctx, pair.AccessToken, agent.ID)
	require.NoError(t, err)
	require.Equal(t, agent.ID, profile.ID)
}

func TestMCPAgentEmailProofsCannotQueueOrComplete(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	f := seedMCPGrant(t, pool)
	agent, err := repository.NewUserRepository(pool).GetByID(ctx, f.agent)
	require.NoError(t, err)
	emails := repository.NewEmailRepository(pool)
	for _, purpose := range []string{"verify", "reset", "change"} {
		t.Run(purpose, func(t *testing.T) {
			action := emailAction(agent, purpose)
			if purpose == "change" {
				action.TargetEmail = "new@example.invalid"
			}
			require.ErrorIs(t, emails.QueueAction(ctx, action, emailPayload(t, action.TargetEmail)), repository.ErrInvalidEmailAction)
			_, err := pool.Exec(ctx, `INSERT INTO email_actions(id,token_hash,user_id,purpose,account_email,target_email,credential_version,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, action.ID, action.TokenHash, action.UserID, action.Purpose, action.AccountEmail, action.TargetEmail, action.CredentialVersion, action.ExpiresAt)
			require.NoError(t, err)
			_, err = emails.FindAction(ctx, action.TokenHash, purpose)
			require.ErrorIs(t, err, repository.ErrInvalidEmailAction)
			var passwordHash string
			var notices [][]byte
			if purpose == "reset" {
				passwordHash = "synthetic-new-hash"
				notices = [][]byte{emailPayload(t, agent.Email)}
			}
			if purpose == "change" {
				notices = [][]byte{emailPayload(t, agent.Email), emailPayload(t, action.TargetEmail)}
			}
			_, err = emails.CompleteAction(ctx, action, passwordHash, notices)
			require.ErrorIs(t, err, repository.ErrInvalidEmailAction)
		})
	}
	current, err := repository.NewUserRepository(pool).GetByID(ctx, agent.ID)
	require.NoError(t, err)
	require.Equal(t, agent, current)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM email_outbox`).Scan(&count))
	require.Zero(t, count)
}

func TestMCPAgentDoesNotAdoptHumanEmailPolicy(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	f := seedMCPGrant(t, pool)
	users := repository.NewUserRepository(pool)
	human := newTestUser()
	token := testInvitation(t, human.Email)
	hash := sha256.Sum256([]byte(token))
	require.NoError(t, users.CreateInvited(ctx, human, hash[:]), "agent alone is not a mail-enrolled human")
	got, err := users.GetByID(ctx, human.ID)
	require.NoError(t, err)
	require.False(t, got.OrdinaryAuthDisabled)
	require.False(t, got.EmailVerificationRequired)
	duplicate := newTestUser()
	duplicate.Email = f.agent + "@mcp-agent.invalid"
	require.ErrorIs(t, users.Create(ctx, duplicate), repository.ErrEmailTaken)
}
