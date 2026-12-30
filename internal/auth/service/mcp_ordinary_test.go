package service_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
)

// Even if a future adapter accidentally returns a non-human credential row,
// the service must not verify its malformed sentinel or mint ordinary tokens.
// A synthetic verified flag challenges the explicit kind guard independently
// from the existing credentialless database constraints.
func TestMCPAgentServiceOrdinaryCredentialsDenied(t *testing.T) {
	verified := time.Now()
	agent := &domain.User{ID: "user-1", Email: "agent@example.invalid", Username: "agent", PasswordHash: "!vault-mcp-no-password!", EmailVerifiedAt: &verified, OrdinaryAuthDisabled: true}
	t.Run("login", func(t *testing.T) {
		fx := newServiceFixture(t)
		fx.repo.EXPECT().GetByEmail(mock.Anything, agent.Email).Return(agent, nil)
		pair, err := fx.svc.Login(t.Context(), agent.Email, "password1")
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
		require.Nil(t, pair)
	})
	t.Run("refresh", func(t *testing.T) {
		fx := newServiceFixture(t)
		fx.tokens.EXPECT().Validate("refresh").Return(refreshClaims(), nil)
		fx.repo.EXPECT().GetByID(mock.Anything, agent.ID).Return(agent, nil)
		pair, err := fx.svc.RefreshToken(t.Context(), "refresh")
		require.ErrorIs(t, err, service.ErrInvalidToken)
		require.Nil(t, pair)
	})
}
