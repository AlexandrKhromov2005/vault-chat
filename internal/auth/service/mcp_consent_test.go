package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

type consentStore struct {
	calls        int
	confirmation domain.MCPConsentConfirmation
	request      domain.MCPConsentRequest
	err          error
}

func (s *consentStore) BeginConfirmed(_ context.Context, c domain.MCPConsentConfirmation, r domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error) {
	s.calls++
	s.confirmation = c
	s.request = r
	if s.err != nil {
		return nil, "", s.err
	}
	now := time.Now()
	return &domain.MCPPendingConsent{ID: "33333333-3333-4333-8333-333333333333", ProposedGrantID: "44444444-4444-4444-8444-444444444444", OwnerID: c.OwnerID, AgentID: r.AgentID, Principal: r.Principal, RoomIDs: append([]string(nil), r.RoomIDs...), Scope: r.Scope, GrantExpiresAt: r.GrantExpiresAt, CreatedAt: now, ExpiresAt: now.Add(time.Minute), OwnerPasswordVerifiedAt: c.PasswordVerifiedAt, OwnerConfirmedAt: now, OwnerConfirmationMethod: domain.MCPCurrentPasswordConfirmation}, "synthetic-consent-challenge", nil
}

func consentRequest() domain.MCPConsentRequest {
	return domain.MCPConsentRequest{AgentID: "55555555-5555-4555-8555-555555555555", Principal: domain.MCPPrincipal{Issuer: "https://issuer.example.test", Subject: "synthetic-subject", ClientID: "synthetic-client", Resource: "https://mcp.example.test/mcp"}, RoomIDs: []string{"66666666-6666-4666-8666-666666666666"}, Scope: "mcp:read", GrantExpiresAt: time.Now().Add(time.Hour)}
}
func consentAccessClaims(user *domain.User) *jwt.Claims {
	return &jwt.Claims{UserID: user.ID, SessionID: "11111111-1111-4111-8111-111111111111", TokenType: jwt.AccessToken, ExpiresAt: time.Now().Add(time.Minute)}
}
func authorizeConsent(fx serviceFixture, user *domain.User) {
	fx.tokens.EXPECT().Validate("synthetic-access").Return(consentAccessClaims(user), nil)
	fx.repo.EXPECT().GetByID(mock.Anything, user.ID).Return(user, nil)
}

func TestMCPConsentActualPasswordReauthBindsExactIntent(t *testing.T) {
	fx := newServiceFixture(t)
	user := emailFlowUser(t, true)
	store := &consentStore{}
	service.WithMCPConsentStore(store)(fx.svc)
	authorizeConsent(fx, user)
	req := consentRequest()
	started := time.Now()
	intent, nonce, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", "correctpass1", req)
	require.NoError(t, err)
	require.Equal(t, "synthetic-consent-challenge", nonce)
	require.Equal(t, 1, store.calls)
	require.Equal(t, user.ID, store.confirmation.OwnerID)
	require.Equal(t, "11111111-1111-4111-8111-111111111111", store.confirmation.SessionID)
	require.Equal(t, fixtureLogin, store.confirmation.SessionFamilyID)
	require.Equal(t, user.CredentialVersion, store.confirmation.CredentialVersion)
	require.False(t, store.confirmation.PasswordVerifiedAt.Before(started))
	require.True(t, store.confirmation.AccessExpiresAt.After(store.confirmation.PasswordVerifiedAt))
	require.Equal(t, req, store.request)
	require.Equal(t, domain.MCPCurrentPasswordConfirmation, intent.OwnerConfirmationMethod)
	// Service captured a defensive room-set snapshot, not mutable caller data.
	req.RoomIDs[0] = "77777777-7777-4777-8777-777777777777"
	require.NotEqual(t, req.RoomIDs, store.request.RoomIDs)
	// Existing mocks enforce no token issue or session creation call.
}

func TestMCPConsentRejectsNoHumanPasswordOrSession(t *testing.T) {
	t.Run("store disabled", func(t *testing.T) {
		fx := newServiceFixture(t)
		got, nonce, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", "correctpass1", consentRequest())
		require.ErrorIs(t, err, repository.ErrMCPConsentUnavailable)
		require.Nil(t, got)
		require.Empty(t, nonce)
	})
	for _, tc := range []struct {
		name     string
		change   func(*domain.User, *jwt.Claims)
		password string
	}{
		{"wrong password", func(*domain.User, *jwt.Claims) {}, "wrongpass1"},
		{"unverified human", func(u *domain.User, _ *jwt.Claims) { u.EmailVerifiedAt = nil }, "correctpass1"},
		{"dedicated agent", func(u *domain.User, _ *jwt.Claims) { u.OrdinaryAuthDisabled = true }, "correctpass1"},
		{"wrong token type", func(_ *domain.User, c *jwt.Claims) { c.TokenType = jwt.RefreshToken }, "correctpass1"},
		{"expired access", func(_ *domain.User, c *jwt.Claims) { c.ExpiresAt = time.Now().Add(-time.Second) }, "correctpass1"},
		{"invalid owner claim", func(_ *domain.User, c *jwt.Claims) { c.UserID = "*" }, "correctpass1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newServiceFixture(t)
			user := emailFlowUser(t, true)
			claims := consentAccessClaims(user)
			tc.change(user, claims)
			store := &consentStore{}
			service.WithMCPConsentStore(store)(fx.svc)
			fx.tokens.EXPECT().Validate("synthetic-access").Return(claims, nil)
			if tc.name == "wrong password" || tc.name == "unverified human" || tc.name == "dedicated agent" {
				fx.repo.EXPECT().GetByID(mock.Anything, user.ID).Return(user, nil)
			}
			got, nonce, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", tc.password, consentRequest())
			require.Error(t, err)
			require.Nil(t, got)
			require.Empty(t, nonce)
			require.Zero(t, store.calls)
		})
	}
}

func TestMCPConsentPasswordAttemptsShareLoginAccountBudget(t *testing.T) {
	fx := newServiceFixture(t)
	user := emailFlowUser(t, true)
	store := &consentStore{}
	service.WithMCPConsentStore(store)(fx.svc)
	fx.repo.EXPECT().GetByEmail(mock.Anything, user.Email).Return(user, nil).Times(3)
	for range 3 {
		pair, err := fx.svc.Login(t.Context(), user.Email, "wrongpass1")
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
		require.Nil(t, pair)
	}
	authorizeConsent(fx, user)
	for range 2 {
		got, nonce, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", "wrongpass1", consentRequest())
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
		require.Nil(t, got)
		require.Empty(t, nonce)
	}
	got, nonce, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", "correctpass1", consentRequest())
	require.ErrorIs(t, err, service.ErrLoginRateLimited)
	require.Nil(t, got)
	require.Empty(t, nonce)
	require.Zero(t, store.calls)
}

func TestMCPConsentStorageFailureRedacted(t *testing.T) {
	fx := newServiceFixture(t)
	user := emailFlowUser(t, true)
	authorizeConsent(fx, user)
	store := &consentStore{err: errors.New("synthetic-secret")}
	service.WithMCPConsentStore(store)(fx.svc)
	got, nonce, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", "correctpass1", consentRequest())
	require.ErrorIs(t, err, repository.ErrMCPConsentUnavailable)
	require.NotContains(t, err.Error(), "synthetic-secret")
	require.Nil(t, got)
	require.Empty(t, nonce)
}

type renewalConsentStore struct {
	consentStore
	prior       domain.MCPConsentRenewal
	wrongResult bool
}

func (s *renewalConsentStore) BeginRenewalConfirmed(ctx context.Context, c domain.MCPConsentConfirmation, r domain.MCPRenewalConsentRequest) (*domain.MCPPendingConsent, string, error) {
	s.prior = r.Prior
	i, nonce, err := s.BeginConfirmed(ctx, c, r.Consent)
	if i != nil && !s.wrongResult {
		i.Renewal = r.Prior
	}
	return i, nonce, err
}

func renewalConsentRequest() domain.MCPRenewalConsentRequest {
	return domain.MCPRenewalConsentRequest{Consent: consentRequest(), Prior: domain.MCPConsentRenewal{
		PriorGrantID: "88888888-8888-4888-8888-888888888888", PriorEpoch: 1, PriorVersion: 2,
	}}
}

func TestMCPRenewalConsentExplicitOptInAndExactPasswordProof(t *testing.T) {
	fx := newServiceFixture(t)
	user := emailFlowUser(t, true)
	initial := &consentStore{}
	service.WithMCPConsentStore(initial)(fx.svc)
	req := renewalConsentRequest()
	got, nonce, err := fx.svc.ConfirmMCPRenewalConsent(t.Context(), "synthetic-access", "correctpass1", req)
	require.ErrorIs(t, err, repository.ErrMCPConsentUnavailable)
	require.Nil(t, got)
	require.Empty(t, nonce)
	require.Zero(t, initial.calls)

	store := &renewalConsentStore{}
	service.WithMCPRenewalConsentStore(store)(fx.svc)
	authorizeConsent(fx, user)
	got, nonce, err = fx.svc.ConfirmMCPRenewalConsent(t.Context(), "synthetic-access", "correctpass1", req)
	require.NoError(t, err)
	require.NotEmpty(t, nonce)
	require.Equal(t, req.Prior, got.Renewal)
	require.Equal(t, req.Prior, store.prior)
	require.Equal(t, user.ID, store.confirmation.OwnerID)
	require.Equal(t, fixtureLogin, store.confirmation.SessionFamilyID)
	require.Equal(t, user.CredentialVersion, store.confirmation.CredentialVersion)
	require.Equal(t, req.Consent.RoomIDs, store.request.RoomIDs)
	require.Equal(t, req.Consent.GrantExpiresAt.Truncate(time.Microsecond), got.GrantExpiresAt)
	require.Equal(t, 1, store.calls)
	require.Zero(t, initial.calls)
	req.Consent.RoomIDs[0] = "77777777-7777-4777-8777-777777777777"
	require.NotEqual(t, req.Consent.RoomIDs, store.request.RoomIDs)
}

func TestMCPRenewalConsentRejectsPartialAndWrongStoreBinding(t *testing.T) {
	for _, change := range []func(*domain.MCPConsentRenewal){
		func(r *domain.MCPConsentRenewal) { r.PriorGrantID = "" },
		func(r *domain.MCPConsentRenewal) { r.PriorEpoch = 0 },
		func(r *domain.MCPConsentRenewal) { r.PriorEpoch = 1<<63 - 1 },
		func(r *domain.MCPConsentRenewal) { r.PriorVersion = 3 },
	} {
		fx := newServiceFixture(t)
		store := &renewalConsentStore{}
		service.WithMCPRenewalConsentStore(store)(fx.svc)
		req := renewalConsentRequest()
		change(&req.Prior)
		got, nonce, err := fx.svc.ConfirmMCPRenewalConsent(t.Context(), "synthetic-access", "correctpass1", req)
		require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
		require.Nil(t, got)
		require.Empty(t, nonce)
		require.Zero(t, store.calls)
	}
	fx := newServiceFixture(t)
	user := emailFlowUser(t, true)
	store := &renewalConsentStore{wrongResult: true}
	service.WithMCPRenewalConsentStore(store)(fx.svc)
	authorizeConsent(fx, user)
	got, nonce, err := fx.svc.ConfirmMCPRenewalConsent(t.Context(), "synthetic-access", "correctpass1", renewalConsentRequest())
	require.ErrorIs(t, err, repository.ErrMCPConsentUnavailable)
	require.Nil(t, got)
	require.Empty(t, nonce)
}

func TestMCPRenewalConsentSharesExistingPasswordBudget(t *testing.T) {
	fx := newServiceFixture(t)
	user := emailFlowUser(t, true)
	initial, renewal := &consentStore{}, &renewalConsentStore{}
	service.WithMCPConsentStore(initial)(fx.svc)
	service.WithMCPRenewalConsentStore(renewal)(fx.svc)
	fx.repo.EXPECT().GetByEmail(mock.Anything, user.Email).Return(user, nil).Times(3)
	for range 3 {
		_, err := fx.svc.Login(t.Context(), user.Email, "wrongpass1")
		require.ErrorIs(t, err, service.ErrInvalidCredentials)
	}
	authorizeConsent(fx, user)
	_, _, err := fx.svc.ConfirmMCPConsent(t.Context(), "synthetic-access", "wrongpass1", consentRequest())
	require.ErrorIs(t, err, service.ErrInvalidCredentials)
	_, _, err = fx.svc.ConfirmMCPRenewalConsent(t.Context(), "synthetic-access", "wrongpass1", renewalConsentRequest())
	require.ErrorIs(t, err, service.ErrInvalidCredentials)
	got, nonce, err := fx.svc.ConfirmMCPRenewalConsent(t.Context(), "synthetic-access", "correctpass1", renewalConsentRequest())
	require.ErrorIs(t, err, service.ErrLoginRateLimited)
	require.Nil(t, got)
	require.Empty(t, nonce)
	require.Zero(t, initial.calls)
	require.Zero(t, renewal.calls)
}
