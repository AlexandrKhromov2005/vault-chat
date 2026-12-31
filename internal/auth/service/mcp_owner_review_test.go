package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const (
	ownerReviewOrigin        = "https://owner.example.test"
	ownerReviewID            = "33333333-3333-4333-8333-333333333333"
	ownerReviewTransaction   = "44444444-4444-4444-8444-444444444444"
	ownerReviewPendingID     = "77777777-7777-4777-8777-777777777777"
	ownerReviewChallenge     = "synthetic-review-challenge"
	ownerReviewPrivateDetail = "synthetic repository private detail"
)

// This fixture can only prepare or read review state. Any accidental ordinary
// claim, password confirmation or cancellation fails the test. The existing
// service fixture's strict token/user/session mocks also reject issuance.
type boundOwnerReviewStore struct {
	t                         *testing.T
	prepare                   func(domain.MCPReviewOwner, string, domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error)
	lookup                    func(domain.MCPReviewOwner, string, string) (*domain.MCPBoundReviewStatus, error)
	prepareCalls, lookupCalls int
}

var _ service.MCPReviewStore = (*boundOwnerReviewStore)(nil)

func (s *boundOwnerReviewStore) Prepare(context.Context, domain.MCPReviewOwner, string, domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error) {
	s.t.Fatal("unexpected ordinary review preparation")
	return nil, "", nil
}
func (s *boundOwnerReviewStore) Claim(context.Context, domain.MCPReviewOwner, string, string, string) (*domain.MCPReviewClaim, error) {
	s.t.Fatal("unexpected review claim")
	return nil, nil
}
func (s *boundOwnerReviewStore) BeginReviewedConfirmed(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) (*domain.MCPPendingConsent, string, error) {
	s.t.Fatal("unexpected pending creation")
	return nil, "", nil
}
func (s *boundOwnerReviewStore) Status(context.Context, domain.MCPReviewOwner, string, string) (*domain.MCPReviewStatus, error) {
	s.t.Fatal("unexpected ordinary review status")
	return nil, nil
}
func (s *boundOwnerReviewStore) Cancel(context.Context, domain.MCPReviewOwner, string, string) error {
	s.t.Fatal("unexpected cancellation")
	return nil
}
func (s *boundOwnerReviewStore) PrepareBound(_ context.Context, owner domain.MCPReviewOwner, origin string, request domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error) {
	s.prepareCalls++
	require.NotNil(s.t, s.prepare, "unexpected bound review preparation")
	return s.prepare(owner, origin, request)
}
func (s *boundOwnerReviewStore) BoundStatus(_ context.Context, owner domain.MCPReviewOwner, origin, id string) (*domain.MCPBoundReviewStatus, error) {
	s.lookupCalls++
	require.NotNil(s.t, s.lookup, "unexpected bound review status")
	return s.lookup(owner, origin, id)
}

func boundOwnerReviewProposal() domain.MCPBoundReviewRequest {
	c := consentRequest()
	return domain.MCPBoundReviewRequest{TransactionID: ownerReviewTransaction, AgentID: c.AgentID, RoomIDs: c.RoomIDs, GrantExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour + 765*time.Nanosecond)}
}

func authorizeBoundOwnerReview(t *testing.T, fx serviceFixture) domain.MCPReviewOwner {
	t.Helper()
	user := emailFlowUser(t, true)
	claims := consentAccessClaims(user)
	fx.tokens.EXPECT().Validate("synthetic-access").Return(claims, nil).Once()
	fx.repo.EXPECT().GetByID(mock.Anything, user.ID).Return(user, nil).Once()
	return domain.MCPReviewOwner{OwnerID: user.ID, SessionID: claims.SessionID, SessionFamilyID: fixtureLogin, CredentialVersion: user.CredentialVersion, AccessExpiresAt: claims.ExpiresAt}
}

func TestMCPBoundReviewPrepareServiceBinding(t *testing.T) {
	cases := []struct {
		name              string
		edit              func(*domain.MCPConsentReview)
		missingChallenge  bool
		storeErr, wantErr error
	}{
		{name: "exact immutable decision"},
		{name: "foreign transaction", edit: func(r *domain.MCPConsentReview) { r.ASTransactionID = ownerReviewPendingID }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "foreign agent", edit: func(r *domain.MCPConsentReview) { r.Request.Consent.AgentID = ownerReviewPendingID }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "different room", edit: func(r *domain.MCPConsentReview) { r.Request.Consent.RoomIDs = []string{ownerReviewPendingID} }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "broader scope", edit: func(r *domain.MCPConsentReview) { r.Request.Consent.Scope = "mcp:write" }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "later expiry", edit: func(r *domain.MCPConsentReview) {
			r.Request.Consent.GrantExpiresAt = r.Request.Consent.GrantExpiresAt.Add(time.Minute)
		}, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "different prior", edit: func(r *domain.MCPConsentReview) { r.Request.Prior = renewalConsentRequest().Prior }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "invalid review ID", edit: func(r *domain.MCPConsentReview) { r.ID = "invalid" }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "missing external issuer", edit: func(r *domain.MCPConsentReview) { r.Request.Consent.Principal.Issuer = "" }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "missing external subject", edit: func(r *domain.MCPConsentReview) { r.Request.Consent.Principal.Subject = "" }, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "missing challenge", missingChallenge: true, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "storage denial", storeErr: fmt.Errorf("%s: %w", ownerReviewPrivateDetail, repository.ErrMCPConsentDenied), wantErr: repository.ErrMCPConsentDenied},
		{name: "storage fault", storeErr: errors.New(ownerReviewPrivateDetail), wantErr: repository.ErrMCPConsentUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newServiceFixture(t)
			wantOwner := authorizeBoundOwnerReview(t, fx)
			p := boundOwnerReviewProposal()
			wantRoom := p.RoomIDs[0]
			principal := consentRequest().Principal
			var stored domain.MCPBoundReviewRequest
			store := &boundOwnerReviewStore{t: t, prepare: func(owner domain.MCPReviewOwner, origin string, got domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error) {
				require.Equal(t, wantOwner, owner)
				require.Equal(t, ownerReviewOrigin, origin)
				require.Equal(t, p.TransactionID, got.TransactionID)
				require.Equal(t, p.AgentID, got.AgentID)
				require.Equal(t, p.RoomIDs, got.RoomIDs)
				require.Equal(t, p.Prior, got.Prior)
				require.Equal(t, p.GrantExpiresAt.Truncate(time.Microsecond), got.GrantExpiresAt)
				stored = got
				if tc.storeErr != nil {
					return nil, "", tc.storeErr
				}
				approved := got.Decision()
				approved.Consent.Principal = principal
				review := &domain.MCPConsentReview{ID: ownerReviewID, ASTransactionID: got.TransactionID, Request: approved, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}
				if tc.edit != nil {
					tc.edit(review)
				}
				challenge := ownerReviewChallenge
				if tc.missingChallenge {
					challenge = ""
				}
				return review, challenge, nil
			}}
			service.WithMCPReviewStore(store)(fx.svc)
			review, challenge, err := fx.svc.PrepareMCPBoundReview(t.Context(), "synthetic-access", ownerReviewOrigin, p)
			require.Equal(t, 1, store.prepareCalls)
			require.Zero(t, store.lookupCalls)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.NotContains(t, err.Error(), ownerReviewPrivateDetail)
				require.Nil(t, review)
				require.Empty(t, challenge)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, review)
			require.Equal(t, ownerReviewChallenge, challenge)
			require.Equal(t, ownerReviewID, review.ID)
			require.Equal(t, p.TransactionID, review.ASTransactionID)
			require.Equal(t, principal, review.Request.Consent.Principal)
			require.Equal(t, "mcp:read", review.Request.Consent.Scope)
			require.Equal(t, p.GrantExpiresAt.Truncate(time.Microsecond), review.Request.Consent.GrantExpiresAt)
			p.RoomIDs[0] = ownerReviewPendingID
			require.Equal(t, []string{wantRoom}, stored.RoomIDs)
			require.Equal(t, []string{wantRoom}, review.Request.Consent.RoomIDs)
		})
	}
}

func TestMCPBoundReviewStatusServiceProjection(t *testing.T) {
	cases := []struct {
		name              string
		result            *domain.MCPBoundReviewStatus
		storeErr, wantErr error
	}{
		{name: "ready", result: &domain.MCPBoundReviewStatus{State: "ready"}},
		{name: "claimed", result: &domain.MCPBoundReviewStatus{State: "claimed"}},
		{name: "password evidence only", result: &domain.MCPBoundReviewStatus{State: "password_verified"}},
		{name: "expired", result: &domain.MCPBoundReviewStatus{State: "expired"}},
		{name: "cancelled", result: &domain.MCPBoundReviewStatus{State: "cancelled"}},
		{name: "pending opaque ID", result: &domain.MCPBoundReviewStatus{State: "pending", PendingID: ownerReviewPendingID}},
		{name: "missing pending ID", result: &domain.MCPBoundReviewStatus{State: "pending"}, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "malformed pending ID", result: &domain.MCPBoundReviewStatus{State: "pending", PendingID: "synthetic-not-an-id"}, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "proof is not pending", result: &domain.MCPBoundReviewStatus{State: "password_verified", PendingID: ownerReviewPendingID}, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "connected not a review state", result: &domain.MCPBoundReviewStatus{State: "connected", PendingID: ownerReviewPendingID}, wantErr: repository.ErrMCPConsentUnavailable},
		{name: "missing storage result", wantErr: repository.ErrMCPConsentUnavailable},
		{name: "storage denial", storeErr: fmt.Errorf("%s: %w", ownerReviewPrivateDetail, repository.ErrMCPConsentDenied), wantErr: repository.ErrMCPConsentDenied},
		{name: "storage fault", storeErr: errors.New(ownerReviewPrivateDetail), wantErr: repository.ErrMCPConsentUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newServiceFixture(t)
			wantOwner := authorizeBoundOwnerReview(t, fx)
			store := &boundOwnerReviewStore{t: t, lookup: func(owner domain.MCPReviewOwner, origin, id string) (*domain.MCPBoundReviewStatus, error) {
				require.Equal(t, wantOwner, owner)
				require.Equal(t, ownerReviewOrigin, origin)
				require.Equal(t, ownerReviewID, id)
				return tc.result, tc.storeErr
			}}
			service.WithMCPReviewStore(store)(fx.svc)
			got, err := fx.svc.MCPBoundReviewStatus(t.Context(), "synthetic-access", ownerReviewOrigin, ownerReviewID)
			require.Equal(t, 1, store.lookupCalls)
			require.Zero(t, store.prepareCalls)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.NotContains(t, err.Error(), ownerReviewPrivateDetail)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.result, got)
		})
	}
}

func TestMCPBoundReviewRejectsInvalidRequestBeforeOwnerLookup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*domain.MCPBoundReviewRequest)
		origin string
	}{
		{"foreign transaction shape", func(p *domain.MCPBoundReviewRequest) { p.TransactionID = "invalid" }, ownerReviewOrigin},
		{"invalid agent", func(p *domain.MCPBoundReviewRequest) { p.AgentID = "invalid" }, ownerReviewOrigin},
		{"empty rooms", func(p *domain.MCPBoundReviewRequest) { p.RoomIDs = nil }, ownerReviewOrigin},
		{"malformed room", func(p *domain.MCPBoundReviewRequest) { p.RoomIDs = []string{"invalid"} }, ownerReviewOrigin},
		{"partial prior", func(p *domain.MCPBoundReviewRequest) { p.Prior.PriorEpoch = 1 }, ownerReviewOrigin},
		{"zero expiry", func(p *domain.MCPBoundReviewRequest) { p.GrantExpiresAt = time.Time{} }, ownerReviewOrigin},
		{"overlong origin", func(*domain.MCPBoundReviewRequest) {}, strings.Repeat("x", 513)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newServiceFixture(t)
			store := &boundOwnerReviewStore{t: t}
			service.WithMCPReviewStore(store)(fx.svc)
			p := boundOwnerReviewProposal()
			tc.edit(&p)
			got, challenge, err := fx.svc.PrepareMCPBoundReview(t.Context(), "synthetic-access", tc.origin, p)
			require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
			require.Nil(t, got)
			require.Empty(t, challenge)
			require.Zero(t, store.prepareCalls)
			require.Zero(t, store.lookupCalls)
		})
	}
}

func TestMCPBoundReviewRejectsInvalidOwnerBeforeStore(t *testing.T) {
	for _, tc := range []struct {
		name            string
		edit            func(*domain.User, *jwt.Claims)
		loadUser        bool
		inactiveSession bool
		want            error
	}{
		{"wrong token type", func(_ *domain.User, c *jwt.Claims) { c.TokenType = jwt.RefreshToken }, false, false, service.ErrInvalidToken},
		{"expired token", func(_ *domain.User, c *jwt.Claims) { c.ExpiresAt = time.Now().Add(-time.Second) }, false, false, service.ErrInvalidToken},
		{"inactive family", func(_ *domain.User, c *jwt.Claims) { c.SessionID = ownerReviewPendingID }, false, true, service.ErrInvalidToken},
		{"unverified human", func(u *domain.User, _ *jwt.Claims) { u.EmailVerifiedAt = nil }, true, false, service.ErrInvalidCredentials},
		{"credentialless agent", func(u *domain.User, _ *jwt.Claims) { u.OrdinaryAuthDisabled = true }, true, false, service.ErrInvalidCredentials},
		{"foreign account result", func(u *domain.User, _ *jwt.Claims) { u.ID = ownerReviewPendingID }, true, false, service.ErrInvalidCredentials},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newServiceFixture(t)
			user := emailFlowUser(t, true)
			claims := consentAccessClaims(user)
			tc.edit(user, claims)
			fx.tokens.EXPECT().Validate("synthetic-access").Return(claims, nil).Once()
			if tc.inactiveSession {
				fx.sessions.EXPECT().ActiveFamily(mock.Anything, claims.UserID, claims.SessionID).Return("", nil).Once()
			}
			if tc.loadUser {
				fx.repo.EXPECT().GetByID(mock.Anything, claims.UserID).Return(user, nil).Once()
			}
			store := &boundOwnerReviewStore{t: t}
			service.WithMCPReviewStore(store)(fx.svc)
			got, err := fx.svc.MCPBoundReviewStatus(t.Context(), "synthetic-access", ownerReviewOrigin, ownerReviewID)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, got)
			require.Zero(t, store.prepareCalls)
			require.Zero(t, store.lookupCalls)
		})
	}
}
