package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const maxMCPConsentPasswordBytes = 128

// MCPConsentStore creates only a nonauthorizing, immutable pending owner
// intention after a current password verification. Storage independently
// checks family/credential version and freshness under the Auth session lock.
type MCPConsentStore interface {
	BeginConfirmed(context.Context, domain.MCPConsentConfirmation, domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error)
}

// WithMCPConsentStore enables the internal owner confirmation primitive, not
// an HTTP/RPC route, external AS binding or grant issuance.
func WithMCPConsentStore(store MCPConsentStore) Option {
	return func(s *Service) { s.mcpConsent = store }
}

// ConfirmMCPConsent is a password reauthentication for an exact, explicitly
// approved pending intention, NOT MFA or a grant. A future owner-facing caller
// must show this immutable request before explicit confirmation and enforce
// CSRF/transport/rate-control; no public adapter is wired here.
func (s *Service) ConfirmMCPConsent(ctx context.Context, accessToken, password string, request domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error) {
	if s.mcpConsent == nil {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	if len(accessToken) == 0 || len(accessToken) > jwt.MaxTokenLength || len(password) == 0 || len(password) > maxMCPConsentPasswordBytes {
		return nil, "", ErrInvalidCredentials
	}
	// Bound and copy the exact intent before password work. The Auth repository
	// remains the authoritative validator of the principal/ownership/room set.
	if len(request.RoomIDs) < 1 || len(request.RoomIDs) > 32 || len(request.AgentID) != 36 || request.Scope != "mcp:read" ||
		len(request.Principal.Issuer) > 512 || len(request.Principal.Resource) > 512 || len(request.Principal.Subject) > 256 || len(request.Principal.ClientID) > 256 || request.GrantExpiresAt.IsZero() {
		return nil, "", repository.ErrMCPConsentDenied
	}
	request.RoomIDs = append([]string(nil), request.RoomIDs...)
	for _, room := range request.RoomIDs {
		if len(room) != 36 {
			return nil, "", repository.ErrMCPConsentDenied
		}
	}
	claims, family, err := s.parse(ctx, accessToken, jwt.AccessToken)
	if err != nil {
		return nil, "", ErrInvalidToken
	}
	if !claims.ExpiresAt.After(time.Now()) || !consentCanonicalID(claims.UserID) || !consentCanonicalID(claims.SessionID) || !consentCanonicalID(family) {
		return nil, "", ErrInvalidToken
	}
	user, err := s.repo.GetByID(ctx, claims.UserID)
	if err != nil || user == nil || user.ID != claims.UserID || user.OrdinaryAuthDisabled || user.EmailVerifiedAt == nil || user.CredentialVersion < 0 {
		return nil, "", ErrInvalidCredentials
	}
	ownerID, email, hash, version := user.ID, user.Email, user.PasswordHash, user.CredentialVersion
	sessionID, accessExpiresAt := claims.SessionID, claims.ExpiresAt
	// Reuse the same account budget as Login and EmailChange, not a separate
	// password oracle. Existing memory limiter is per replica; public activation
	// requires reviewed cross-replica rate control. Argon2 slots remain bounded.
	if err = s.allowPasswordAttempt(ctx, email); err != nil {
		if errors.Is(err, ErrLoginRateLimited) {
			return nil, "", ErrLoginRateLimited
		}
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	match, err := s.verifyPassword(ctx, password, hash)
	if err != nil {
		if errors.Is(err, ErrPasswordCapacity) {
			return nil, "", ErrPasswordCapacity
		}
		return nil, "", ErrInvalidCredentials // Never expose malformed stored hash text.
	}
	if !match || ctx.Err() != nil {
		return nil, "", ErrInvalidCredentials
	}
	verifiedAt := time.Now().UTC()
	if !accessExpiresAt.After(verifiedAt) {
		return nil, "", ErrInvalidToken
	}
	// Password never leaves this service. The snapshot binds the exact credential
	// version verified above and the active login, so a reset/logout during the
	// hash or lock wait cannot authorize a different/new session.
	confirmation := domain.MCPConsentConfirmation{OwnerID: ownerID, SessionID: sessionID, SessionFamilyID: family, CredentialVersion: version, PasswordVerifiedAt: verifiedAt, AccessExpiresAt: accessExpiresAt}
	deadline := verifiedAt.Add(30 * time.Second)
	if accessExpiresAt.Before(deadline) {
		deadline = accessExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	intent, nonce, err := s.mcpConsent.BeginConfirmed(ctx, confirmation, request)
	if errors.Is(err, repository.ErrMCPConsentDenied) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	if err != nil {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	if intent == nil || nonce == "" || intent.OwnerID != ownerID || intent.AgentID != request.AgentID || intent.Principal != request.Principal || intent.Scope != request.Scope || !slices.Equal(intent.RoomIDs, request.RoomIDs) || intent.OwnerConfirmationMethod != domain.MCPCurrentPasswordConfirmation || !intent.OwnerConfirmedAt.Equal(intent.CreatedAt) || intent.OwnerPasswordVerifiedAt.IsZero() || intent.OwnerPasswordVerifiedAt.After(intent.OwnerConfirmedAt) || intent.OwnerConfirmedAt.Sub(intent.OwnerPasswordVerifiedAt) >= 30*time.Second {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	return intent, nonce, nil
}

func consentCanonicalID(value string) bool {
	canonical, err := validator.CanonicalUserID(value)
	return err == nil && canonical == value
}
