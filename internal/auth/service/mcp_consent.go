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

// MCPRenewalConsentStore is a separate opt-in trusted Auth-only primitive.
// It creates a nonauthorizing renewal intention, never a new grant.
type MCPRenewalConsentStore interface {
	BeginRenewalConfirmed(context.Context, domain.MCPConsentConfirmation, domain.MCPRenewalConsentRequest) (*domain.MCPPendingConsent, string, error)
}

// WithMCPRenewalConsentStore enables trusted renewal confirmation only.
func WithMCPRenewalConsentStore(store MCPRenewalConsentStore) Option {
	return func(s *Service) { s.mcpRenewalConsent = store }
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
	return s.confirmMCPConsent(ctx, accessToken, password, request, domain.MCPConsentRenewal{}, s.mcpConsent.BeginConfirmed)
}

// ConfirmMCPRenewalConsent verifies the actual current human password in the
// existing login and exact prior grant context. No renewal grant is created;
// only a fresh pending intention can later bind a signed AS renewal proof.
func (s *Service) ConfirmMCPRenewalConsent(ctx context.Context, accessToken, password string, request domain.MCPRenewalConsentRequest) (*domain.MCPPendingConsent, string, error) {
	if s.mcpRenewalConsent == nil {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	prior := request.Prior
	if !consentCanonicalID(prior.PriorGrantID) || prior.PriorEpoch <= 0 || prior.PriorEpoch >= 1<<63-1 || (prior.PriorVersion != 1 && prior.PriorVersion != 2) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	// PostgreSQL stores microsecond timestamps. Never round the owner-approved
	// grant lifetime upward, and require the repository to return this exact expiry.
	consent := request.Consent
	consent.GrantExpiresAt = consent.GrantExpiresAt.Truncate(time.Microsecond)
	return s.confirmMCPConsent(ctx, accessToken, password, consent, prior,
		func(ctx context.Context, confirmation domain.MCPConsentConfirmation, approved domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error) {
			return s.mcpRenewalConsent.BeginRenewalConfirmed(ctx, confirmation, domain.MCPRenewalConsentRequest{Consent: approved, Prior: prior})
		})
}

func (s *Service) confirmMCPConsent(ctx context.Context, accessToken, password string, request domain.MCPConsentRequest, renewal domain.MCPConsentRenewal,
	begin func(context.Context, domain.MCPConsentConfirmation, domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error)) (*domain.MCPPendingConsent, string, error) {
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
	confirmation, err := s.verifyMCPConsentPassword(ctx, accessToken, password)
	if err != nil {
		return nil, "", err
	}
	ownerID, verifiedAt, accessExpiresAt := confirmation.OwnerID, confirmation.PasswordVerifiedAt, confirmation.AccessExpiresAt
	deadline := verifiedAt.Add(30 * time.Second)
	if accessExpiresAt.Before(deadline) {
		deadline = accessExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	intent, nonce, err := begin(ctx, confirmation, request)
	if errors.Is(err, repository.ErrMCPConsentDenied) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	if err != nil {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	if intent == nil || nonce == "" || intent.OwnerID != ownerID || intent.AgentID != request.AgentID || intent.Principal != request.Principal || intent.Scope != request.Scope || !slices.Equal(intent.RoomIDs, request.RoomIDs) || intent.Renewal != renewal || intent.OwnerConfirmationMethod != domain.MCPCurrentPasswordConfirmation || !intent.OwnerConfirmedAt.Equal(intent.CreatedAt) || intent.OwnerPasswordVerifiedAt.IsZero() || intent.OwnerPasswordVerifiedAt.After(intent.OwnerConfirmedAt) || intent.OwnerConfirmedAt.Sub(intent.OwnerPasswordVerifiedAt) >= 30*time.Second {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	if renewal != (domain.MCPConsentRenewal{}) && !intent.GrantExpiresAt.Equal(request.GrantExpiresAt) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	return intent, nonce, nil
}

// verifyMCPConsentPassword is the shared current-password verification path.
// Only the narrow verified identity/time snapshot leaves this function.
func (s *Service) verifyMCPConsentPassword(ctx context.Context, accessToken, password string) (domain.MCPConsentConfirmation, error) {
	if len(accessToken) == 0 || len(accessToken) > jwt.MaxTokenLength || len(password) == 0 || len(password) > maxMCPConsentPasswordBytes {
		return domain.MCPConsentConfirmation{}, ErrInvalidCredentials
	}
	claims, family, err := s.parse(ctx, accessToken, jwt.AccessToken)
	if err != nil {
		return domain.MCPConsentConfirmation{}, ErrInvalidToken
	}
	if !claims.ExpiresAt.After(time.Now()) || !consentCanonicalID(claims.UserID) || !consentCanonicalID(claims.SessionID) || !consentCanonicalID(family) {
		return domain.MCPConsentConfirmation{}, ErrInvalidToken
	}
	user, err := s.repo.GetByID(ctx, claims.UserID)
	if err != nil || user == nil || user.ID != claims.UserID || user.OrdinaryAuthDisabled || user.EmailVerifiedAt == nil || user.CredentialVersion < 0 {
		return domain.MCPConsentConfirmation{}, ErrInvalidCredentials
	}
	ownerID, email, hash, version := user.ID, user.Email, user.PasswordHash, user.CredentialVersion
	sessionID, accessExpiresAt := claims.SessionID, claims.ExpiresAt
	// Reuse the same account budget as Login and EmailChange, not a separate
	// password oracle. The Auth process selects the same shared backend for all
	// replicas; Argon2 slots remain independently bounded.
	if err = s.allowPasswordAttempt(ctx, email); err != nil {
		if errors.Is(err, ErrLoginRateLimited) {
			return domain.MCPConsentConfirmation{}, ErrLoginRateLimited
		}
		return domain.MCPConsentConfirmation{}, repository.ErrMCPConsentUnavailable
	}
	match, err := s.verifyPassword(ctx, password, hash)
	if err != nil {
		if errors.Is(err, ErrPasswordCapacity) {
			return domain.MCPConsentConfirmation{}, ErrPasswordCapacity
		}
		return domain.MCPConsentConfirmation{}, ErrInvalidCredentials // Never expose malformed stored hash text.
	}
	if !match || ctx.Err() != nil {
		return domain.MCPConsentConfirmation{}, ErrInvalidCredentials
	}
	verifiedAt := time.Now().UTC()
	if !accessExpiresAt.After(verifiedAt) {
		return domain.MCPConsentConfirmation{}, ErrInvalidToken
	}
	// Password never leaves this service. The snapshot binds the exact credential
	// version verified above and the active login, so a reset/logout during the
	// hash or lock wait cannot authorize a different/new session.
	return domain.MCPConsentConfirmation{OwnerID: ownerID, SessionID: sessionID, SessionFamilyID: family, CredentialVersion: version, PasswordVerifiedAt: verifiedAt, AccessExpiresAt: accessExpiresAt}, nil
}

func consentCanonicalID(value string) bool {
	canonical, err := validator.CanonicalUserID(value)
	return err == nil && canonical == value
}
