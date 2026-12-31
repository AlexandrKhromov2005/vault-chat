package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

// MCPReviewStore is a separate internal opt-in for one-use owner review.
// No public adapter is wired. A public adapter must require shared password
// admission across every Auth replica, and enforce the browser CSRF boundary.
type MCPReviewStore interface {
	Prepare(context.Context, domain.MCPReviewOwner, string, domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error)
	Claim(context.Context, domain.MCPReviewOwner, string, string, string) (*domain.MCPReviewClaim, error)
	BeginReviewedConfirmed(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) (*domain.MCPPendingConsent, string, error)
	Status(context.Context, domain.MCPReviewOwner, string, string) (*domain.MCPReviewStatus, error)
	Cancel(context.Context, domain.MCPReviewOwner, string, string) error
}

// WithMCPReviewStore enables only the trusted internal owner review flow.
func WithMCPReviewStore(store MCPReviewStore) Option {
	return func(s *Service) { s.mcpReview = store }
}

// PrepareMCPReview records the exact server-reviewed intention without
// creating a pending consent or grant. A future owner-facing caller must
// show the snapshot; it must not silently submit a password afterward.
func (s *Service) PrepareMCPReview(ctx context.Context, accessToken, origin string, request domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error) {
	if s.mcpReview == nil {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	if len(origin) > 512 || !boundedReviewRequest(request) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	request.Consent.RoomIDs = append([]string(nil), request.Consent.RoomIDs...)
	request.Consent.GrantExpiresAt = request.Consent.GrantExpiresAt.Truncate(time.Microsecond)
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return nil, "", err
	}
	review, challenge, err := s.mcpReview.Prepare(ctx, owner, origin, request)
	if err != nil {
		return nil, "", reviewServiceError(err)
	}
	if review == nil || review.ASTransactionID != "" || !consentCanonicalID(review.ID) || challenge == "" || !sameReviewRequest(review.Request, request) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	return review, challenge, nil
}

// PrepareMCPBoundReview is an internal nonauthorizing owner operation; no
// adapter exposes it. The ordinary signed access token is independently
// checked before the repository derives the external principal. Password
// confirmation is intentionally not enabled for these bound reviews yet.
func (s *Service) PrepareMCPBoundReview(ctx context.Context, accessToken, origin string, request domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error) {
	store, ok := s.mcpReview.(interface {
		PrepareBound(context.Context, domain.MCPReviewOwner, string, domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error)
	})
	if !ok {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	decision := request.Decision()
	if len(origin) > 512 || !consentCanonicalID(request.TransactionID) || !boundedReviewRequest(decision) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	request.RoomIDs = append([]string(nil), request.RoomIDs...)
	request.GrantExpiresAt = request.GrantExpiresAt.Truncate(time.Microsecond)
	decision.Consent.GrantExpiresAt = request.GrantExpiresAt
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return nil, "", err
	}
	review, challenge, err := store.PrepareBound(ctx, owner, origin, request)
	if err != nil {
		return nil, "", reviewServiceError(err)
	}
	if review == nil || !consentCanonicalID(review.ID) || review.ASTransactionID != request.TransactionID || challenge == "" || !boundedReviewRequest(review.Request) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	principal := review.Request.Consent.Principal
	if principal.Issuer == "" || principal.Subject == "" || principal.ClientID == "" || principal.Resource == "" {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	decision.Consent.Principal = principal
	if !sameReviewRequest(review.Request, decision) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	return review, challenge, nil
}

// VerifyMCPBoundReviewPassword is an internal nonauthorizing operation only.
// It burns an exact bound challenge before the shared current-password check;
// it records narrow evidence, never pending consent, a grant or token.
func (s *Service) VerifyMCPBoundReviewPassword(ctx context.Context, accessToken, password, origin, reviewID, challenge string) error {
	store, ok := s.mcpReview.(interface {
		ClaimBound(context.Context, domain.MCPReviewOwner, string, string, string) (*domain.MCPReviewClaim, error)
		RecordBoundPasswordProof(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) error
	})
	if !ok {
		return repository.ErrMCPConsentUnavailable
	}
	return s.withVerifiedBoundReviewPassword(ctx, accessToken, password, origin, reviewID, challenge, store.ClaimBound, store.RecordBoundPasswordProof)
}

// ConfirmMCPBoundReviewToPending is an explicit internal owner request. It
// claims before password work, uses the same shared verifier, then atomically
// records proof and nonauthorizing pending state. No service/wire endpoint
// exposes it, and the result is only the opaque current owner's pending ID.
func (s *Service) ConfirmMCPBoundReviewToPending(ctx context.Context, accessToken, password, origin, reviewID, challenge string) (*domain.MCPBoundReviewStatus, error) {
	store, ok := s.mcpReview.(interface {
		ClaimBound(context.Context, domain.MCPReviewOwner, string, string, string) (*domain.MCPReviewClaim, error)
		BeginBoundPendingConfirmed(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) (string, error)
	})
	if !ok {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return s.confirmBoundReview(ctx, accessToken, password, origin, reviewID, challenge, store.ClaimBound, store.BeginBoundPendingConfirmed)
}

// confirmMCPBoundInitialReviewToPending is used only by the restricted owner
// facade. The repository checks the immutable prior before claiming.
func (s *Service) confirmMCPBoundInitialReviewToPending(ctx context.Context, accessToken, password, origin, reviewID, challenge string) (*domain.MCPBoundReviewStatus, error) {
	store, ok := s.mcpReview.(interface {
		ClaimBoundInitial(context.Context, domain.MCPReviewOwner, string, string, string) (*domain.MCPReviewClaim, error)
		BeginBoundPendingConfirmed(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) (string, error)
	})
	if !ok {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return s.confirmBoundReview(ctx, accessToken, password, origin, reviewID, challenge, store.ClaimBoundInitial, store.BeginBoundPendingConfirmed)
}

type boundReviewClaimFunc func(context.Context, domain.MCPReviewOwner, string, string, string) (*domain.MCPReviewClaim, error)
type boundPendingFunc func(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) (string, error)

func (s *Service) confirmBoundReview(ctx context.Context, accessToken, password, origin, reviewID, challenge string, claimFn boundReviewClaimFunc, begin boundPendingFunc) (*domain.MCPBoundReviewStatus, error) {
	var pendingID string
	err := s.withVerifiedBoundReviewPassword(ctx, accessToken, password, origin, reviewID, challenge, claimFn, func(ctx context.Context, confirmation domain.MCPConsentConfirmation, claim domain.MCPReviewClaim) error {
		id, err := begin(ctx, confirmation, claim)
		if err != nil {
			return err
		}
		if !consentCanonicalID(id) {
			return repository.ErrMCPConsentUnavailable
		}
		pendingID = id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &domain.MCPBoundReviewStatus{State: "pending", PendingID: pendingID}, nil
}

func (s *Service) withVerifiedBoundReviewPassword(ctx context.Context, accessToken, password, origin, reviewID, challenge string, claimFn boundReviewClaimFunc, write func(context.Context, domain.MCPConsentConfirmation, domain.MCPReviewClaim) error) error {
	if _, ok := s.passwordBudget.(*repository.PasswordBudget); !ok {
		return repository.ErrMCPConsentUnavailable
	}
	if len(password) == 0 || len(password) > maxMCPConsentPasswordBytes {
		return ErrInvalidCredentials
	}
	if len(origin) > 512 || !consentCanonicalID(reviewID) || len(challenge) > 128 || challenge == "" {
		return repository.ErrMCPConsentDenied
	}
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return err
	}
	claim, err := claimFn(ctx, owner, origin, reviewID, challenge)
	if err != nil {
		return reviewServiceError(err)
	}
	if claim == nil || claim.ID != reviewID || claim.Origin != origin || claim.Digest == ([32]byte{}) || !consentCanonicalID(claim.ASTransactionID) || claim.BoundClaimedAt.IsZero() || !boundedReviewRequest(claim.Request) {
		return repository.ErrMCPConsentUnavailable
	}
	confirmation, err := s.verifyMCPConsentPassword(ctx, accessToken, password)
	if err != nil {
		return err
	}
	if confirmation.OwnerID != owner.OwnerID || confirmation.SessionID != owner.SessionID || confirmation.SessionFamilyID != owner.SessionFamilyID || confirmation.CredentialVersion != owner.CredentialVersion {
		return repository.ErrMCPConsentDenied
	}
	deadline := confirmation.PasswordVerifiedAt.Add(30 * time.Second)
	if confirmation.AccessExpiresAt.Before(deadline) {
		deadline = confirmation.AccessExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err = write(ctx, confirmation, *claim); err != nil {
		return reviewServiceError(err)
	}
	return nil
}

// ConfirmMCPReviewedConsent accepts only an opaque one-use review identifier,
// challenge and actual current password, not a second mutable room/AS body.
// Claim happens before password work. The exact reviewed snapshot returned
// by trusted storage is rechecked transactionally when storing pending.
// This is current-password confirmation, not MFA or a grant. The raw pending
// nonce returned here is for trusted Auth composition only; never browser UI.
func (s *Service) ConfirmMCPReviewedConsent(ctx context.Context, accessToken, password, origin, reviewID, challenge string) (*domain.MCPPendingConsent, string, error) {
	if s.mcpReview == nil {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	if len(password) == 0 || len(password) > maxMCPConsentPasswordBytes {
		return nil, "", ErrInvalidCredentials
	}
	if len(origin) > 512 || !consentCanonicalID(reviewID) || len(challenge) > 128 || challenge == "" {
		return nil, "", repository.ErrMCPConsentDenied
	}
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return nil, "", err
	}
	claim, err := s.mcpReview.Claim(ctx, owner, origin, reviewID, challenge)
	if err != nil {
		return nil, "", reviewServiceError(err)
	}
	if claim == nil || claim.ID != reviewID || claim.Origin != origin || claim.Digest == ([32]byte{}) || claim.ASTransactionID != "" || !claim.BoundClaimedAt.IsZero() || !boundedReviewRequest(claim.Request) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	// The common password path independently checks the active access login,
	// current account/hash/version and existing password budget. A password
	// failure burns this claim; the owner can explicitly cancel/review again.
	// No retry of the password or unknown result is implied.
	reviewed := *claim
	intent, nonce, err := s.confirmMCPConsent(ctx, accessToken, password, reviewed.Request.Consent, reviewed.Request.Prior,
		func(ctx context.Context, confirmation domain.MCPConsentConfirmation, approved domain.MCPConsentRequest) (*domain.MCPPendingConsent, string, error) {
			if confirmation.OwnerID != owner.OwnerID || confirmation.SessionFamilyID != owner.SessionFamilyID ||
				confirmation.CredentialVersion != owner.CredentialVersion {
				return nil, "", repository.ErrMCPConsentDenied
			}
			reviewed.Request.Consent = approved
			return s.mcpReview.BeginReviewedConfirmed(ctx, confirmation, reviewed)
		})
	if err != nil {
		return nil, "", err
	}
	if !intent.GrantExpiresAt.Equal(reviewed.Request.Consent.GrantExpiresAt) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	return intent, nonce, nil
}

// MCPReviewStatus reads only the current owner's exact review progress. The
// browser must use this rather than automatically retry a lost confirmation.
func (s *Service) MCPReviewStatus(ctx context.Context, accessToken, origin, reviewID string) (*domain.MCPReviewStatus, error) {
	if s.mcpReview == nil {
		return nil, repository.ErrMCPConsentUnavailable
	}
	if len(origin) > 512 || !consentCanonicalID(reviewID) {
		return nil, repository.ErrMCPConsentDenied
	}
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	status, err := s.mcpReview.Status(ctx, owner, origin, reviewID)
	if err != nil {
		return nil, reviewServiceError(err)
	}
	if status == nil {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return status, nil
}

// MCPBoundReviewStatus is internal and nonauthorizing. No wire adapter
// exposes it, and ordinary owner status never accepts a bound review ID.
func (s *Service) MCPBoundReviewStatus(ctx context.Context, accessToken, origin, reviewID string) (*domain.MCPBoundReviewStatus, error) {
	store, ok := s.mcpReview.(interface {
		BoundStatus(context.Context, domain.MCPReviewOwner, string, string) (*domain.MCPBoundReviewStatus, error)
	})
	if !ok {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return s.boundReviewStatus(ctx, accessToken, origin, reviewID, store.BoundStatus)
}

func (s *Service) mcpBoundInitialReviewStatus(ctx context.Context, accessToken, origin, reviewID string) (*domain.MCPBoundReviewStatus, error) {
	store, ok := s.mcpReview.(interface {
		BoundInitialStatus(context.Context, domain.MCPReviewOwner, string, string) (*domain.MCPBoundReviewStatus, error)
	})
	if !ok {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return s.boundReviewStatus(ctx, accessToken, origin, reviewID, store.BoundInitialStatus)
}

func (s *Service) boundReviewStatus(ctx context.Context, accessToken, origin, reviewID string, lookup func(context.Context, domain.MCPReviewOwner, string, string) (*domain.MCPBoundReviewStatus, error)) (*domain.MCPBoundReviewStatus, error) {
	if len(origin) > 512 || !consentCanonicalID(reviewID) {
		return nil, repository.ErrMCPConsentDenied
	}
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	status, err := lookup(ctx, owner, origin, reviewID)
	if err != nil {
		return nil, reviewServiceError(err)
	}
	if status == nil {
		return nil, repository.ErrMCPConsentUnavailable
	}
	switch status.State {
	case "ready", "claimed", "password_verified", "expired", "cancelled":
		if status.PendingID == "" {
			return status, nil
		}
	case "pending":
		if consentCanonicalID(status.PendingID) {
			return status, nil
		}
	}
	return nil, repository.ErrMCPConsentUnavailable
}

// CancelMCPReview cancels only the current owner's unfinished review. A
// separately committed pending consent or grant has its own cancellation.
func (s *Service) CancelMCPReview(ctx context.Context, accessToken, origin, reviewID string) error {
	if s.mcpReview == nil {
		return repository.ErrMCPConsentUnavailable
	}
	if len(origin) > 512 || !consentCanonicalID(reviewID) {
		return repository.ErrMCPConsentDenied
	}
	owner, err := s.reviewOwner(ctx, accessToken)
	if err != nil {
		return err
	}
	if err = s.mcpReview.Cancel(ctx, owner, origin, reviewID); err != nil {
		return reviewServiceError(err)
	}
	return nil
}

func (s *Service) reviewOwner(ctx context.Context, token string) (domain.MCPReviewOwner, error) {
	var owner domain.MCPReviewOwner
	if len(token) == 0 || len(token) > jwt.MaxTokenLength {
		return owner, ErrInvalidToken
	}
	claims, family, err := s.parse(ctx, token, jwt.AccessToken)
	if err != nil || !claims.ExpiresAt.After(time.Now()) || !consentCanonicalID(claims.UserID) || !consentCanonicalID(claims.SessionID) || !consentCanonicalID(family) {
		return owner, ErrInvalidToken
	}
	user, err := s.repo.GetByID(ctx, claims.UserID)
	if err != nil || user == nil || user.ID != claims.UserID || user.OrdinaryAuthDisabled || user.EmailVerifiedAt == nil || user.CredentialVersion < 0 {
		return owner, ErrInvalidCredentials
	}
	return domain.MCPReviewOwner{OwnerID: user.ID, SessionID: claims.SessionID, SessionFamilyID: family,
		CredentialVersion: user.CredentialVersion, AccessExpiresAt: claims.ExpiresAt}, nil
}

func boundedReviewRequest(r domain.MCPReviewRequest) bool {
	c, p := r.Consent, r.Prior
	if len(c.RoomIDs) < 1 || len(c.RoomIDs) > 32 || !consentCanonicalID(c.AgentID) || c.Scope != "mcp:read" ||
		len(c.Principal.Issuer) > 512 || len(c.Principal.Resource) > 512 || len(c.Principal.Subject) > 256 || len(c.Principal.ClientID) > 256 || c.GrantExpiresAt.IsZero() {
		return false
	}
	for _, room := range c.RoomIDs {
		if !consentCanonicalID(room) {
			return false
		}
	}
	return p == (domain.MCPConsentRenewal{}) || (consentCanonicalID(p.PriorGrantID) && p.PriorEpoch > 0 &&
		p.PriorEpoch < 1<<63-1 && (p.PriorVersion == 1 || p.PriorVersion == 2))
}

func sameReviewRequest(a, b domain.MCPReviewRequest) bool {
	return a.Prior == b.Prior && a.Consent.AgentID == b.Consent.AgentID && a.Consent.Principal == b.Consent.Principal &&
		a.Consent.Scope == b.Consent.Scope && slices.Equal(a.Consent.RoomIDs, b.Consent.RoomIDs) && a.Consent.GrantExpiresAt.Equal(b.Consent.GrantExpiresAt)
}

func reviewServiceError(err error) error {
	if errors.Is(err, repository.ErrMCPConsentDenied) {
		return repository.ErrMCPConsentDenied
	}
	return repository.ErrMCPConsentUnavailable
}
