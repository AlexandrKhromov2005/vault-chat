package service

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
)

// MCPReviewOwnerEndpoint is a restricted Auth-side facade for the owner
// adapter. It reuses existing methods and exposes no raw pending nonce or
// grant. Future private RPC transport must authenticate the gateway caller.
// This type does not register a public endpoint or activate an external AS.
type MCPReviewOwnerEndpoint struct{ auth *Service }

// NewMCPReviewOwnerEndpoint refuses process-local or unavailable password
// admission. The public route must not be enabled until all Auth replicas
// use the same writable, durable Auth primary and the private RPC is wired.
func NewMCPReviewOwnerEndpoint(ctx context.Context, auth *Service) (*MCPReviewOwnerEndpoint, error) {
	if auth == nil || auth.mcpReview == nil {
		return nil, repository.ErrMCPConsentUnavailable
	}
	shared, ok := auth.passwordBudget.(*repository.PasswordBudget)
	if !ok || shared.Check(ctx) != nil {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return &MCPReviewOwnerEndpoint{auth: auth}, nil
}

func (e *MCPReviewOwnerEndpoint) PrepareMCPReview(ctx context.Context, token, origin string, req domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error) {
	return e.auth.PrepareMCPReview(ctx, token, origin, req)
}

// ConfirmMCPReviewForOwner returns only the exact pending ID. The raw
// pending nonce is never sent to the Gateway/browser. Until a separately
// verified Auth→AS transaction binding exists, this pending intent is
// deliberately nonauthorizing and expires normally.
func (e *MCPReviewOwnerEndpoint) ConfirmMCPReviewForOwner(ctx context.Context, token, password, origin, id, challenge string) (*domain.MCPReviewStatus, error) {
	pending, _, err := e.auth.ConfirmMCPReviewedConsent(ctx, token, password, origin, id, challenge)
	if err != nil {
		return nil, err
	}
	if pending == nil || !consentCanonicalID(pending.ID) {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return &domain.MCPReviewStatus{State: "pending", PendingID: pending.ID}, nil
}

func (e *MCPReviewOwnerEndpoint) MCPReviewStatus(ctx context.Context, token, origin, id string) (*domain.MCPReviewStatus, error) {
	return e.auth.MCPReviewStatus(ctx, token, origin, id)
}

func (e *MCPReviewOwnerEndpoint) CancelMCPReview(ctx context.Context, token, origin, id string) error {
	return e.auth.CancelMCPReview(ctx, token, origin, id)
}

// PrepareMCPBoundInitialReview derives the verified AS principal in Auth.
func (e *MCPReviewOwnerEndpoint) PrepareMCPBoundInitialReview(ctx context.Context, token, origin string, req domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error) {
	if req.Prior != (domain.MCPConsentRenewal{}) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	return e.auth.PrepareMCPBoundReview(ctx, token, origin, req)
}

func (e *MCPReviewOwnerEndpoint) ConfirmMCPBoundInitialReview(ctx context.Context, token, password, origin, id, challenge string) (*domain.MCPBoundReviewStatus, error) {
	return e.auth.confirmMCPBoundInitialReviewToPending(ctx, token, password, origin, id, challenge)
}

func (e *MCPReviewOwnerEndpoint) MCPBoundInitialReviewStatus(ctx context.Context, token, origin, id string) (*domain.MCPBoundReviewStatus, error) {
	return e.auth.mcpBoundInitialReviewStatus(ctx, token, origin, id)
}
