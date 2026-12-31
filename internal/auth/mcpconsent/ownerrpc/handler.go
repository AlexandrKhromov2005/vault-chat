// Package ownerrpc is the unregistered private Gateway->Auth owner review
// boundary. It does not expose a public route, AS or credential provisioning.
package ownerrpc

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/ownerwire"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// Handler reuses the Auth-owned verified review facade, whose constructor
// requires the shared password budget. No DB or issuer becomes a Gateway input.
type Handler struct {
	authv1.UnimplementedMCPOwnerReviewServiceServer
	owner *service.MCPReviewOwnerEndpoint
}

func NewHandler(owner *service.MCPReviewOwnerEndpoint) (*Handler, error) {
	if owner == nil {
		return nil, errors.New("MCP owner review endpoint required")
	}
	return &Handler{owner: owner}, nil
}

func invalidRequest() error {
	return status.Error(codes.InvalidArgument, "invalid owner review request")
}
func unavailable() error { return status.Error(codes.Unavailable, "owner review unavailable") }
func ownerStatus(err error) error {
	switch {
	case errors.Is(err, service.ErrInvalidToken):
		return status.Error(codes.Unauthenticated, "owner review authentication required")
	case errors.Is(err, service.ErrInvalidCredentials), errors.Is(err, repository.ErrMCPConsentDenied):
		return status.Error(codes.PermissionDenied, "owner review denied")
	case errors.Is(err, service.ErrLoginRateLimited):
		return status.Error(codes.ResourceExhausted, "owner review rate limited")
	default:
		return unavailable()
	}
}

// Guard checks the real workload certificate independently of the method
// interceptor, before request parsing. Explicit fields are the only user
// credential/Origin inputs; forwarded identity metadata is never trusted.
func guard(ctx context.Context, req proto.Message) error {
	if err := rpctls.RequireVerifiedCaller(ctx, "gateway"); err != nil {
		return err
	}
	if !ownerwire.ValidEnvelope(req) {
		return invalidRequest()
	}
	for _, key := range []string{"authorization", "cookie", "origin", "x-user-id", "x-service-identity", "x-spiffe-id", "forwarded", "x-forwarded-host", "x-forwarded-proto"} {
		if len(metadata.ValueFromIncomingContext(ctx, key)) != 0 {
			return invalidRequest()
		}
	}
	return nil
}

func (h *Handler) PrepareOwnerReview(ctx context.Context, req *authv1.PrepareOwnerReviewRequest) (*authv1.PrepareOwnerReviewResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	if !ownerwire.ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) {
		return nil, invalidRequest()
	}
	proposal, ok := ownerwire.DecodeSnapshot(req.GetSnapshot())
	if !ok {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	review, challenge, err := h.owner.PrepareMCPReview(ctx, req.GetAccessToken(), req.GetOrigin(), proposal)
	if err != nil {
		return nil, ownerStatus(err)
	}
	if ctx.Err() != nil || review == nil || !ownerwire.ValidID(review.ID) || !ownerwire.ValidChallenge(challenge) {
		return nil, unavailable()
	}
	created, expires := timestamppb.New(review.CreatedAt), timestamppb.New(review.ExpiresAt)
	if !ownerwire.ValidReviewTimes(created, expires, review.Request.Consent.GrantExpiresAt) {
		return nil, unavailable()
	}
	snapshot := ownerwire.EncodeSnapshot(review.Request)
	if _, ok = ownerwire.DecodeSnapshot(snapshot); !ok {
		return nil, unavailable()
	}
	out := &authv1.PrepareOwnerReviewResponse{ReviewId: review.ID, Snapshot: snapshot, CreatedAt: created, ExpiresAt: expires, Challenge: challenge}
	if !ownerwire.ValidEnvelope(out) {
		return nil, unavailable()
	}
	return out, nil
}

func (h *Handler) ConfirmOwnerReview(ctx context.Context, req *authv1.ConfirmOwnerReviewRequest) (*authv1.ConfirmOwnerReviewResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	if !ownerwire.ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) || !ownerwire.ValidID(req.GetReviewId()) || !ownerwire.ValidChallenge(req.GetChallenge()) || len(req.GetPassword()) == 0 || len(req.GetPassword()) > 128 {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := h.owner.ConfirmMCPReviewForOwner(ctx, req.GetAccessToken(), req.GetPassword(), req.GetOrigin(), req.GetReviewId(), req.GetChallenge())
	if err != nil {
		return nil, ownerStatus(err)
	}
	// No password, challenge, bearer, nonce or arbitrary user data in this
	// response. An ambiguous timeout is resolved through explicit status.
	if ctx.Err() != nil || result == nil || !ownerwire.ValidStatus(result.State, result.PendingID, true) {
		return nil, unavailable()
	}
	return &authv1.ConfirmOwnerReviewResponse{State: result.State, PendingId: result.PendingID}, nil
}

func (h *Handler) GetOwnerReviewStatus(ctx context.Context, req *authv1.GetOwnerReviewStatusRequest) (*authv1.GetOwnerReviewStatusResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	if !ownerwire.ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) || !ownerwire.ValidID(req.GetReviewId()) {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := h.owner.MCPReviewStatus(ctx, req.GetAccessToken(), req.GetOrigin(), req.GetReviewId())
	if err != nil {
		return nil, ownerStatus(err)
	}
	if ctx.Err() != nil || result == nil || !ownerwire.ValidStatus(result.State, result.PendingID, false) {
		return nil, unavailable()
	}
	return &authv1.GetOwnerReviewStatusResponse{State: result.State, PendingId: result.PendingID}, nil
}

func (h *Handler) CancelOwnerReview(ctx context.Context, req *authv1.CancelOwnerReviewRequest) (*authv1.CancelOwnerReviewResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	if !ownerwire.ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) || !ownerwire.ValidID(req.GetReviewId()) {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := h.owner.CancelMCPReview(ctx, req.GetAccessToken(), req.GetOrigin(), req.GetReviewId()); err != nil {
		return nil, ownerStatus(err)
	}
	if ctx.Err() != nil {
		return nil, unavailable()
	}
	return &authv1.CancelOwnerReviewResponse{}, nil
}

func (h *Handler) PrepareBoundOwnerReview(ctx context.Context, req *authv1.PrepareBoundOwnerReviewRequest) (*authv1.PrepareBoundOwnerReviewResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	decision, ok := ownerwire.DecodeBoundPrepare(req)
	if !ok {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	review, challenge, err := h.owner.PrepareMCPBoundInitialReview(ctx, req.GetAccessToken(), req.GetOrigin(), decision)
	if err != nil {
		return nil, ownerStatus(err)
	}
	if ctx.Err() != nil || review == nil {
		return nil, unavailable()
	}
	out := &authv1.PrepareBoundOwnerReviewResponse{TransactionId: review.ASTransactionID, ReviewId: review.ID, Snapshot: ownerwire.EncodeSnapshot(review.Request), CreatedAt: timestamppb.New(review.CreatedAt), ExpiresAt: timestamppb.New(review.ExpiresAt), Challenge: challenge}
	if _, _, ok = ownerwire.DecodeBoundReview(out, decision); !ok {
		return nil, unavailable()
	}
	return out, nil
}

func (h *Handler) ConfirmBoundOwnerReview(ctx context.Context, req *authv1.ConfirmBoundOwnerReviewRequest) (*authv1.ConfirmBoundOwnerReviewResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	if !ownerwire.ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) || !ownerwire.ValidID(req.GetReviewId()) || !ownerwire.ValidChallenge(req.GetChallenge()) || len(req.GetPassword()) == 0 || len(req.GetPassword()) > 128 {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := h.owner.ConfirmMCPBoundInitialReview(ctx, req.GetAccessToken(), req.GetPassword(), req.GetOrigin(), req.GetReviewId(), req.GetChallenge())
	if err != nil {
		return nil, ownerStatus(err)
	}
	if ctx.Err() != nil || result == nil || !ownerwire.ValidBoundStatus(result.State, result.PendingID, true) {
		return nil, unavailable()
	}
	return &authv1.ConfirmBoundOwnerReviewResponse{State: result.State, PendingId: result.PendingID}, nil
}

func (h *Handler) GetBoundOwnerReviewStatus(ctx context.Context, req *authv1.GetBoundOwnerReviewStatusRequest) (*authv1.GetBoundOwnerReviewStatusResponse, error) {
	if err := guard(ctx, req); err != nil {
		return nil, err
	}
	if !ownerwire.ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) || !ownerwire.ValidID(req.GetReviewId()) {
		return nil, invalidRequest()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := h.owner.MCPBoundInitialReviewStatus(ctx, req.GetAccessToken(), req.GetOrigin(), req.GetReviewId())
	if err != nil {
		return nil, ownerStatus(err)
	}
	if ctx.Err() != nil || result == nil || !ownerwire.ValidBoundStatus(result.State, result.PendingID, false) {
		return nil, unavailable()
	}
	return &authv1.GetBoundOwnerReviewStatusResponse{State: result.State, PendingId: result.PendingID}, nil
}
