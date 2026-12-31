package ownerreview

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/ownerwire"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// RPCBackend is the Gateway-side restricted private Auth owner review client.
// It owns only a mandatory mTLS connection; it has no Auth database access,
// ordinary generic Auth client or external AS credential.
type RPCBackend struct {
	conn   *grpc.ClientConn
	client authv1.MCPOwnerReviewServiceClient
}

var _ Backend = (*RPCBackend)(nil)

// NewRPCBackend creates an unregistered backend with no plaintext fallback
// or configured retry policy. Callers own Close and must mount the HTTP
// adapter only in a separately approved deployment.
func NewRPCBackend(cfg *rpctls.Config, address string) (*RPCBackend, error) {
	if cfg == nil || address == "" {
		return nil, errors.New("private owner review RPC dependencies required")
	}
	conn, err := cfg.DialRequired(address, "auth")
	if err != nil {
		return nil, err
	}
	return &RPCBackend{conn: conn, client: authv1.NewMCPOwnerReviewServiceClient(conn)}, nil
}

func (b *RPCBackend) Close() error { return b.conn.Close() }

func rpcContext(ctx context.Context) context.Context {
	return metadata.NewOutgoingContext(ctx, metadata.MD{})
}
func rpcLimits() []grpc.CallOption {
	return []grpc.CallOption{grpc.MaxCallRecvMsgSize(ownerwire.MaxWireBytes), grpc.MaxCallSendMsgSize(ownerwire.MaxWireBytes)}
}
func rpcError(err error) error {
	switch status.Code(err) {
	case codes.Unauthenticated:
		return service.ErrInvalidToken
	case codes.InvalidArgument, codes.PermissionDenied:
		return repository.ErrMCPConsentDenied
	case codes.ResourceExhausted:
		return service.ErrLoginRateLimited
	default:
		return repository.ErrMCPConsentUnavailable
	}
}

func (b *RPCBackend) PrepareMCPReview(ctx context.Context, token, origin string, proposal domain.MCPReviewRequest) (*domain.MCPConsentReview, string, error) {
	req := &authv1.PrepareOwnerReviewRequest{AccessToken: token, Origin: origin, Snapshot: ownerwire.EncodeSnapshot(proposal)}
	if !ownerwire.ValidEnvelope(req) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	out, err := b.client.PrepareOwnerReview(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return nil, "", rpcError(err)
	}
	if !ownerwire.ValidEnvelope(out) || !ownerwire.ValidID(out.GetReviewId()) || !ownerwire.ValidChallenge(out.GetChallenge()) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	approved, ok := ownerwire.DecodeSnapshot(out.GetSnapshot())
	if !ok || !ownerwire.ValidReviewTimes(out.GetCreatedAt(), out.GetExpiresAt(), approved.Consent.GrantExpiresAt) {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	// The HTTP adapter additionally compares this exact snapshot to the
	// user's proposed decision before presenting it to the browser.
	return &domain.MCPConsentReview{ID: out.GetReviewId(), Request: approved, CreatedAt: out.GetCreatedAt().AsTime(), ExpiresAt: out.GetExpiresAt().AsTime()}, out.GetChallenge(), nil
}

func (b *RPCBackend) ConfirmMCPReviewForOwner(ctx context.Context, token, password, origin, id, challenge string) (*domain.MCPReviewStatus, error) {
	req := &authv1.ConfirmOwnerReviewRequest{AccessToken: token, Origin: origin, ReviewId: id, Challenge: challenge, Password: password}
	if !ownerwire.ValidEnvelope(req) {
		return nil, repository.ErrMCPConsentDenied
	}
	out, err := b.client.ConfirmOwnerReview(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return nil, rpcError(err)
	}
	if !ownerwire.ValidEnvelope(out) || !ownerwire.ValidStatus(out.GetState(), out.GetPendingId(), true) {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return &domain.MCPReviewStatus{State: out.GetState(), PendingID: out.GetPendingId()}, nil
}

func (b *RPCBackend) MCPReviewStatus(ctx context.Context, token, origin, id string) (*domain.MCPReviewStatus, error) {
	req := &authv1.GetOwnerReviewStatusRequest{AccessToken: token, Origin: origin, ReviewId: id}
	if !ownerwire.ValidEnvelope(req) {
		return nil, repository.ErrMCPConsentDenied
	}
	out, err := b.client.GetOwnerReviewStatus(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return nil, rpcError(err)
	}
	if !ownerwire.ValidEnvelope(out) || !ownerwire.ValidStatus(out.GetState(), out.GetPendingId(), false) {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return &domain.MCPReviewStatus{State: out.GetState(), PendingID: out.GetPendingId()}, nil
}

func (b *RPCBackend) CancelMCPReview(ctx context.Context, token, origin, id string) error {
	req := &authv1.CancelOwnerReviewRequest{AccessToken: token, Origin: origin, ReviewId: id}
	if !ownerwire.ValidEnvelope(req) {
		return repository.ErrMCPConsentDenied
	}
	out, err := b.client.CancelOwnerReview(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return rpcError(err)
	}
	if !ownerwire.ValidEnvelope(out) {
		return repository.ErrMCPConsentUnavailable
	}
	return nil
}

// PrepareMCPBoundInitialReview is the private typed client only. No HTTP
// route invokes it until separately reviewed owner interaction is wired.
func (b *RPCBackend) PrepareMCPBoundInitialReview(ctx context.Context, token, origin string, proposal domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, error) {
	if proposal.Prior != (domain.MCPConsentRenewal{}) {
		return nil, "", repository.ErrMCPConsentDenied
	}
	req := &authv1.PrepareBoundOwnerReviewRequest{AccessToken: token, Origin: origin, TransactionId: proposal.TransactionID, AgentId: proposal.AgentID, RoomIds: append([]string(nil), proposal.RoomIDs...), GrantExpiresAt: timestamppb.New(proposal.GrantExpiresAt)}
	decision, ok := ownerwire.DecodeBoundPrepare(req)
	if !ok {
		return nil, "", repository.ErrMCPConsentDenied
	}
	out, err := b.client.PrepareBoundOwnerReview(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return nil, "", rpcError(err)
	}
	review, challenge, ok := ownerwire.DecodeBoundReview(out, decision)
	if !ok {
		return nil, "", repository.ErrMCPConsentUnavailable
	}
	return review, challenge, nil
}

func (b *RPCBackend) ConfirmMCPBoundInitialReview(ctx context.Context, token, password, origin, id, challenge string) (*domain.MCPBoundReviewStatus, error) {
	req := &authv1.ConfirmBoundOwnerReviewRequest{AccessToken: token, Origin: origin, ReviewId: id, Challenge: challenge, Password: password}
	if !ownerwire.ValidEnvelope(req) || !ownerwire.ValidTokenOrigin(token, origin) || !ownerwire.ValidID(id) || !ownerwire.ValidChallenge(challenge) || len(password) == 0 || len(password) > 128 {
		return nil, repository.ErrMCPConsentDenied
	}
	out, err := b.client.ConfirmBoundOwnerReview(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return nil, rpcError(err)
	}
	if !ownerwire.ValidEnvelope(out) || !ownerwire.ValidBoundStatus(out.GetState(), out.GetPendingId(), true) {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return &domain.MCPBoundReviewStatus{State: out.GetState(), PendingID: out.GetPendingId()}, nil
}

func (b *RPCBackend) MCPBoundInitialReviewStatus(ctx context.Context, token, origin, id string) (*domain.MCPBoundReviewStatus, error) {
	req := &authv1.GetBoundOwnerReviewStatusRequest{AccessToken: token, Origin: origin, ReviewId: id}
	if !ownerwire.ValidEnvelope(req) || !ownerwire.ValidTokenOrigin(token, origin) || !ownerwire.ValidID(id) {
		return nil, repository.ErrMCPConsentDenied
	}
	out, err := b.client.GetBoundOwnerReviewStatus(rpcContext(ctx), req, rpcLimits()...)
	if err != nil {
		return nil, rpcError(err)
	}
	if !ownerwire.ValidEnvelope(out) || !ownerwire.ValidBoundStatus(out.GetState(), out.GetPendingId(), false) {
		return nil, repository.ErrMCPConsentUnavailable
	}
	return &domain.MCPBoundReviewStatus{State: out.GetState(), PendingID: out.GetPendingId()}, nil
}
