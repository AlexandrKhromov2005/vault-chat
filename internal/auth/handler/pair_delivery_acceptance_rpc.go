package handler

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// PairDeliveryAcceptanceRPC is not registered by production Auth. Only explicit
// isolated acceptance listeners may register it with the dedicated ACL.
type PairDeliveryAcceptanceRPC struct {
	pb.UnimplementedPairDeliveryAuthServiceServer
	admission *service.PairDeliveryAdmission
}

func NewPairDeliveryAcceptanceRPC(a *service.PairDeliveryAdmission) *PairDeliveryAcceptanceRPC {
	return &PairDeliveryAcceptanceRPC{admission: a}
}
func pairAdmissionStatus(err error) error {
	switch {
	case errors.Is(err, service.ErrInvalidToken):
		return status.Error(codes.Unauthenticated, "invalid access token")
	case errors.Is(err, service.ErrPairDeliveryAdmissionInvalid):
		return status.Error(codes.PermissionDenied, "pair admission rejected")
	case errors.Is(err, service.ErrPairDeliveryAdmissionLimit):
		return status.Error(codes.ResourceExhausted, "pair admission limit")
	case errors.Is(err, service.ErrKeyPackageNotFound):
		return status.Error(codes.NotFound, "key package unavailable")
	default:
		return status.Error(codes.Unavailable, "pair admission unavailable")
	}
}
func (h *PairDeliveryAcceptanceRPC) IssueTakeChallenge(ctx context.Context, p *pb.PairDeliveryAuthServiceIssueTakeChallengeRequest) (*pb.PairDeliveryAuthServiceIssueTakeChallengeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "chat"); e != nil {
		return nil, e
	}
	if h.admission == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	scope, e := pairdelivery.DecodeScope(p.GetRoomId(), p.GetPeerUserId())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair scope")
	}
	f, e := pairdelivery.DecodeFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	c, e := h.admission.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: p.GetAccessToken(), Room: scope, Intent: pairdelivery.ChallengeIntent{Operation: pairdelivery.Take, Role: pairdelivery.Owner, Fields: f}})
	if e != nil {
		return nil, pairAdmissionStatus(e)
	}
	return &pb.PairDeliveryAuthServiceIssueTakeChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) Take(ctx context.Context, p *pb.PairDeliveryAuthServiceTakeRequest) (*pb.PairDeliveryAuthServiceTakeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "chat"); e != nil {
		return nil, e
	}
	if h.admission == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	scope, e := pairdelivery.DecodeScope(p.GetRoomId(), p.GetPeerUserId())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair scope")
	}
	f, e := pairdelivery.DecodeFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	r, e := h.admission.Take(ctx, pairdelivery.TakeRequest{AccessToken: p.GetAccessToken(), Room: scope, Fields: f, Nonce: n, Signature: s})
	if e != nil {
		return nil, pairAdmissionStatus(e)
	}
	return &pb.PairDeliveryAuthServiceTakeResponse{Result: pairdelivery.EncodeTake(r)}, nil
}
