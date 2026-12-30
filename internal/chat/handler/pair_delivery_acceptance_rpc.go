package handler

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// PairDeliveryAcceptanceRPC is an isolated opt-in adapter. No production
// service constructor, public Gateway route or ordinary server registers it.
type PairDeliveryAcceptanceRPC struct {
	pb.UnimplementedPairDeliveryChatServiceServer
	chat *GRPCHandler
	auth pb.PairDeliveryAuthServiceClient
}

func NewPairDeliveryAcceptanceRPC(h *GRPCHandler, a pb.PairDeliveryAuthServiceClient) *PairDeliveryAcceptanceRPC {
	return &PairDeliveryAcceptanceRPC{chat: h, auth: a}
}
func pairAuthRPCStatus(err error) error {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied, codes.NotFound, codes.ResourceExhausted, codes.InvalidArgument:
		return status.Error(status.Code(err), "pair admission rejected")
	default:
		return status.Error(codes.Unavailable, "pair admission unavailable")
	}
}
func (h *PairDeliveryAcceptanceRPC) IssueTakeChallenge(ctx context.Context, p *pb.PairDeliveryChatServiceIssueTakeChallengeRequest) (*pb.PairDeliveryChatServiceIssueTakeChallengeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	f, e := pairdelivery.DecodeFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomTake, service.PairRoomOwner)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(pairdelivery.ChallengeIntent{Operation: pairdelivery.Take, Role: pairdelivery.Owner, Fields: f})
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.IssueTakeChallenge(ctx, &pb.PairDeliveryAuthServiceIssueTakeChallengeRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeFields(req.Intent.Fields)}, grpc.MaxCallRecvMsgSize(4096))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	actor, e := pairdelivery.CanonicalUUID(a.room.ActorUserID)
	if e != nil || !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	c, e := pairdelivery.DecodeChallenge(resp.GetChallenge(), req.Room.RoomID, actor, req.Room.PeerUserID)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServiceIssueTakeChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) Take(ctx context.Context, p *pb.PairDeliveryChatServiceTakeRequest) (*pb.PairDeliveryChatServiceTakeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	f, e := pairdelivery.DecodeFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	a, e := h.chat.reservePairRoomTakeFromGateway(ctx, p.GetRoomId(), f, n, s)
	if e != nil {
		return nil, e
	}
	req, e := a.takeRequest()
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.Take(ctx, &pb.PairDeliveryAuthServiceTakeRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeFields(req.Fields), Nonce: req.Nonce[:], Signature: req.Signature[:]}, grpc.MaxCallRecvMsgSize(20*1024))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	if !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	r, e := pairdelivery.DecodeTake(resp.GetResult(), req.Room, req.Fields)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServiceTakeResponse{Result: pairdelivery.EncodeTake(r)}, nil
}
