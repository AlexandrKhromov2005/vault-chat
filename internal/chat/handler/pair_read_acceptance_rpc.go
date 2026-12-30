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

func (h *PairDeliveryAcceptanceRPC) IssueReadChallenge(ctx context.Context, p *pb.PairDeliveryChatServiceIssueReadChallengeRequest) (*pb.PairDeliveryChatServiceIssueReadChallengeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodeReadFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomRead, service.PairRoomRecipient)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.IssueReadChallenge(ctx, &pb.PairDeliveryAuthServiceIssueReadChallengeRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeReadFields(req.Intent)}, grpc.MaxCallRecvMsgSize(4096))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	actor, e := pairdelivery.CanonicalUUID(a.room.ActorUserID)
	if e != nil || !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	c, e := pairdelivery.DecodeChallenge(resp.GetChallenge(), req.Room.RoomID, req.Room.PeerUserID, actor)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServiceIssueReadChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) Read(ctx context.Context, p *pb.PairDeliveryChatServiceReadRequest) (*pb.PairDeliveryChatServiceReadResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodeReadFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomRead, service.PairRoomRecipient)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.Read(ctx, &pb.PairDeliveryAuthServiceReadRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeReadFields(req.Intent), Nonce: n[:], Signature: s[:]}, grpc.MaxCallRecvMsgSize(pairdelivery.MaxPublishRPCBytes))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	actor, e := pairdelivery.CanonicalUUID(a.room.ActorUserID)
	if e != nil || !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	out, e := pairdelivery.DecodeReadResponse(resp.GetResult(), req.Intent, req.Room.RoomID, req.Room.PeerUserID, actor)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServiceReadResponse{Result: pairdelivery.EncodeReadResponse(out)}, nil
}
