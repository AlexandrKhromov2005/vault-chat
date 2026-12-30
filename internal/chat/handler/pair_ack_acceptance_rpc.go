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

func (h *PairDeliveryAcceptanceRPC) IssueAckChallenge(ctx context.Context, p *pb.PairDeliveryChatServiceIssueAckChallengeRequest) (*pb.PairDeliveryChatServiceIssueAckChallengeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodeAckFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomAck, service.PairRoomRecipient)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.IssueAckChallenge(ctx, &pb.PairDeliveryAuthServiceIssueAckChallengeRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeAckFields(req.Intent)}, grpc.MaxCallRecvMsgSize(4096))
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
	return &pb.PairDeliveryChatServiceIssueAckChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) Ack(ctx context.Context, p *pb.PairDeliveryChatServiceAckRequest) (*pb.PairDeliveryChatServiceAckResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodeAckFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	inner, e := pairdelivery.DecodeRecipientSignature(p.GetRecipientSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid recipient signature")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomAck, service.PairRoomRecipient)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.Ack(ctx, &pb.PairDeliveryAuthServiceAckRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeAckFields(req.Intent), Nonce: n[:], Signature: s[:], RecipientSignature: inner[:]}, grpc.MaxCallRecvMsgSize(4096))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	actor, e := pairdelivery.CanonicalUUID(a.room.ActorUserID)
	if e != nil || !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	out, e := pairdelivery.DecodeAckReceipt(resp.GetReceipt(), req.Intent, inner, req.Room.RoomID, req.Room.PeerUserID, actor)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServiceAckResponse{Receipt: pairdelivery.EncodeAckReceipt(out)}, nil
}
