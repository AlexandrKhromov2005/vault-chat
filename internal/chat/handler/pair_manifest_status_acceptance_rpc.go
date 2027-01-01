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

func (h *PairDeliveryAcceptanceRPC) IssueOwnerManifestStatusChallenge(ctx context.Context, p *pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeRequest) (*pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodeOwnerManifestStatusFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomManifestStatus, service.PairRoomOwner)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.IssueOwnerManifestStatusChallenge(ctx, &pb.PairDeliveryAuthServiceIssueOwnerManifestStatusChallengeRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeOwnerManifestStatusFields(req.Intent)}, grpc.MaxCallRecvMsgSize(4096))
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
	return &pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) ObserveOwnerManifest(ctx context.Context, p *pb.PairDeliveryChatServiceObserveOwnerManifestRequest) (*pb.PairDeliveryChatServiceObserveOwnerManifestResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodeOwnerManifestStatusFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomManifestStatus, service.PairRoomOwner)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.ObserveOwnerManifest(ctx, &pb.PairDeliveryAuthServiceObserveOwnerManifestRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodeOwnerManifestStatusFields(req.Intent), Nonce: n[:], Signature: s[:]}, grpc.MaxCallRecvMsgSize(4096))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	actor, e := pairdelivery.CanonicalUUID(a.room.ActorUserID)
	if e != nil || !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	out, e := pairdelivery.DecodeManifestObservation(resp.GetResult(), req.Intent, req.Room.RoomID, actor, req.Room.PeerUserID)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServiceObserveOwnerManifestResponse{Result: pairdelivery.EncodeManifestObservation(out)}, nil
}
