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

func (h *PairDeliveryAcceptanceRPC) IssuePublishChallenge(ctx context.Context, p *pb.PairDeliveryChatServiceIssuePublishChallengeRequest) (*pb.PairDeliveryChatServiceIssuePublishChallengeResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodePublishFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomPublish, service.PairRoomOwner)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.IssuePublishChallenge(ctx, &pb.PairDeliveryAuthServiceIssuePublishChallengeRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodePublishFields(req.Intent)}, grpc.MaxCallRecvMsgSize(4096))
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
	return &pb.PairDeliveryChatServiceIssuePublishChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) Publish(ctx context.Context, p *pb.PairDeliveryChatServicePublishRequest) (*pb.PairDeliveryChatServicePublishResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "gateway"); e != nil {
		return nil, e
	}
	if h.chat == nil || h.auth == nil {
		return nil, status.Error(codes.Unimplemented, "private pair admission unavailable")
	}
	if !pairdelivery.CleanMessage(p) {
		return nil, status.Error(codes.InvalidArgument, "invalid pair request")
	}
	i, e := pairdelivery.DecodePublishFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	artifacts, e := pairdelivery.DecodePublishArtifacts(p.GetArtifacts())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair artifacts")
	}
	// PUBLISH has its own Auth proof/action limits; it does not reserve TAKE
	// capacity again. Re-derive actual room membership even for exact retry.
	a, e := h.chat.authorizePairRoomFromGateway(ctx, p.GetRoomId(), service.PairRoomPublish, service.PairRoomOwner)
	if e != nil {
		return nil, e
	}
	req, e := a.challengeRequest(i)
	if e != nil {
		return nil, e
	}
	resp, e := h.auth.Publish(ctx, &pb.PairDeliveryAuthServicePublishRequest{AccessToken: req.AccessToken, RoomId: req.Room.RoomID.String(), PeerUserId: req.Room.PeerUserID.String(), Fields: pairdelivery.EncodePublishFields(req.Intent), Nonce: n[:], Signature: s[:], Artifacts: pairdelivery.EncodePublishArtifacts(artifacts)}, grpc.MaxCallSendMsgSize(pairdelivery.MaxPublishRPCBytes), grpc.MaxCallRecvMsgSize(4096))
	if e != nil {
		return nil, pairAuthRPCStatus(e)
	}
	if !pairdelivery.CleanMessage(resp) {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	r, e := pairdelivery.DecodePublishReceipt(resp.GetReceipt(), req.Intent)
	if e != nil {
		return nil, status.Error(codes.Internal, "invalid pair response")
	}
	return &pb.PairDeliveryChatServicePublishResponse{Receipt: pairdelivery.EncodePublishReceipt(r)}, nil
}
