package handler

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

func (h *PairDeliveryAcceptanceRPC) IssuePublishChallenge(ctx context.Context, p *pb.PairDeliveryAuthServiceIssuePublishChallengeRequest) (*pb.PairDeliveryAuthServiceIssuePublishChallengeResponse, error) {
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
	i, e := pairdelivery.DecodePublishFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	c, e := h.admission.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: p.GetAccessToken(), Room: scope, Intent: i})
	if e != nil {
		return nil, pairAdmissionStatus(e)
	}
	return &pb.PairDeliveryAuthServiceIssuePublishChallengeResponse{Challenge: pairdelivery.EncodeChallenge(c)}, nil
}
func (h *PairDeliveryAcceptanceRPC) Publish(ctx context.Context, p *pb.PairDeliveryAuthServicePublishRequest) (*pb.PairDeliveryAuthServicePublishResponse, error) {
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
	i, e := pairdelivery.DecodePublishFields(p.GetFields())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair fields")
	}
	n, s, e := pairdelivery.DecodeProof(p.GetNonce(), p.GetSignature())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair proof")
	}
	a, e := pairdelivery.DecodePublishArtifacts(p.GetArtifacts())
	if e != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid pair artifacts")
	}
	out, e := h.admission.Publish(ctx, pairdelivery.PublishRequest{AccessToken: p.GetAccessToken(), Room: scope, Intent: i, Nonce: n, Signature: s, Artifacts: a})
	if e != nil {
		return nil, pairAdmissionStatus(e)
	}
	return &pb.PairDeliveryAuthServicePublishResponse{Receipt: pairdelivery.EncodePublishReceipt(out)}, nil
}
