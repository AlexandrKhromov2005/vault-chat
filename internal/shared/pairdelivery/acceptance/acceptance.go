package acceptance

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// Options is solely for explicitly constructed isolated
// acceptance servers. There is no environment/config switch; ordinary Unary,
// Stream and runtime listeners always deny the entire new namespace. The
// dedicated listener permits only the exact unary methods for its identity.
func Options(c *rpctls.Config) ([]grpc.ServerOption, error) {
	if !c.HasServiceIdentity("auth") && !c.HasServiceIdentity("chat") {
		return nil, errors.New("pair acceptance requires auth/chat mutual TLS")
	}
	return []grpc.ServerOption{c.ServerOption(), grpc.MaxRecvMsgSize(pairdelivery.MaxPublishRPCBytes), grpc.MaxSendMsgSize(pairdelivery.MaxPublishRPCBytes), grpc.UnaryInterceptor(unary(c)), grpc.StreamInterceptor(func(_ any, _ grpc.ServerStream, _ *grpc.StreamServerInfo, _ grpc.StreamHandler) error {
		return status.Error(codes.Unimplemented, "private pair streams disabled")
	})}, nil
}
func unary(c *rpctls.Config) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, i *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		if c == nil || !c.Enabled() {
			return nil, status.Error(codes.Unauthenticated, "RPC TLS required")
		}
		var caller string
		maxBytes := 24 * 1024
		switch i.FullMethod {
		case pb.PairDeliveryAuthService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryAuthService_Take_FullMethodName, pb.PairDeliveryAuthService_IssuePublishChallenge_FullMethodName, pb.PairDeliveryAuthService_IssueReadChallenge_FullMethodName, pb.PairDeliveryAuthService_Read_FullMethodName, pb.PairDeliveryAuthService_IssueAckChallenge_FullMethodName, pb.PairDeliveryAuthService_Ack_FullMethodName, pb.PairDeliveryAuthService_IssueOwnerManifestStatusChallenge_FullMethodName, pb.PairDeliveryAuthService_ObserveOwnerManifest_FullMethodName:
			if c.HasServiceIdentity("auth") {
				caller = "chat"
			}
		case pb.PairDeliveryChatService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryChatService_Take_FullMethodName, pb.PairDeliveryChatService_IssuePublishChallenge_FullMethodName, pb.PairDeliveryChatService_IssueReadChallenge_FullMethodName, pb.PairDeliveryChatService_Read_FullMethodName, pb.PairDeliveryChatService_IssueAckChallenge_FullMethodName, pb.PairDeliveryChatService_Ack_FullMethodName, pb.PairDeliveryChatService_IssueOwnerManifestStatusChallenge_FullMethodName, pb.PairDeliveryChatService_ObserveOwnerManifest_FullMethodName:
			if c.HasServiceIdentity("chat") {
				caller = "gateway"
			}
		case pb.PairDeliveryAuthService_Publish_FullMethodName:
			if c.HasServiceIdentity("auth") {
				caller = "chat"
				maxBytes = pairdelivery.MaxPublishRPCBytes
			}
		case pb.PairDeliveryChatService_Publish_FullMethodName:
			if c.HasServiceIdentity("chat") {
				caller = "gateway"
				maxBytes = pairdelivery.MaxPublishRPCBytes
			}
		}
		if caller == "" {
			return nil, status.Error(codes.Unimplemented, "private pair method unavailable")
		}
		if e := rpctls.RequireVerifiedCaller(ctx, caller); e != nil {
			return nil, e
		}
		if m, ok := req.(proto.Message); ok && proto.Size(m) > maxBytes {
			return nil, status.Error(codes.ResourceExhausted, "private pair request too large")
		}
		resp, err := next(ctx, req)
		if err != nil {
			return nil, err
		}
		maxResponse := 24 * 1024
		if i.FullMethod == pb.PairDeliveryAuthService_Read_FullMethodName || i.FullMethod == pb.PairDeliveryChatService_Read_FullMethodName {
			maxResponse = pairdelivery.MaxPublishRPCBytes
		}
		if m, ok := resp.(proto.Message); ok && proto.Size(m) > maxResponse {
			return nil, status.Error(codes.Internal, "private pair response too large")
		}
		return resp, nil
	}
}
