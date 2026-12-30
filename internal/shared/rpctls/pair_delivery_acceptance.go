package rpctls

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
)

// PairDeliveryAcceptanceOptions is solely for explicitly constructed isolated
// acceptance servers. There is no environment/config switch; ordinary Unary,
// Stream and runtime listeners always deny the entire new namespace. The
// dedicated listener permits only the two exact unary methods for its identity.
func (c *Config) PairDeliveryAcceptanceOptions() ([]grpc.ServerOption, error) {
	if c == nil || !c.Enabled() || (c.service != "auth" && c.service != "chat") {
		return nil, errors.New("pair acceptance requires auth/chat mutual TLS")
	}
	return []grpc.ServerOption{c.ServerOption(), grpc.MaxRecvMsgSize(24 * 1024), grpc.MaxSendMsgSize(24 * 1024), grpc.UnaryInterceptor(c.pairAcceptanceUnary()), grpc.StreamInterceptor(func(_ any, _ grpc.ServerStream, _ *grpc.StreamServerInfo, _ grpc.StreamHandler) error {
		return status.Error(codes.Unimplemented, "private pair streams disabled")
	})}, nil
}
func (c *Config) pairAcceptanceUnary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, i *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		if c == nil || !c.Enabled() {
			return nil, status.Error(codes.Unauthenticated, "RPC TLS required")
		}
		var caller string
		switch i.FullMethod {
		case pb.PairDeliveryAuthService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryAuthService_Take_FullMethodName:
			if c.service == "auth" {
				caller = "chat"
			}
		case pb.PairDeliveryChatService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryChatService_Take_FullMethodName:
			if c.service == "chat" {
				caller = "gateway"
			}
		}
		if caller == "" {
			return nil, status.Error(codes.Unimplemented, "private pair method unavailable")
		}
		if e := RequireVerifiedCaller(ctx, caller); e != nil {
			return nil, e
		}
		return next(ctx, req)
	}
}
