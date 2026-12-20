package handler

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
)

// ListThreadReplies returns the root and one page of a thread (ADR 0017).
func (h *GRPCHandler) ListThreadReplies(context.Context, *chatv1.ListThreadRepliesRequest) (*chatv1.ListThreadRepliesResponse, error) {
	return nil, status.Error(codes.Unimplemented, "threads unavailable")
}
