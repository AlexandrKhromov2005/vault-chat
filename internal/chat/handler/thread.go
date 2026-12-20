package handler

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

// threader is the optional thread service of ADR 0017.
type threader interface {
	SendReply(context.Context, string, string, string, string, string, []string) (*domain.Message, error)
	ThreadReplies(context.Context, string, string, string, string, string, int) (*service.ThreadPage, error)
}

// sendReply stores a reply of the verified actor. A service without threads
// refuses it rather than posting it to the main flow of the room.
func (h *GRPCHandler) sendReply(ctx context.Context, actor, token string, req *chatv1.SendMessageRequest) (*domain.Message, error) {
	threads, ok := h.messages.(threader)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "threads unavailable")
	}
	if len(req.GetAttachmentIds()) > 0 {
		// Media verifies the files with the caller's own credential.
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	message, err := threads.SendReply(ctx, actor, req.GetRoomId(), req.GetClientMessageId(), req.GetThreadRootId(), req.GetText(), req.GetAttachmentIds())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return message, nil
}

// ListThreadReplies returns the root and one page of a thread (ADR 0017).
func (h *GRPCHandler) ListThreadReplies(ctx context.Context, req *chatv1.ListThreadRepliesRequest) (*chatv1.ListThreadRepliesResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	threads, ok := h.messages.(threader)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "threads unavailable")
	}
	page, err := threads.ThreadReplies(ctx, actor, req.GetRoomId(), req.GetThreadRootId(), req.GetCursor(), req.GetAfter(), int(req.GetLimit()))
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	response := &chatv1.ListThreadRepliesResponse{Root: messageProto(page.Root), Messages: make([]*chatv1.Message, 0, len(page.Messages)), NextCursor: page.NextCursor}
	for _, message := range page.Messages {
		response.Messages = append(response.Messages, messageProto(message))
	}
	return response, nil
}
