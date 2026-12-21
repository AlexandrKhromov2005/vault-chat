package handler

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// SendMessage derives the sender from Auth before storage checks membership.
// A thread root makes the message a reply in that thread (ADR 0017).
func (h *GRPCHandler) SendMessage(ctx context.Context, req *chatv1.SendMessageRequest) (*chatv1.SendMessageResponse, error) {
	actor, token, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetThreadRootId() != "" {
		message, err := h.sendReply(ctx, actor, token, req)
		if err != nil {
			return nil, err
		}
		return &chatv1.SendMessageResponse{Message: messageProto(message)}, nil
	}
	var message *domain.Message
	if len(req.GetAttachmentIds()) > 0 {
		sender, ok := h.messages.(interface {
			SendAttachments(context.Context, string, string, string, string, []string) (*domain.Message, error)
		})
		if !ok {
			return nil, status.Error(codes.Unavailable, "media unavailable")
		}
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
		message, err = sender.SendAttachments(ctx, actor, req.GetRoomId(), req.GetClientMessageId(), req.GetText(), req.GetAttachmentIds())
	} else {
		message, err = h.messages.SendMessage(ctx, actor, req.GetRoomId(), req.GetClientMessageId(), req.GetText())
	}
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.SendMessageResponse{Message: messageProto(message)}, nil
}

// SendEncryptedMessage stores a validated opaque envelope under the verified actor.
func (h *GRPCHandler) SendEncryptedMessage(ctx context.Context, req *chatv1.SendEncryptedMessageRequest) (*chatv1.SendEncryptedMessageResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	message, err := h.messages.SendEncryptedMessage(ctx, actor, req.GetRoomId(), req.GetClientMessageId(), req.GetEnvelope())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.SendEncryptedMessageResponse{Message: messageProto(message)}, nil
}

// ListMessages authenticates every page, including empty pages. A catch-up
// position selects oldest-first messages after it instead of older history.
func (h *GRPCHandler) ListMessages(ctx context.Context, req *chatv1.ListMessagesRequest) (*chatv1.ListMessagesResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	page, err := h.messages.History(ctx, actor, req.GetRoomId(), req.GetCursor(), req.GetAfter(), int(req.GetLimit()))
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	response := &chatv1.ListMessagesResponse{Messages: make([]*chatv1.Message, 0, len(page.Messages)), NextCursor: page.NextCursor}
	for _, message := range page.Messages {
		response.Messages = append(response.Messages, messageProto(message))
	}
	return response, nil
}

// SearchMessages authenticates every page before delegating member-authorized
// plaintext search. Encrypted rooms are rejected by the service.
func (h *GRPCHandler) SearchMessages(ctx context.Context, req *chatv1.SearchMessagesRequest) (*chatv1.SearchMessagesResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	page, err := h.messages.SearchMessages(ctx, actor, req.GetRoomId(), req.GetQuery(), req.GetMode(), req.GetCursor(), int(req.GetLimit()))
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	response := &chatv1.SearchMessagesResponse{Messages: make([]*chatv1.Message, 0, len(page.Messages)), NextCursor: page.NextCursor}
	for _, message := range page.Messages {
		response.Messages = append(response.Messages, messageProto(message))
	}
	return response, nil
}

// SetReaction puts or removes the verified actor's reaction (ADR 0015).
func (h *GRPCHandler) SetReaction(ctx context.Context, req *chatv1.SetReactionRequest) (*chatv1.SetReactionResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	setter, ok := h.messages.(interface {
		SetReaction(context.Context, string, string, string, string, bool) (*domain.MessageReactions, error)
	})
	if !ok {
		return nil, status.Error(codes.Unimplemented, "reactions unavailable")
	}
	result, err := setter.SetReaction(ctx, actor, req.GetRoomId(), req.GetMessageId(), req.GetReaction(), req.GetReacted())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.SetReactionResponse{MessageId: result.MessageID, Reactions: reactionsProto(result.Counts), ReactionsVersion: result.Version}, nil
}

// reactionsProto converts reaction counts to their wire form, nil for none.
func reactionsProto(counts []domain.ReactionCount) []*chatv1.ReactionCount {
	if len(counts) == 0 {
		return nil
	}
	out := make([]*chatv1.ReactionCount, len(counts))
	for i, count := range counts {
		out[i] = &chatv1.ReactionCount{Reaction: string(count.Reaction), Count: count.Count, Me: count.Me}
	}
	return out
}

// editor is the optional edit service of ADR 0016.
type editor interface {
	EditMessage(context.Context, string, string, string, string, int64) (*domain.Message, error)
	DeleteMessage(context.Context, string, string, string) (*domain.Message, error)
}

// EditMessage replaces the text of the caller's message from a revision.
func (h *GRPCHandler) EditMessage(ctx context.Context, req *chatv1.EditMessageRequest) (*chatv1.EditMessageResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	edits, ok := h.messages.(editor)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "message edits unavailable")
	}
	message, err := edits.EditMessage(ctx, actor, req.GetRoomId(), req.GetMessageId(), req.GetText(), req.GetRevision())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.EditMessageResponse{Message: messageProto(message)}, nil
}

// DeleteMessage leaves a tombstone of a message.
func (h *GRPCHandler) DeleteMessage(ctx context.Context, req *chatv1.DeleteMessageRequest) (*chatv1.DeleteMessageResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	edits, ok := h.messages.(editor)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "message edits unavailable")
	}
	message, err := edits.DeleteMessage(ctx, actor, req.GetRoomId(), req.GetMessageId())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.DeleteMessageResponse{Message: messageProto(message)}, nil
}

func messageProto(message *domain.Message) *chatv1.Message {
	return &chatv1.Message{Id: message.ID, RoomId: message.RoomID, SenderId: message.SenderID, ClientMessageId: message.ClientID, Text: message.Text, CreatedAt: timestamppb.New(message.CreatedAt), Sequence: message.Sequence, AttachmentIds: message.AttachmentIDs, EncryptedEnvelope: message.EncryptedEnvelope,
		Reactions: reactionsProto(message.Reactions), ReactionsVersion: message.ReactionsVersion, Revision: message.Revision,
		EditedAt: optionalTime(message.EditedAt), DeletedAt: optionalTime(message.DeletedAt),
		ThreadRootId: message.ThreadRootID, ReplyCount: message.ReplyCount, LastReplySequence: message.LastReplySequence, LastReplyAt: optionalTime(message.LastReplyAt)}
}

// optionalTime leaves an unset time out of the wire form.
func optionalTime(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}
