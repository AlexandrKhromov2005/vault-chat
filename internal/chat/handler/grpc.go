// Package handler exposes Chat operations with identity verification through Auth.
package handler

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/database"
)

// RoomService is the room business logic consumed by the gRPC handler.
type RoomService interface {
	GetOrCreateDirect(context.Context, string, string) (*domain.Room, error)
	GetOrCreateEncryptedDirect(context.Context, string, string) (*domain.Room, error)
	CreateChannel(context.Context, string, string, bool) (*domain.Room, error)
	CreateEncryptedChannel(context.Context, string, string, bool) (*domain.Room, error)
	GetRoom(context.Context, string, string) (*domain.Room, error)
	ListRooms(context.Context, string, string, int) (*service.RoomPage, error)
	AddMember(context.Context, string, string, string) error
	SetMemberRole(context.Context, string, string, string, string) (bool, error)
	ListMembers(context.Context, string, string, string, int) (*service.MemberPage, error)
	RemoveMember(context.Context, string, string, string) error
	LeaveRoom(context.Context, string, string) error
}

// MessageService is the message business logic consumed by the gRPC handler.
type MessageService interface {
	SendMessage(context.Context, string, string, string, string) (*domain.Message, error)
	SendEncryptedMessage(context.Context, string, string, string, []byte) (*domain.Message, error)
	History(context.Context, string, string, string, string, int) (*service.MessagePage, error)
	SearchMessages(context.Context, string, string, string, chatv1.SearchMatchMode, string, int) (*service.MessagePage, error)
}

// IdentityClient is the authenticated Auth directory consumed by Chat.
type IdentityClient interface {
	ValidateToken(context.Context, *authv1.ValidateTokenRequest, ...grpc.CallOption) (*authv1.ValidateTokenResponse, error)
	GetUser(context.Context, *authv1.GetUserRequest, ...grpc.CallOption) (*authv1.GetUserResponse, error)
}

// GRPCHandler derives the actor from a verified token, never a user ID header.
type GRPCHandler struct {
	chatv1.UnimplementedChatServiceServer
	rooms    RoomService
	messages MessageService
	auth     IdentityClient
	logger   *slog.Logger
}

// NewGRPCHandler binds Chat business logic and the Auth RPC client.
func NewGRPCHandler(rooms RoomService, messages MessageService, auth IdentityClient, logger *slog.Logger) *GRPCHandler {
	return &GRPCHandler{rooms: rooms, messages: messages, auth: auth, logger: logger}
}

func bearerCredential(ctx context.Context) (string, bool) {
	values := metadata.ValueFromIncomingContext(ctx, "authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= ' ' || token[i] >= 0x7f {
			return "", false
		}
	}
	return token, true
}

func (h *GRPCHandler) identity(ctx context.Context) (string, string, error) {
	token, ok := bearerCredential(ctx)
	if !ok {
		return "", "", status.Error(codes.Unauthenticated, "authentication required")
	}
	resp, err := h.auth.ValidateToken(ctx, &authv1.ValidateTokenRequest{Token: token})
	if err != nil {
		return "", "", authStatus(err)
	}
	if !resp.GetValid() {
		return "", "", status.Error(codes.Unauthenticated, "invalid access token")
	}
	actor, err := validator.CanonicalID(resp.GetUserId())
	if err != nil {
		return "", "", status.Error(codes.Unauthenticated, "invalid identity")
	}
	return actor, token, nil
}

func (h *GRPCHandler) target(ctx context.Context, token, input string) (string, error) {
	id, err := validator.CanonicalID(input)
	if err != nil {
		return "", h.roomStatus(ctx, err)
	}
	user, err := h.auth.GetUser(ctx, &authv1.GetUserRequest{AccessToken: token, UserId: id})
	if err != nil {
		return "", authStatus(err)
	}
	if user.GetUserId() != id {
		return "", status.Error(codes.Internal, "invalid directory response")
	}
	return id, nil
}

// GetOrCreateDirect validates both the caller and the target identity.
func (h *GRPCHandler) GetOrCreateDirect(ctx context.Context, req *chatv1.GetOrCreateDirectRequest) (*chatv1.GetOrCreateDirectResponse, error) {
	actor, token, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	peer, err := h.target(ctx, token, req.GetPeerUserId())
	if err != nil {
		return nil, err
	}
	room, err := h.rooms.GetOrCreateDirect(ctx, actor, peer)
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.GetOrCreateDirectResponse{Room: roomProto(room)}, nil
}

// GetOrCreateEncryptedDirect validates the identities and keeps E2EE separate from the plain dialog.
func (h *GRPCHandler) GetOrCreateEncryptedDirect(ctx context.Context, req *chatv1.GetOrCreateEncryptedDirectRequest) (*chatv1.GetOrCreateEncryptedDirectResponse, error) {
	actor, token, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	peer, err := h.target(ctx, token, req.GetPeerUserId())
	if err != nil {
		return nil, err
	}
	room, err := h.rooms.GetOrCreateEncryptedDirect(ctx, actor, peer)
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.GetOrCreateEncryptedDirectResponse{Room: roomProto(room)}, nil
}

// CreateChannel makes the verified caller the owner of the new channel.
func (h *GRPCHandler) CreateChannel(ctx context.Context, req *chatv1.CreateChannelRequest) (*chatv1.CreateChannelResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	room, err := h.rooms.CreateChannel(ctx, actor, req.GetName(), req.GetPrivate())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.CreateChannelResponse{Room: roomProto(room)}, nil
}

// CreateEncryptedChannel makes the verified caller the owner of a separate E2EE channel.
func (h *GRPCHandler) CreateEncryptedChannel(ctx context.Context, req *chatv1.CreateEncryptedChannelRequest) (*chatv1.CreateEncryptedChannelResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	room, err := h.rooms.CreateEncryptedChannel(ctx, actor, req.GetName(), req.GetPrivate())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.CreateEncryptedChannelResponse{Room: roomProto(room)}, nil
}

// GetRoom delegates membership filtering to Chat's storage-backed service.
func (h *GRPCHandler) GetRoom(ctx context.Context, req *chatv1.GetRoomRequest) (*chatv1.GetRoomResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	room, err := h.rooms.GetRoom(ctx, actor, req.GetRoomId())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.GetRoomResponse{Room: roomProto(room)}, nil
}

// CheckMembership uses the mTLS Calls identity and the same membership check
// as GetRoom; it is intended for the periodic active-call monitor.
func (h *GRPCHandler) CheckMembership(ctx context.Context, req *chatv1.CheckMembershipRequest) (*chatv1.CheckMembershipResponse, error) {
	actor, err := validator.CanonicalID(req.GetUserId())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	room, err := h.rooms.GetRoom(ctx, actor, req.GetRoomId())
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.CheckMembershipResponse{Room: roomProto(room)}, nil
}

// AddMember resolves the target before the atomic owner-authorized write.
func (h *GRPCHandler) AddMember(ctx context.Context, req *chatv1.AddMemberRequest) (*chatv1.AddMemberResponse, error) {
	actor, token, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	user, err := h.target(ctx, token, req.GetUserId())
	if err != nil {
		return nil, err
	}
	if err := h.rooms.AddMember(ctx, actor, req.GetRoomId(), user); err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.AddMemberResponse{}, nil
}

func roomProto(room *domain.Room) *chatv1.Room {
	kind := chatv1.RoomKind_ROOM_KIND_CHANNEL
	if room.Kind == domain.Direct {
		kind = chatv1.RoomKind_ROOM_KIND_DIRECT
	}
	mode := chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_UNSPECIFIED
	switch room.EncryptionMode {
	case domain.Plain:
		mode = chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_PLAIN
	case domain.E2EEV1:
		mode = chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_E2EE_V1
	}
	return &chatv1.Room{Id: room.ID, Kind: kind, Name: room.Name, OwnerId: room.OwnerID, Private: room.Private,
		CreatedAt: timestamppb.New(room.CreatedAt), ParticipantIds: room.ParticipantIDs, EncryptionMode: mode}
}

func (h *GRPCHandler) roomStatus(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, service.ErrInvalidAttachment):
		return status.Error(codes.InvalidArgument, "invalid attachment")
	case errors.Is(err, service.ErrMediaUnavailable):
		return status.Error(codes.Unavailable, "media unavailable")
	case errors.Is(err, service.ErrInvalidEnvelope), errors.Is(err, service.ErrEnvelopeBinding):
		return status.Error(codes.InvalidArgument, "invalid encrypted envelope")
	case errors.Is(err, domain.ErrMixedMode):
		return status.Error(codes.FailedPrecondition, "message payload does not match room encryption mode")
	case errors.Is(err, domain.ErrEncryptedSearchUnsupported):
		return status.Error(codes.FailedPrecondition, "search is unavailable for encrypted rooms")
	case errors.Is(err, domain.ErrEncryptedReactionsUnsupported):
		return status.Error(codes.FailedPrecondition, "reactions are unavailable for encrypted rooms")
	case errors.Is(err, domain.ErrEncryptedEditsUnsupported):
		return status.Error(codes.FailedPrecondition, "edits are unavailable for encrypted rooms")
	case errors.Is(err, domain.ErrEncryptedThreadsUnsupported):
		return status.Error(codes.FailedPrecondition, "threads are unavailable for encrypted rooms")
	case errors.Is(err, domain.ErrThreadRootIsReply):
		return status.Error(codes.FailedPrecondition, "thread root is a reply")
	case errors.Is(err, domain.ErrThreadRootDeleted):
		return status.Error(codes.FailedPrecondition, "thread root is deleted")
	case errors.Is(err, service.ErrThreadsUnavailable):
		return status.Error(codes.Unimplemented, "threads unavailable")
	case errors.Is(err, domain.ErrMessageDeleted):
		return status.Error(codes.FailedPrecondition, "message is deleted")
	case errors.Is(err, domain.ErrEditWindowClosed):
		return status.Error(codes.FailedPrecondition, "edit window has closed")
	case errors.Is(err, domain.ErrRevisionConflict):
		return status.Error(codes.Aborted, "message changed since the given revision")
	case errors.Is(err, service.ErrInvalidRevision):
		return status.Error(codes.InvalidArgument, "invalid message revision")
	case errors.Is(err, service.ErrEditsUnavailable):
		return status.Error(codes.Unimplemented, "message edits unavailable")
	case errors.Is(err, validator.ErrInvalidReaction):
		return status.Error(codes.InvalidArgument, "invalid reaction")
	case errors.Is(err, service.ErrReactionsUnavailable):
		return status.Error(codes.Unimplemented, "reactions unavailable")
	case errors.Is(err, validator.ErrInvalidSearchQuery):
		return status.Error(codes.InvalidArgument, "invalid search query")
	case errors.Is(err, service.ErrInvalidSearchMode):
		return status.Error(codes.InvalidArgument, "invalid search mode")
	case errors.Is(err, service.ErrInvalidSearchLimit):
		return status.Error(codes.InvalidArgument, "search limit must be 1–50")
	case errors.Is(err, domain.ErrMessageConflict):
		return status.Error(codes.AlreadyExists, "message key already used with different payload")
	case errors.Is(err, validator.ErrInvalidText):
		return status.Error(codes.InvalidArgument, "invalid message text")
	case errors.Is(err, validator.ErrInvalidCursor):
		return status.Error(codes.InvalidArgument, "invalid history cursor")
	case errors.Is(err, validator.ErrInvalidCatchUp):
		return status.Error(codes.InvalidArgument, "invalid catch-up position")
	case errors.Is(err, service.ErrCatchUpWithCursor):
		return status.Error(codes.InvalidArgument, "cursor and after are mutually exclusive")
	case errors.Is(err, service.ErrInvalidLimit):
		return status.Error(codes.InvalidArgument, "history limit must be 1–100")
	case errors.Is(err, validator.ErrInvalidRoomCursor):
		return status.Error(codes.InvalidArgument, "invalid room list cursor")
	case errors.Is(err, service.ErrInvalidRoomLimit):
		return status.Error(codes.InvalidArgument, "room list limit must be 1–100")
	case errors.Is(err, validator.ErrInvalidMemberCursor):
		return status.Error(codes.InvalidArgument, "invalid member list cursor")
	case errors.Is(err, service.ErrInvalidMemberLimit):
		return status.Error(codes.InvalidArgument, "member list limit must be 1–100")
	case errors.Is(err, domain.ErrOwnerMembership):
		return status.Error(codes.FailedPrecondition, "channel owner cannot leave or be removed")
	case errors.Is(err, domain.ErrNotFound):
		return status.Error(codes.NotFound, "room not found")
	case errors.Is(err, domain.ErrForbidden):
		return status.Error(codes.PermissionDenied, "room operation forbidden")
	case errors.Is(err, validator.ErrInvalidID):
		return status.Error(codes.InvalidArgument, "invalid identifier")
	case errors.Is(err, validator.ErrInvalidName):
		return status.Error(codes.InvalidArgument, "invalid channel name")
	case errors.Is(err, service.ErrSelfDialog):
		return status.Error(codes.InvalidArgument, "direct participants must differ")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "request timed out")
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "request canceled")
	case database.Unreachable(err):
		h.logger.WarnContext(ctx, "chat database unreachable", "error", err)
		return status.Error(codes.Unavailable, "storage unavailable")
	default:
		h.logger.ErrorContext(ctx, "chat operation failed", "error", err)
		return status.Error(codes.Internal, "internal error")
	}
}

func authStatus(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "identity lookup timed out")
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, "request canceled")
	}
	switch status.Code(err) {
	case codes.Unauthenticated:
		return status.Error(codes.Unauthenticated, "invalid access token")
	case codes.NotFound:
		return status.Error(codes.NotFound, "user not found")
	case codes.InvalidArgument:
		return status.Error(codes.InvalidArgument, "invalid user identifier")
	case codes.DeadlineExceeded:
		return status.Error(codes.DeadlineExceeded, "identity lookup timed out")
	case codes.Canceled:
		return status.Error(codes.Canceled, "request canceled")
	case codes.Unavailable:
		return status.Error(codes.Unavailable, "identity service unavailable")
	default:
		return status.Error(codes.Internal, "identity lookup failed")
	}
}
