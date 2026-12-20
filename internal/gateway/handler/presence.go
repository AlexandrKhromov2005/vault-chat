package handler

import (
	"context"
	"log/slog"
	"net/http"

	"google.golang.org/grpc"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
)

// MemberLister reads one page of a room's members for an authorized
// member; the Chat client implements it.
type MemberLister interface {
	ListMembers(context.Context, *chatv1.ListMembersRequest, ...grpc.CallOption) (*chatv1.ListMembersResponse, error)
}

// PresenceReader reads the presence of users; presence.Store implements it.
type PresenceReader interface {
	Lookup(ctx context.Context, userIDs []string) ([]presence.Status, error)
}

// PresenceHandler serves the presence of room members to members of the
// room (docs/adr/0018-presence.md).
type PresenceHandler struct {
	members  MemberLister
	presence PresenceReader
	logger   *slog.Logger
}

// NewPresenceHandler binds the Chat member list, the presence store and the logger.
func NewPresenceHandler(members MemberLister, reader PresenceReader, logger *slog.Logger) *PresenceHandler {
	return &PresenceHandler{members: members, presence: reader, logger: logger}
}

// Room serves GET /api/v1/rooms/{room_id}/presence: one page of members,
// paged like the member list, with their presence.
func (h *PresenceHandler) Room(http.ResponseWriter, *http.Request) {}
