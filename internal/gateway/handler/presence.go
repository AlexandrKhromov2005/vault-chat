package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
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

// errInvalidRoom rejects a room ID that is not a canonical UUID.
var errInvalidRoom = errors.New("invalid room id")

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

type presenceEntry struct {
	UserID   string     `json:"user_id"`
	Status   string     `json:"status"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// Room serves GET /api/v1/rooms/{room_id}/presence: one page of members,
// paged like the member list, with their presence. Chat authorizes the
// caller and chooses the users; Redis is read only for them.
func (h *PresenceHandler) Room(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	room := r.PathValue("room_id")
	cursor, limit, err := presenceQuery(room, r.URL.RawQuery)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid presence request")
		return
	}
	resp, err := h.members.ListMembers(ctx, &chatv1.ListMembersRequest{RoomId: room, Cursor: cursor, Limit: limit})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	ids := make([]string, 0, len(resp.GetMembers()))
	for _, member := range resp.GetMembers() {
		ids = append(ids, member.GetUserId())
	}
	statuses, err := h.presence.Lookup(r.Context(), ids)
	if err == nil && len(statuses) != len(ids) {
		err = errors.New("presence lookup returned another number of users")
	}
	if err != nil {
		h.logger.WarnContext(r.Context(), "presence lookup failed", "error", err, "users", len(ids))
		response.Error(w, http.StatusServiceUnavailable, "unavailable", "presence unavailable")
		return
	}
	page := struct {
		Presence   []presenceEntry `json:"presence"`
		NextCursor string          `json:"next_cursor"`
	}{Presence: make([]presenceEntry, len(ids)), NextCursor: resp.GetNextCursor()}
	for i, id := range ids {
		entry := presenceEntry{UserID: id, Status: "offline"}
		switch {
		case statuses[i].Online:
			entry.Status = "online"
		case !statuses[i].LastSeen.IsZero():
			entry.LastSeen = &statuses[i].LastSeen
		}
		page.Presence[i] = entry
	}
	response.JSON(w, http.StatusOK, page)
}

// presenceQuery accepts only a room ID in canonical UUID form, as the API
// returns it, and the member list's cursor and limit.
func presenceQuery(room, raw string) (string, int32, error) {
	if id, err := uuid.Parse(room); err != nil || id == uuid.Nil || id.String() != room {
		return "", 0, errInvalidRoom
	}
	return pageQuery(raw, func(cursor string) error {
		_, err := validator.MemberCursor(cursor)
		return err
	})
}

func (h *PresenceHandler) backendError(w http.ResponseWriter, r *http.Request, err error) {
	code, tag, message := response.FromGRPC(err)
	if code >= 500 {
		h.logger.ErrorContext(r.Context(), "chat backend call failed", "error", err)
	}
	response.Error(w, code, tag, message)
}
