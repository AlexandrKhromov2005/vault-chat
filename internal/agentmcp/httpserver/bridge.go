package httpserver

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

var errBackend = errors.New("MCP read unavailable")

type capabilityIssuer interface {
	IssueReadCapability(context.Context, *authv1.IssueReadCapabilityRequest, ...grpc.CallOption) (*authv1.IssueReadCapabilityResponse, error)
}

type grantedRoomsClient interface {
	ListGrantedRooms(context.Context, *chatv1.ListGrantedRoomsRequest, ...grpc.CallOption) (*chatv1.ListGrantedRoomsResponse, error)
}

// roomBridge is not an ordinary authenticated Chat client; its two RPC
// operations have fixed audiences and cannot perform other user actions.
type roomBridge struct {
	auth               capabilityIssuer
	chat               grantedRoomsClient
	authConn, chatConn *grpc.ClientConn
}

func newRoomBridge(config *rpctls.Config, authAddress, chatAddress string) (*roomBridge, error) {
	if config == nil || authAddress == "" || chatAddress == "" {
		return nil, errBackend
	}
	auth, err := config.DialRequired(authAddress, "auth")
	if err != nil {
		return nil, errBackend
	}
	chat, err := config.DialRequired(chatAddress, "chat")
	if err != nil {
		_ = auth.Close()
		return nil, errBackend
	}
	return &roomBridge{auth: authv1.NewMCPDelegationServiceClient(auth), chat: chatv1.NewMCPReadServiceClient(chat), authConn: auth, chatConn: chat}, nil
}

func (b *roomBridge) close() error {
	var first, second error
	if b.authConn != nil {
		first = b.authConn.Close()
	}
	if b.chatConn != nil {
		second = b.chatConn.Close()
	}
	return errors.Join(first, second)
}

func validCapability(value string) bool {
	const prefix = "mcp1."
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	encoded := strings.TrimPrefix(value, prefix)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

func responseExpiry(timestamp *timestamppb.Timestamp, latest time.Time) (time.Time, bool) {
	if timestamp == nil || timestamp.CheckValid() != nil {
		return time.Time{}, false
	}
	t := timestamp.AsTime()
	return t, t.After(time.Now()) && !t.After(latest)
}

func (b *roomBridge) list(ctx context.Context, bearer string, grant Grant, tokenExpiry time.Time) (agentmcp.RoomsOutput, error) {
	var empty agentmcp.RoomsOutput
	if ctx.Err() != nil {
		return empty, errBackend
	}
	// Strip all outgoing caller metadata; Auth alone sees the external bearer.
	// Explicit call size bounds also limit allocations on a faulty peer.
	ctx = metadata.NewOutgoingContext(ctx, metadata.MD{})
	deadline := minTime(tokenExpiry, grant.ExpiresAt)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	issue, err := b.auth.IssueReadCapability(ctx, &authv1.IssueReadCapabilityRequest{OauthAccessToken: bearer}, grpc.MaxCallRecvMsgSize(256))
	if err != nil || ctx.Err() != nil || issue == nil || len(issue.ProtoReflect().GetUnknown()) != 0 || !validCapability(issue.GetCapability()) {
		return empty, errBackend
	}
	expiry, ok := responseExpiry(issue.GetExpiresAt(), minTime(deadline, time.Now().Add(10*time.Second)))
	if !ok {
		return empty, errBackend
	}
	ctx, cancelCap := context.WithDeadline(ctx, expiry)
	defer cancelCap()
	// No retry on an ambiguous or denied operation: this one-use capability
	// may already have been consumed. Never pass the bearer into Chat.
	response, err := b.chat.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: issue.GetCapability()}, grpc.MaxCallRecvMsgSize(64<<10))
	if err != nil || ctx.Err() != nil || response == nil || len(response.ProtoReflect().GetUnknown()) != 0 ||
		response.GetGrantId() != grant.Binding.GrantID || response.GetAgentId() != grant.Binding.AgentID {
		return empty, errBackend
	}
	resultExpiry, ok := responseExpiry(response.GetExpiresAt(), expiry)
	if !ok {
		return empty, errBackend
	}
	result, ok := projectRooms(grant, response.GetRooms())
	if !ok || ctx.Err() != nil || !resultExpiry.After(time.Now()) {
		return empty, errBackend
	}
	return result, nil
}

func projectRooms(grant Grant, rooms []*chatv1.MCPGrantedRoom) (agentmcp.RoomsOutput, bool) {
	var empty agentmcp.RoomsOutput
	if len(rooms) > len(grant.RoomIDs) || len(rooms) > 32 {
		return empty, false
	}
	allowed := make(map[string]struct{}, len(grant.RoomIDs))
	for _, id := range grant.RoomIDs {
		allowed[id] = struct{}{}
	}
	result := agentmcp.RoomsOutput{Rooms: make([]agentconnector.Room, 0, len(rooms))}
	for _, room := range rooms {
		if room == nil || len(room.ProtoReflect().GetUnknown()) != 0 {
			return empty, false
		}
		id := room.GetRoomId()
		if _, ok := allowed[id]; !ok {
			return empty, false
		}
		delete(allowed, id)
		item := agentconnector.Room{ID: id, Name: room.GetName(), ParticipantIDs: append([]string(nil), room.GetParticipantIds()...)}
		switch room.GetKind() {
		case chatv1.RoomKind_ROOM_KIND_DIRECT:
			if item.Name != "" || len(item.ParticipantIDs) != 2 {
				return empty, false
			}
			a, b := item.ParticipantIDs[0], item.ParticipantIDs[1]
			directPair := (a == grant.OwnerID && b == grant.Binding.AgentID) || (a == grant.Binding.AgentID && b == grant.OwnerID)
			if a >= b || !directPair {
				return empty, false
			}
			item.Kind = "direct"
		case chatv1.RoomKind_ROOM_KIND_CHANNEL:
			if len(item.ParticipantIDs) != 0 || validator.ChannelName(item.Name) != nil {
				return empty, false
			}
			item.Kind = "channel"
		default:
			return empty, false
		}
		if ts := room.GetLastMessageAt(); ts != nil {
			if ts.CheckValid() != nil {
				return empty, false
			}
			value := ts.AsTime()
			item.LastMessageAt = &value
		}
		result.Rooms = append(result.Rooms, item)
	}
	return result, true
}
