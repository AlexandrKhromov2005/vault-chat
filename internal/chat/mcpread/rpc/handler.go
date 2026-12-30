// Package rpc implements Chat's private MCP read adapter. It is intentionally
// not registered by the ordinary Chat service or exposed through Gateway.
package rpc

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

const capabilityPrefix = "mcp1."

type capabilityConsumer interface {
	ConsumeReadCapability(context.Context, *authv1.ConsumeReadCapabilityRequest, ...grpc.CallOption) (*authv1.ConsumeReadCapabilityResponse, error)
}

type roomReader interface {
	ListGrantedRooms(context.Context, domain.MCPRoomGrant) ([]domain.MCPGrantedRoom, error)
}

// Handler implements only private ListGrantedRooms. The capability is consumed
// through Auth first; it never becomes a human JWT or a Chat user session.
type Handler struct {
	chatv1.UnimplementedMCPReadServiceServer
	auth  capabilityConsumer
	rooms roomReader
	conn  *grpc.ClientConn
}

// NewHandler uses an exact Auth server identity and mandatory private mTLS.
// It creates an unregistered adapter; callers own Close. No generic Auth
// client, plaintext fallback or arbitrary repository is accepted here.
func NewHandler(config *rpctls.Config, authAddress string, rooms *repository.RoomRepository) (*Handler, error) {
	if rooms == nil {
		return nil, errors.New("MCP granted room repository required")
	}
	return newHandler(config, authAddress, rooms)
}

func newHandler(config *rpctls.Config, authAddress string, rooms roomReader) (*Handler, error) {
	if config == nil || authAddress == "" || rooms == nil {
		return nil, errors.New("MCP read dependencies required")
	}
	conn, err := config.DialRequired(authAddress, "auth")
	if err != nil {
		return nil, err
	}
	return &Handler{auth: authv1.NewMCPDelegationServiceClient(conn), rooms: rooms, conn: conn}, nil
}

// Close closes only this adapter's private Auth connection.
func (h *Handler) Close() error {
	if h.conn == nil {
		return nil
	}
	return h.conn.Close()
}

// ListGrantedRooms independently authenticates the mcp workload before any
// input handling. The sole request field is a private opaque capability; Auth
// derives the actual grant/agent/owner and rooms atomically, not Chat callers.
func (h *Handler) ListGrantedRooms(ctx context.Context, req *chatv1.ListGrantedRoomsRequest) (*chatv1.ListGrantedRoomsResponse, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "mcp"); err != nil {
		return nil, err
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || len(metadata.ValueFromIncomingContext(ctx, "authorization")) != 0 || !validCapability(req.GetCapability()) {
		return nil, status.Error(codes.InvalidArgument, "invalid MCP credential")
	}
	if h.auth == nil || h.rooms == nil {
		return nil, unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The private ConsumeReadCapability RPC fixes rooms_list and the Chat read
	// audience by method contract. No caller-supplied scope/identity/resource
	// fields exist. Strip any pre-existing outgoing metadata as well as avoiding
	// incoming metadata passthrough; only the cap is explicitly sent to Auth.
	authCtx := metadata.NewOutgoingContext(ctx, metadata.MD{})
	response, err := h.auth.ConsumeReadCapability(authCtx, &authv1.ConsumeReadCapabilityRequest{Capability: req.GetCapability()})
	if err != nil {
		return nil, consumeStatus(err)
	}
	grant, ok := currentGrant(response)
	if !ok || ctx.Err() != nil {
		return nil, unavailable()
	}
	ctx, cancelGrant := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancelGrant()
	// Keep the Auth binding immutable across the repository call: even an
	// accidentally mutating adapter cannot widen the set used for projection.
	queryGrant := grant
	queryGrant.RoomIDs = append([]string(nil), grant.RoomIDs...)
	rooms, err := h.rooms.ListGrantedRooms(ctx, queryGrant)
	if err != nil || ctx.Err() != nil || !grant.ExpiresAt.After(time.Now()) {
		return nil, unavailable()
	}
	result, ok := projectRooms(grant, rooms)
	if !ok || ctx.Err() != nil || !grant.ExpiresAt.After(time.Now()) {
		return nil, unavailable()
	}
	// This actual Auth binding and expiry are private bridge metadata, not part
	// of the external tool output. The bridge must independently compare them
	// to its admitted grant. A consumed capability cannot be retried on failure.
	return &chatv1.ListGrantedRoomsResponse{GrantId: grant.GrantID, AgentId: grant.AgentID, Rooms: result, ExpiresAt: timestamppb.New(grant.ExpiresAt)}, nil
}

func validCapability(value string) bool {
	if !strings.HasPrefix(value, capabilityPrefix) || len(value) != len(capabilityPrefix)+base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	encoded := strings.TrimPrefix(value, capabilityPrefix)
	secret, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(secret) == 32 && base64.RawURLEncoding.EncodeToString(secret) == encoded
}

func currentGrant(response *authv1.ConsumeReadCapabilityResponse) (domain.MCPRoomGrant, bool) {
	var grant domain.MCPRoomGrant
	if response == nil || len(response.ProtoReflect().GetUnknown()) != 0 || response.GetExpiresAt() == nil || response.GetExpiresAt().CheckValid() != nil {
		return grant, false
	}
	grant = domain.MCPRoomGrant{GrantID: response.GetGrantId(), OwnerID: response.GetOwnerId(), AgentID: response.GetAgentId(), RoomIDs: append([]string(nil), response.GetRoomIds()...), Version: response.GetGrantVersion(), ExpiresAt: response.GetExpiresAt().AsTime()}
	return grant, grant.Valid(time.Now())
}

func projectRooms(grant domain.MCPRoomGrant, rooms []domain.MCPGrantedRoom) ([]*chatv1.MCPGrantedRoom, bool) {
	if len(rooms) > len(grant.RoomIDs) {
		return nil, false
	}
	allowed := make(map[string]struct{}, len(grant.RoomIDs))
	for _, id := range grant.RoomIDs {
		allowed[id] = struct{}{}
	}
	result := make([]*chatv1.MCPGrantedRoom, 0, len(rooms))
	for _, room := range rooms {
		if _, ok := allowed[room.ID]; !ok || room.EncryptionMode != domain.Plain {
			return nil, false
		}
		delete(allowed, room.ID) // reject duplicates as well as foreign rooms
		var kind chatv1.RoomKind
		switch room.Kind {
		case domain.Direct:
			if room.Name != "" || len(room.ParticipantIDs) != 2 {
				return nil, false
			}
			first, second := room.ParticipantIDs[0], room.ParticipantIDs[1]
			directPair := (first == grant.OwnerID && second == grant.AgentID) || (first == grant.AgentID && second == grant.OwnerID)
			if first >= second || !directPair {
				return nil, false
			}
			kind = chatv1.RoomKind_ROOM_KIND_DIRECT
		case domain.Channel:
			if len(room.ParticipantIDs) != 0 || validator.ChannelName(room.Name) != nil {
				return nil, false
			}
			kind = chatv1.RoomKind_ROOM_KIND_CHANNEL
		default:
			return nil, false
		}
		item := &chatv1.MCPGrantedRoom{RoomId: room.ID, Kind: kind, Name: room.Name, ParticipantIds: append([]string(nil), room.ParticipantIDs...)}
		if room.LastMessageAt != nil {
			item.LastMessageAt = timestamppb.New(*room.LastMessageAt)
			if item.LastMessageAt.CheckValid() != nil {
				return nil, false
			}
		}
		result = append(result, item)
	}
	return result, true
}

func unavailable() error { return status.Error(codes.Unavailable, "MCP read unavailable") }
func consumeStatus(err error) error {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument:
		return status.Error(codes.PermissionDenied, "MCP read denied")
	default:
		return unavailable()
	}
}
