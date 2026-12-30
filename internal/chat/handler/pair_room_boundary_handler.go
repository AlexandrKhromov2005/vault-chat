package handler

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

type pairRoomAuthorizationService interface {
	AuthorizePairRoom(context.Context, string, string, service.PairRoomPurpose, service.PairRoomRole) (service.PairRoomAuthorization, error)
}
type pairRoomTakeReservationService interface {
	ReservePairRoomTake(context.Context, string, string) (service.PairRoomAuthorization, error)
}

// pairRoomCallScope is for constructing a single future Auth mTLS call. The
// access token is not logged or returned from a public handler. Scope is not
// a detached reusable permit; there are no new registered RPCs in this slice.
type pairRoomCallScope struct {
	room        service.PairRoomAuthorization
	accessToken string
}

func (h *GRPCHandler) pairRoomIdentity(ctx context.Context, roomID string) (string, string, error) {
	// A disabled/plaintext RPC setup must never downgrade this boundary.
	if err := rpctls.RequireVerifiedCaller(ctx, "gateway"); err != nil {
		return "", "", err
	}
	if h.auth == nil || h.rooms == nil {
		return "", "", status.Error(codes.Unimplemented, "pair room admission unavailable")
	}
	actor, token, err := h.identity(ctx)
	if err != nil {
		return "", "", err
	}
	room, err := validator.CanonicalID(roomID)
	if err != nil || room != roomID {
		return "", "", status.Error(codes.NotFound, "room not found")
	}
	return actor, token, nil
}

func validPairRoomCallScope(a service.PairRoomAuthorization, actor, room string, purpose service.PairRoomPurpose, role service.PairRoomRole) bool {
	if a.RoomID != room || a.ActorUserID != actor || a.Purpose != purpose || a.Role != role || a.PeerUserID == actor {
		return false
	}
	peer, err := validator.CanonicalID(a.PeerUserID)
	if err != nil || peer != a.PeerUserID {
		return false
	}
	switch purpose {
	case service.PairRoomTake, service.PairRoomPublish:
		if role != service.PairRoomOwner {
			return false
		}
	case service.PairRoomRead, service.PairRoomAck:
		if role != service.PairRoomRecipient {
			return false
		}
	case service.PairRoomBoundStatus, service.PairRoomManifestStatus:
		if role != service.PairRoomOwner && role != service.PairRoomRecipient {
			return false
		}
	default:
		return false
	}
	return role == service.PairRoomOwner && a.OwnerUserID == actor && a.RecipientUserID == peer || role == service.PairRoomRecipient && a.OwnerUserID == peer && a.RecipientUserID == actor
}

// authorizePairRoomFromGateway is a private challenge/non-TAKE helper. Future
// RPCs pass operation selected by their typed handler/strict schema, never an
// actor/peer/account supplied by the request. Actual TAKE submission has its
// own mandatory reservation helper below. Auth still independently validates
// the token, exact signed scope, current device proof and immutable ledger.
func (h *GRPCHandler) authorizePairRoomFromGateway(ctx context.Context, roomID string, p service.PairRoomPurpose, role service.PairRoomRole) (pairRoomCallScope, error) {
	actor, token, err := h.pairRoomIdentity(ctx, roomID)
	if err != nil {
		return pairRoomCallScope{}, err
	}
	rooms, ok := h.rooms.(pairRoomAuthorizationService)
	if !ok {
		return pairRoomCallScope{}, status.Error(codes.Unimplemented, "pair room admission unavailable")
	}
	a, err := rooms.AuthorizePairRoom(ctx, actor, roomID, p, role)
	if errors.Is(err, service.ErrPairRoomPurpose) {
		return pairRoomCallScope{}, status.Error(codes.InvalidArgument, "invalid pair operation")
	}
	if err != nil {
		return pairRoomCallScope{}, h.takeKeyPackageRoomStatus(ctx, err)
	}
	if !validPairRoomCallScope(a, actor, roomID, p, role) {
		return pairRoomCallScope{}, status.Error(codes.Internal, "invalid pair room authorization")
	}
	return pairRoomCallScope{a, token}, nil
}

// reservePairRoomTakeFromGateway is the distinct execute-TAKE helper. The
// authorization+shared budget is committed in Chat before the future Auth
// call. No caller-supplied role or peer and no automatic retry/fallback/refund.
func (h *GRPCHandler) reservePairRoomTakeFromGateway(ctx context.Context, roomID string) (pairRoomCallScope, error) {
	actor, token, err := h.pairRoomIdentity(ctx, roomID)
	if err != nil {
		return pairRoomCallScope{}, err
	}
	rooms, ok := h.rooms.(pairRoomTakeReservationService)
	if !ok {
		return pairRoomCallScope{}, status.Error(codes.Unimplemented, "pair take admission unavailable")
	}
	a, err := rooms.ReservePairRoomTake(ctx, actor, roomID)
	if errors.Is(err, service.ErrRoomKeyPackageIneligible) || errors.Is(err, validator.ErrInvalidID) {
		return pairRoomCallScope{}, h.takeKeyPackageRoomStatus(ctx, err)
	}
	if err != nil {
		return pairRoomCallScope{}, h.takeKeyPackageReserveStatus(ctx, err)
	}
	if !validPairRoomCallScope(a, actor, roomID, service.PairRoomTake, service.PairRoomOwner) {
		return pairRoomCallScope{}, status.Error(codes.Internal, "invalid pair room reservation")
	}
	return pairRoomCallScope{a, token}, nil
}
