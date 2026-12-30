package handler

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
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

// A TAKE reservation has its own private type and stores the exact validated
// cryptographic request fields. A challenge-only scope cannot create a TAKE
// request, and the fields/nonce cannot be swapped after the budget charge.
type pairTakeCallScope struct {
	room        service.PairRoomAuthorization
	accessToken string
	fields      pairdelivery.TakeFields
	nonce       [32]byte
	signature   [64]byte
}

func pairRoomContractScope(a service.PairRoomAuthorization) (pairdelivery.RoomScope, error) {
	room, err := uuid.Parse(a.RoomID)
	if err != nil || room == uuid.Nil || room.String() != a.RoomID {
		return pairdelivery.RoomScope{}, status.Error(codes.Internal, "invalid pair room authorization")
	}
	peer, err := uuid.Parse(a.PeerUserID)
	if err != nil || peer == uuid.Nil || peer.String() != a.PeerUserID {
		return pairdelivery.RoomScope{}, status.Error(codes.Internal, "invalid pair room authorization")
	}
	return pairdelivery.RoomScope{RoomID: room, PeerUserID: peer}, nil
}
func contractPairOperation(p service.PairRoomPurpose) (pairdelivery.Operation, bool) {
	switch p {
	case service.PairRoomTake:
		return pairdelivery.Take, true
	case service.PairRoomPublish:
		return pairdelivery.Publish, true
	case service.PairRoomRead:
		return pairdelivery.Read, true
	case service.PairRoomAck:
		return pairdelivery.Ack, true
	case service.PairRoomBoundStatus:
		return pairdelivery.BoundStatus, true
	case service.PairRoomManifestStatus:
		return pairdelivery.ManifestStatus, true
	default:
		return 0, false
	}
}
func (s pairRoomCallScope) challengeRequest(intent pairdelivery.ChallengeIntent) (pairdelivery.ChallengeRequest, error) {
	op, ok := contractPairOperation(s.room.Purpose)
	role := pairdelivery.Owner
	if s.room.Role == service.PairRoomRecipient {
		role = pairdelivery.Recipient
	}
	if !ok || intent.Operation != op || intent.Role != role || pairdelivery.ValidateChallengeIntent(intent) != nil || s.accessToken == "" || !validPairRoomCallScope(s.room, s.room.ActorUserID, s.room.RoomID, s.room.Purpose, s.room.Role) {
		return pairdelivery.ChallengeRequest{}, status.Error(codes.InvalidArgument, "invalid pair challenge intent")
	}
	scope, err := pairRoomContractScope(s.room)
	if err != nil {
		return pairdelivery.ChallengeRequest{}, err
	}
	return pairdelivery.ChallengeRequest{AccessToken: s.accessToken, Room: scope, Intent: intent}, nil
}
func (s pairTakeCallScope) takeRequest() (pairdelivery.TakeRequest, error) {
	if s.accessToken == "" || !validPairRoomCallScope(s.room, s.room.ActorUserID, s.room.RoomID, service.PairRoomTake, service.PairRoomOwner) || pairdelivery.ValidateTakeFields(s.fields) != nil || s.nonce == ([32]byte{}) || s.signature == ([64]byte{}) {
		return pairdelivery.TakeRequest{}, status.Error(codes.InvalidArgument, "invalid pair take request")
	}
	scope, err := pairRoomContractScope(s.room)
	if err != nil {
		return pairdelivery.TakeRequest{}, err
	}
	return pairdelivery.TakeRequest{AccessToken: s.accessToken, Room: scope, Fields: s.fields, Nonce: s.nonce, Signature: s.signature}, nil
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
func (h *GRPCHandler) reservePairRoomTakeFromGateway(ctx context.Context, roomID string, fields pairdelivery.TakeFields, nonce [32]byte, signature [64]byte) (pairTakeCallScope, error) {
	actor, token, err := h.pairRoomIdentity(ctx, roomID)
	if err != nil {
		return pairTakeCallScope{}, err
	}
	if pairdelivery.ValidateTakeFields(fields) != nil || nonce == ([32]byte{}) || signature == ([64]byte{}) {
		return pairTakeCallScope{}, status.Error(codes.InvalidArgument, "invalid pair take request")
	}
	rooms, ok := h.rooms.(pairRoomTakeReservationService)
	if !ok {
		return pairTakeCallScope{}, status.Error(codes.Unimplemented, "pair take admission unavailable")
	}
	a, err := rooms.ReservePairRoomTake(ctx, actor, roomID)
	if errors.Is(err, service.ErrRoomKeyPackageIneligible) || errors.Is(err, validator.ErrInvalidID) {
		return pairTakeCallScope{}, h.takeKeyPackageRoomStatus(ctx, err)
	}
	if err != nil {
		return pairTakeCallScope{}, h.takeKeyPackageReserveStatus(ctx, err)
	}
	if !validPairRoomCallScope(a, actor, roomID, service.PairRoomTake, service.PairRoomOwner) {
		return pairTakeCallScope{}, status.Error(codes.Internal, "invalid pair room reservation")
	}
	return pairTakeCallScope{room: a, accessToken: token, fields: fields, nonce: nonce, signature: signature}, nil
}
