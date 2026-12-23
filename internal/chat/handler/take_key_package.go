package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/database"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

const (
	maxKeyPackageTrustVersion = uint64(1<<63 - 1)
	maxKeyPackageWireBytes    = 16384
	keyPackageReferenceBytes  = 32
	keyPackageDigestBytes     = 32
)

type takeKeyPackageForRoomService interface {
	AuthorizeTakeKeyPackageForRoom(context.Context, string, string, string) (*domain.Room, error)
	ReserveKeyPackageTake(context.Context, string, string) error
}

type takeKeyPackageForRoomAuth interface {
	TakeKeyPackageForRoom(context.Context, *authv1.TakeKeyPackageForRoomRequest, ...grpc.CallOption) (*authv1.TakeKeyPackageForRoomResponse, error)
}

// TakeKeyPackageForRoom authorizes an E2EE direct room peer and consumes one
// ordinary KeyPackage through the internal Auth RPC. The reservation is never
// refunded and the Auth call is never retried.
func (h *GRPCHandler) TakeKeyPackageForRoom(ctx context.Context, req *chatv1.TakeKeyPackageForRoomRequest) (*chatv1.TakeKeyPackageForRoomResponse, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "gateway"); err != nil {
		return nil, err
	}
	actor, token, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	roomID, err := validator.CanonicalID(req.GetRoomId())
	if err != nil || roomID != req.GetRoomId() {
		return nil, status.Error(codes.NotFound, "room not found")
	}
	peerDeviceID, err := validator.CanonicalID(req.GetPeerDeviceId())
	if err != nil || peerDeviceID != req.GetPeerDeviceId() {
		return nil, status.Error(codes.InvalidArgument, "invalid device identifier")
	}
	peerTrustVersion := req.GetPeerTrustVersion()
	if peerTrustVersion == 0 || peerTrustVersion > maxKeyPackageTrustVersion {
		return nil, status.Error(codes.InvalidArgument, "invalid peer trust version")
	}

	rooms, ok := h.rooms.(takeKeyPackageForRoomService)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "key package take unavailable")
	}
	authClient, ok := h.auth.(takeKeyPackageForRoomAuth)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "key package take unavailable")
	}

	room, err := h.rooms.GetRoom(ctx, actor, roomID)
	if err != nil {
		return nil, h.takeKeyPackageRoomStatus(ctx, err)
	}
	peerUserID, ok := eligibleTakeKeyPackageRoom(room, roomID, actor)
	if !ok {
		return nil, status.Error(codes.NotFound, "room not found")
	}
	if _, err := rooms.AuthorizeTakeKeyPackageForRoom(ctx, actor, roomID, peerUserID); err != nil {
		return nil, h.takeKeyPackageRoomStatus(ctx, err)
	}
	if err := rooms.ReserveKeyPackageTake(ctx, actor, peerUserID); err != nil {
		return nil, h.takeKeyPackageReserveStatus(ctx, err)
	}

	authResp, err := authClient.TakeKeyPackageForRoom(ctx, &authv1.TakeKeyPackageForRoomRequest{
		AccessToken:      token,
		RoomId:           roomID,
		PeerUserId:       peerUserID,
		PeerDeviceId:     peerDeviceID,
		PeerTrustVersion: peerTrustVersion,
	}, grpc.MaxCallRecvMsgSize(20*1024))
	if err != nil {
		return nil, takeKeyPackageAuthStatus(err)
	}
	if !validTakeKeyPackageResponse(authResp, roomID, peerUserID, peerDeviceID, peerTrustVersion) {
		return nil, status.Error(codes.Internal, "invalid key package response")
	}
	return &chatv1.TakeKeyPackageForRoomResponse{
		RoomId:       roomID,
		UserId:       peerUserID,
		DeviceId:     peerDeviceID,
		Reference:    append([]byte(nil), authResp.GetReference()...),
		Wire:         append([]byte(nil), authResp.GetWire()...),
		WireDigest:   append([]byte(nil), authResp.GetWireDigest()...),
		TrustVersion: peerTrustVersion,
		NotBefore:    authResp.GetNotBefore(),
		NotAfter:     authResp.GetNotAfter(),
	}, nil
}

func eligibleTakeKeyPackageRoom(room *domain.Room, roomID, actorID string) (string, bool) {
	if room == nil || room.Kind != domain.Direct || room.EncryptionMode != domain.E2EEV1 ||
		!room.Private || len(room.ParticipantIDs) != 2 {
		return "", false
	}
	canonicalRoom, err := validator.CanonicalID(room.ID)
	if err != nil || canonicalRoom != roomID {
		return "", false
	}
	first, firstErr := validator.CanonicalID(room.ParticipantIDs[0])
	second, secondErr := validator.CanonicalID(room.ParticipantIDs[1])
	if firstErr != nil || secondErr != nil || first == second {
		return "", false
	}
	if first == actorID && second != actorID {
		return second, true
	}
	if second == actorID && first != actorID {
		return first, true
	}
	return "", false
}

func validTakeKeyPackageResponse(resp *authv1.TakeKeyPackageForRoomResponse, roomID, peerUserID, peerDeviceID string, trustVersion uint64) bool {
	if resp == nil || resp.GetRoomId() != roomID || resp.GetUserId() != peerUserID ||
		resp.GetDeviceId() != peerDeviceID || resp.GetTrustVersion() != trustVersion {
		return false
	}
	reference := resp.GetReference()
	if len(reference) != keyPackageReferenceBytes || takeKeyPackageAllZero(reference) {
		return false
	}
	wire := resp.GetWire()
	if len(wire) < 1 || len(wire) > maxKeyPackageWireBytes {
		return false
	}
	digest := sha256.Sum256(wire)
	wireDigest := resp.GetWireDigest()
	if len(wireDigest) != keyPackageDigestBytes || !bytes.Equal(wireDigest, digest[:]) {
		return false
	}
	notBefore, notAfter := resp.GetNotBefore(), resp.GetNotAfter()
	if notBefore == nil || notAfter == nil || !notBefore.IsValid() || !notAfter.IsValid() ||
		notBefore.GetSeconds() <= 0 || notAfter.GetSeconds() <= 0 {
		return false
	}
	now := time.Now()
	before, after := notBefore.AsTime(), notAfter.AsTime()
	return !now.Before(before) && now.Before(after) && after.Sub(before) <= 28*24*time.Hour
}

func takeKeyPackageAllZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

func (h *GRPCHandler) takeKeyPackageRoomStatus(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, service.ErrRoomKeyPackageIneligible),
		errors.Is(err, domain.ErrNotFound),
		errors.Is(err, domain.ErrForbidden),
		errors.Is(err, validator.ErrInvalidID):
		return status.Error(codes.NotFound, "room not found")
	default:
		return h.roomStatus(ctx, err)
	}
}

func (h *GRPCHandler) takeKeyPackageReserveStatus(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "request timed out")
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "request canceled")
	case errors.Is(err, service.ErrKeyPackageTakeUnavailable):
		return status.Error(codes.Unimplemented, "key package take unavailable")
	case errors.Is(err, domain.ErrKeyPackageTakeBudget):
		return status.Error(codes.ResourceExhausted, "key package take limit reached")
	case database.Unreachable(err):
		h.logger.WarnContext(ctx, "chat budget storage unreachable")
		return status.Error(codes.Unavailable, "storage unavailable")
	default:
		return status.Error(codes.Internal, "key package reservation failed")
	}
}

func takeKeyPackageAuthStatus(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "identity lookup timed out")
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, "request canceled")
	}
	switch status.Code(err) {
	case codes.Unauthenticated:
		return status.Error(codes.Unauthenticated, "invalid access token")
	case codes.PermissionDenied:
		return status.Error(codes.PermissionDenied, "key package request not permitted")
	case codes.NotFound:
		return status.Error(codes.NotFound, "key package unavailable")
	case codes.InvalidArgument:
		return status.Error(codes.InvalidArgument, "invalid key package request")
	case codes.FailedPrecondition:
		return status.Error(codes.FailedPrecondition, "key package unavailable")
	case codes.ResourceExhausted:
		return status.Error(codes.ResourceExhausted, "key package take limit reached")
	case codes.DeadlineExceeded:
		return status.Error(codes.DeadlineExceeded, "key package request timed out")
	case codes.Canceled:
		return status.Error(codes.Canceled, "request canceled")
	case codes.Unavailable:
		return status.Error(codes.Unavailable, "identity service unavailable")
	default:
		return status.Error(codes.Internal, "key package take failed")
	}
}
