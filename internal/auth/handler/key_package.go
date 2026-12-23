package handler

import (
	"context"
	"crypto/sha256"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

type keyPackagePublisher interface {
	PublishKeyPackage(
		ctx context.Context,
		accessToken, deviceID string,
		reference, wire []byte,
		trustVersion uint64,
		notBefore, notAfter time.Time,
	) (*domain.KeyPackage, error)
}

type keyPackageTaker interface {
	TakeKeyPackageForRoom(
		ctx context.Context,
		accessToken, roomID, peerUserID, peerDeviceID string,
		peerTrustVersion uint64,
	) (*domain.KeyPackage, error)
}

func keyPackageTimestamp(ts *timestamppb.Timestamp) (time.Time, bool) {
	if ts == nil || ts.CheckValid() != nil {
		return time.Time{}, false
	}
	return ts.AsTime(), true
}

// PublishKeyPackage stores one ordinary KeyPackage for the token owner's
// device. The response carries bounded metadata and reference only, never the
// opaque wire or the raw access token.
func (h *AuthGRPCHandler) PublishKeyPackage(
	ctx context.Context,
	req *authv1.PublishKeyPackageRequest,
) (*authv1.PublishKeyPackageResponse, error) {
	notBefore, ok := keyPackageTimestamp(req.GetNotBefore())
	if !ok {
		return nil, toStatus(validator.ErrInvalidKeyPackage)
	}
	notAfter, ok := keyPackageTimestamp(req.GetNotAfter())
	if !ok {
		return nil, toStatus(validator.ErrInvalidKeyPackage)
	}
	publisher, ok := h.svc.(keyPackagePublisher)
	if !ok {
		return nil, toStatus(service.ErrKeyPackageUnavailable)
	}
	published, err := publisher.PublishKeyPackage(
		ctx,
		req.GetAccessToken(),
		req.GetDeviceId(),
		req.GetReference(),
		req.GetWire(),
		req.GetTrustVersion(),
		notBefore,
		notAfter,
	)
	if err != nil {
		return nil, toStatus(err)
	}
	if published == nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.PublishKeyPackageResponse{
		Accepted: true,
		KeyPackage: &authv1.KeyPackagePublication{
			DeviceId:     published.DeviceID,
			Reference:    append([]byte(nil), published.Reference...),
			WireDigest:   append([]byte(nil), published.WireDigest...),
			TrustVersion: published.TrustVersion,
			NotBefore:    timestamppb.New(published.NotBefore),
			NotAfter:     timestamppb.New(published.NotAfter),
			PublishedAt:  timestamppb.New(published.PublishedAt),
		},
	}, nil
}

// TakeKeyPackageForRoom returns one consumed ordinary KeyPackage wire to the
// internal Chat service. The response includes the explicit authorized room id
// and metadata lifetime; logs never include the wire, digest or access token.
func (h *AuthGRPCHandler) TakeKeyPackageForRoom(
	ctx context.Context,
	req *authv1.TakeKeyPackageForRoomRequest,
) (*authv1.TakeKeyPackageForRoomResponse, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "chat"); err != nil {
		return nil, err
	}
	taker, ok := h.svc.(keyPackageTaker)
	if !ok {
		return nil, toStatus(service.ErrKeyPackageTakeUnavailable)
	}
	taken, err := taker.TakeKeyPackageForRoom(
		ctx,
		req.GetAccessToken(),
		req.GetRoomId(),
		req.GetPeerUserId(),
		req.GetPeerDeviceId(),
		req.GetPeerTrustVersion(),
	)
	if err != nil {
		return nil, toStatus(err)
	}
	if taken == nil || len(taken.Wire) == 0 || len(taken.WireDigest) != sha256.Size ||
		len(taken.Reference) != validator.KeyPackageReferenceSize {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.TakeKeyPackageForRoomResponse{
		RoomId:       req.GetRoomId(),
		UserId:       taken.UserID,
		DeviceId:     taken.DeviceID,
		Reference:    append([]byte(nil), taken.Reference...),
		Wire:         append([]byte(nil), taken.Wire...),
		WireDigest:   append([]byte(nil), taken.WireDigest...),
		TrustVersion: taken.TrustVersion,
		NotBefore:    timestamppb.New(taken.NotBefore),
		NotAfter:     timestamppb.New(taken.NotAfter),
	}, nil
}
