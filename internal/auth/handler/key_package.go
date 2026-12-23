package handler

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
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
