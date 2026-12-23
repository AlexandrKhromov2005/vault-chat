package handler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

type keyPackageHandlerService struct {
	*mocks.MockAuthService
	publish func(
		ctx context.Context,
		accessToken, deviceID string,
		reference, wire []byte,
		trustVersion uint64,
		notBefore, notAfter time.Time,
	) (*domain.KeyPackage, error)
}

func (s *keyPackageHandlerService) PublishKeyPackage(
	ctx context.Context,
	accessToken, deviceID string,
	reference, wire []byte,
	trustVersion uint64,
	notBefore, notAfter time.Time,
) (*domain.KeyPackage, error) {
	if s.publish == nil {
		return nil, errors.New("unexpected publish call")
	}
	return s.publish(ctx, accessToken, deviceID, reference, wire, trustVersion, notBefore, notAfter)
}

func newKeyPackageHandler(
	t *testing.T,
	publish func(
		ctx context.Context,
		accessToken, deviceID string,
		reference, wire []byte,
		trustVersion uint64,
		notBefore, notAfter time.Time,
	) (*domain.KeyPackage, error),
) *handler.AuthGRPCHandler {
	t.Helper()
	return handler.NewAuthGRPCHandler(&keyPackageHandlerService{
		MockAuthService: mocks.NewMockAuthService(t),
		publish:         publish,
	})
}

func keyPackageHandlerRequest() (*authv1.PublishKeyPackageRequest, time.Time, time.Time, []byte, []byte) {
	reference := bytes.Repeat([]byte{0x22}, validator.KeyPackageReferenceSize)
	wire := []byte("never-return-this-raw-key-package-wire")
	notBefore := time.Date(2030, 1, 1, 0, 0, 0, 123456000, time.UTC)
	notAfter := notBefore.Add(48 * time.Hour)
	return &authv1.PublishKeyPackageRequest{
		AccessToken:  "never-return-this-access-token",
		DeviceId:     handlerDeviceID,
		Reference:    reference,
		Wire:         wire,
		TrustVersion: 3,
		NotBefore:    timestamppb.New(notBefore),
		NotAfter:     timestamppb.New(notAfter),
	}, notBefore, notAfter, reference, wire
}

func TestAuthGRPCHandler_PublishKeyPackage(t *testing.T) {
	ctx := context.Background()
	req, notBefore, notAfter, reference, wire := keyPackageHandlerRequest()
	digest := sha256.Sum256(wire)
	publishedAt := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	var (
		gotToken     string
		gotDevice    string
		gotReference []byte
		gotWire      []byte
		gotVersion   uint64
		gotNotBefore time.Time
		gotNotAfter  time.Time
	)
	h := newKeyPackageHandler(t, func(
		_ context.Context,
		accessToken, deviceID string,
		ref, rawWire []byte,
		trustVersion uint64,
		before, after time.Time,
	) (*domain.KeyPackage, error) {
		gotToken = accessToken
		gotDevice = deviceID
		gotReference = append([]byte(nil), ref...)
		gotWire = append([]byte(nil), rawWire...)
		gotVersion = trustVersion
		gotNotBefore = before
		gotNotAfter = after
		return &domain.KeyPackage{
			UserID:       handlerUserID,
			DeviceID:     handlerDeviceID,
			Reference:    append([]byte(nil), reference...),
			WireDigest:   digest[:],
			Wire:         append([]byte(nil), wire...),
			TrustVersion: 3,
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			PublishedAt:  publishedAt,
		}, nil
	})

	resp, err := h.PublishKeyPackage(ctx, req)
	require.NoError(t, err)
	require.True(t, resp.GetAccepted())
	require.NotNil(t, resp.GetKeyPackage())
	require.Equal(t, handlerDeviceID, resp.GetKeyPackage().GetDeviceId())
	require.Equal(t, reference, resp.GetKeyPackage().GetReference())
	require.Equal(t, digest[:], resp.GetKeyPackage().GetWireDigest())
	require.Equal(t, uint64(3), resp.GetKeyPackage().GetTrustVersion())
	require.Equal(t, notBefore.Unix(), resp.GetKeyPackage().GetNotBefore().GetSeconds())
	require.Equal(t, notAfter.Unix(), resp.GetKeyPackage().GetNotAfter().GetSeconds())
	require.Equal(t, publishedAt.Unix(), resp.GetKeyPackage().GetPublishedAt().GetSeconds())

	require.Equal(t, req.GetAccessToken(), gotToken)
	require.Equal(t, req.GetDeviceId(), gotDevice)
	require.Equal(t, req.GetReference(), gotReference)
	require.Equal(t, req.GetWire(), gotWire)
	require.Equal(t, req.GetTrustVersion(), gotVersion)
	require.True(t, gotNotBefore.Equal(notBefore))
	require.True(t, gotNotAfter.Equal(notAfter))

	encoded, err := proto.Marshal(resp)
	require.NoError(t, err)
	require.False(t, bytes.Contains(encoded, []byte(req.GetAccessToken())), "response must not contain raw access token")
	require.False(t, bytes.Contains(encoded, wire), "response must not contain opaque key package wire")
}

func TestAuthGRPCHandler_PublishKeyPackage_RejectsMissingOrInvalidTimestamps(t *testing.T) {
	ctx := context.Background()
	validReq, _, _, _, _ := keyPackageHandlerRequest()

	invalidBefore := &timestamppb.Timestamp{Seconds: 253402300800}
	invalidAfter := &timestamppb.Timestamp{Seconds: 253402300800}
	missingBefore := proto.Clone(validReq).(*authv1.PublishKeyPackageRequest)
	missingBefore.NotBefore = nil
	missingAfter := proto.Clone(validReq).(*authv1.PublishKeyPackageRequest)
	missingAfter.NotAfter = nil
	badBefore := proto.Clone(validReq).(*authv1.PublishKeyPackageRequest)
	badBefore.NotBefore = invalidBefore
	badAfter := proto.Clone(validReq).(*authv1.PublishKeyPackageRequest)
	badAfter.NotAfter = invalidAfter

	for _, tc := range []struct {
		name string
		req  *authv1.PublishKeyPackageRequest
	}{
		{"nil request", nil},
		{"missing not_before", missingBefore},
		{"missing not_after", missingAfter},
		{"invalid not_before", badBefore},
		{"invalid not_after", badAfter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := newKeyPackageHandler(t, func(
				context.Context, string, string, []byte, []byte, uint64, time.Time, time.Time,
			) (*domain.KeyPackage, error) {
				called = true
				return &domain.KeyPackage{}, nil
			})
			_, err := h.PublishKeyPackage(ctx, tc.req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Equal(t, "invalid key package", status.Convert(err).Message())
			require.False(t, called)
		})
	}
}

func TestAuthGRPCHandler_PublishKeyPackage_Errors(t *testing.T) {
	ctx := context.Background()
	req, _, _, _, _ := keyPackageHandlerRequest()

	for _, tc := range []struct {
		name    string
		err     error
		code    codes.Code
		message string
	}{
		{"invalid token", service.ErrInvalidToken, codes.Unauthenticated, "invalid token"},
		{"invalid key package", validator.ErrInvalidKeyPackage, codes.InvalidArgument, "invalid key package"},
		{"stale trust version", service.ErrKeyPackageStale, codes.FailedPrecondition, "key package trust version stale"},
		{"conflict", service.ErrKeyPackageConflict, codes.AlreadyExists, "key package conflict"},
		{"publication budget", service.ErrKeyPackageBudget, codes.ResourceExhausted, "key package publication budget exceeded"},
		{"package limit", service.ErrKeyPackageLimit, codes.ResourceExhausted, "key package limit reached"},
		{"unavailable", service.ErrKeyPackageUnavailable, codes.Unavailable, "key package publication unavailable"},
		{"foreign or missing device", service.ErrDeviceNotFound, codes.NotFound, "device not found"},
		{"revoked device", service.ErrDeviceRevoked, codes.FailedPrecondition, "device is revoked"},
		{"missing device trust", service.ErrDeviceTrustNotFound, codes.NotFound, "device trust not found"},
		{"internal", errors.New("sensitive backend detail"), codes.Internal, "internal error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newKeyPackageHandler(t, func(
				context.Context, string, string, []byte, []byte, uint64, time.Time, time.Time,
			) (*domain.KeyPackage, error) {
				return nil, tc.err
			})
			_, err := h.PublishKeyPackage(ctx, req)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
		})
	}

	t.Run("nil result is internal", func(t *testing.T) {
		h := newKeyPackageHandler(t, func(
			context.Context, string, string, []byte, []byte, uint64, time.Time, time.Time,
		) (*domain.KeyPackage, error) {
			return nil, nil
		})
		_, err := h.PublishKeyPackage(ctx, req)
		require.Equal(t, codes.Internal, status.Code(err))
		require.Equal(t, "internal error", status.Convert(err).Message())
	})

	t.Run("missing publisher is unavailable", func(t *testing.T) {
		h := handler.NewAuthGRPCHandler(mocks.NewMockAuthService(t))
		_, err := h.PublishKeyPackage(ctx, req)
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.Equal(t, "key package publication unavailable", status.Convert(err).Message())
	})
}
