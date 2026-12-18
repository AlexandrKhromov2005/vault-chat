package handler_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

const (
	handlerDeviceID = "33333333-3333-4333-8333-333333333333"
	handlerUserID   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

func TestAuthGRPCHandler_BeginDeviceEnrollment(t *testing.T) {
	expiresAt := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	challenge := []byte{1, 2, 3}
	publicKey := []byte{4, 5, 6}

	t.Run("success", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().BeginDeviceEnrollment(mock.Anything, "access", handlerDeviceID, publicKey).
			Return(&service.DeviceEnrollmentChallenge{
				Challenge: challenge, ExpiresAt: expiresAt, Audience: validator.DeviceEnrollmentAudience,
			}, nil)

		resp, err := h.BeginDeviceEnrollment(context.Background(), &authv1.BeginDeviceEnrollmentRequest{
			AccessToken: "access", DeviceId: handlerDeviceID, PublicKey: publicKey,
		})
		require.NoError(t, err)
		require.Equal(t, challenge, resp.GetChallenge())
		require.Equal(t, expiresAt.Unix(), resp.GetExpiresAt().GetSeconds())
		require.Equal(t, validator.DeviceEnrollmentAudience, resp.GetAudience())
	})

	t.Run("nil challenge is internal", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().BeginDeviceEnrollment(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(nil, nil)
		_, err := h.BeginDeviceEnrollment(context.Background(), &authv1.BeginDeviceEnrollmentRequest{})
		require.Equal(t, codes.Internal, status.Code(err))
	})

	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
	}{
		{"invalid token", service.ErrInvalidToken, codes.Unauthenticated},
		{"invalid device id", validator.ErrInvalidDeviceID, codes.InvalidArgument},
		{"invalid public key", validator.ErrInvalidDevicePublicKey, codes.InvalidArgument},
		{"invalid enrollment", validator.ErrInvalidDeviceEnrollment, codes.InvalidArgument},
		{"invalid audience", validator.ErrInvalidDeviceEnrollmentAudience, codes.InvalidArgument},
		{"unavailable", service.ErrDeviceUnavailable, codes.Unavailable},
		{"internal", errors.New("db down"), codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().BeginDeviceEnrollment(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Return(nil, tc.err)
			_, err := h.BeginDeviceEnrollment(context.Background(), &authv1.BeginDeviceEnrollmentRequest{})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}

func TestAuthGRPCHandler_CompleteDeviceEnrollment(t *testing.T) {
	enrolledAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	publicKey := []byte{7, 8, 9}
	challenge := []byte{1, 2, 3}
	signature := []byte{4, 5, 6}
	device := &domain.Device{
		UserID: handlerUserID, DeviceID: handlerDeviceID, Algorithm: validator.DeviceAlgorithmEd25519,
		PublicKey: publicKey, EnrolledAt: enrolledAt,
	}

	t.Run("success", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().CompleteDeviceEnrollment(mock.Anything, "access", handlerDeviceID, publicKey, challenge, signature).
			Return(device, nil)

		resp, err := h.CompleteDeviceEnrollment(context.Background(), &authv1.CompleteDeviceEnrollmentRequest{
			AccessToken: "access", DeviceId: handlerDeviceID, PublicKey: publicKey,
			Challenge: challenge, Signature: signature,
		})
		require.NoError(t, err)
		require.Equal(t, handlerDeviceID, resp.GetDevice().GetDeviceId())
		require.Equal(t, publicKey, resp.GetDevice().GetPublicKey())
		require.Equal(t, validator.DeviceAlgorithmEd25519, resp.GetDevice().GetAlgorithm())
		require.Equal(t, enrolledAt.Unix(), resp.GetDevice().GetEnrolledAt().GetSeconds())
		require.Nil(t, resp.GetDevice().GetRevokedAt())
	})

	t.Run("nil device is internal", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().CompleteDeviceEnrollment(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(nil, nil)
		_, err := h.CompleteDeviceEnrollment(context.Background(), &authv1.CompleteDeviceEnrollmentRequest{})
		require.Equal(t, codes.Internal, status.Code(err))
	})

	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
	}{
		{"invalid token", service.ErrInvalidToken, codes.Unauthenticated},
		{"invalid device id", validator.ErrInvalidDeviceID, codes.InvalidArgument},
		{"invalid public key", validator.ErrInvalidDevicePublicKey, codes.InvalidArgument},
		{"invalid challenge", validator.ErrInvalidDeviceChallenge, codes.InvalidArgument},
		{"invalid signature", validator.ErrInvalidDeviceSignature, codes.InvalidArgument},
		{"invalid proof", service.ErrDeviceEnrollmentInvalid, codes.FailedPrecondition},
		{"conflicting key", service.ErrDeviceKeyConflict, codes.AlreadyExists},
		{"revoked", service.ErrDeviceRevoked, codes.FailedPrecondition},
		{"limit", service.ErrDeviceLimit, codes.FailedPrecondition},
		{"unavailable", service.ErrDeviceUnavailable, codes.Unavailable},
		{"internal", errors.New("db down"), codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().CompleteDeviceEnrollment(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Return(nil, tc.err)
			_, err := h.CompleteDeviceEnrollment(context.Background(), &authv1.CompleteDeviceEnrollmentRequest{})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}

func TestAuthGRPCHandler_GetDevice(t *testing.T) {
	enrolledAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	revokedAt := enrolledAt.Add(time.Hour)
	device := &domain.Device{
		UserID: handlerUserID, DeviceID: handlerDeviceID, Algorithm: validator.DeviceAlgorithmEd25519,
		PublicKey: []byte{1, 2}, EnrolledAt: enrolledAt,
	}
	t.Run("active device", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().GetDevice(mock.Anything, "access", handlerDeviceID).Return(device, nil)
		resp, err := h.GetDevice(context.Background(), &authv1.GetDeviceRequest{AccessToken: "access", DeviceId: handlerDeviceID})
		require.NoError(t, err)
		require.Equal(t, handlerDeviceID, resp.GetDevice().GetDeviceId())
		require.Equal(t, enrolledAt.Unix(), resp.GetDevice().GetEnrolledAt().GetSeconds())
		require.Nil(t, resp.GetDevice().GetRevokedAt())
	})

	t.Run("revoked device remains visible to its owner", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		revoked := *device
		revoked.RevokedAt = &revokedAt
		svc.EXPECT().GetDevice(mock.Anything, "access", handlerDeviceID).Return(&revoked, nil)
		resp, err := h.GetDevice(context.Background(), &authv1.GetDeviceRequest{AccessToken: "access", DeviceId: handlerDeviceID})
		require.NoError(t, err)
		require.Equal(t, revokedAt.Unix(), resp.GetDevice().GetRevokedAt().GetSeconds())
	})

	t.Run("nil device is internal", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().GetDevice(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
		_, err := h.GetDevice(context.Background(), &authv1.GetDeviceRequest{})
		require.Equal(t, codes.Internal, status.Code(err))
	})

	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
	}{
		{"invalid token", service.ErrInvalidToken, codes.Unauthenticated},
		{"invalid device id", validator.ErrInvalidDeviceID, codes.InvalidArgument},
		{"not found", service.ErrDeviceNotFound, codes.NotFound},
		{"unavailable", service.ErrDeviceUnavailable, codes.Unavailable},
		{"internal", errors.New("db down"), codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().GetDevice(mock.Anything, mock.Anything, mock.Anything).Return(nil, tc.err)
			_, err := h.GetDevice(context.Background(), &authv1.GetDeviceRequest{})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}

func TestAuthGRPCHandler_RevokeDevice(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		svc := mocks.NewMockAuthService(t)
		h := handler.NewAuthGRPCHandler(svc)
		svc.EXPECT().RevokeDevice(mock.Anything, "access", handlerDeviceID).Return(nil)
		_, err := h.RevokeDevice(context.Background(), &authv1.RevokeDeviceRequest{AccessToken: "access", DeviceId: handlerDeviceID})
		require.NoError(t, err)
	})
	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
	}{
		{"invalid token", service.ErrInvalidToken, codes.Unauthenticated},
		{"invalid device id", validator.ErrInvalidDeviceID, codes.InvalidArgument},
		{"not found", service.ErrDeviceNotFound, codes.NotFound},
		{"unavailable", service.ErrDeviceUnavailable, codes.Unavailable},
		{"internal", errors.New("db down"), codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().RevokeDevice(mock.Anything, mock.Anything, mock.Anything).Return(tc.err)
			_, err := h.RevokeDevice(context.Background(), &authv1.RevokeDeviceRequest{})
			require.Equal(t, tc.code, status.Code(err))
		})
	}
}
