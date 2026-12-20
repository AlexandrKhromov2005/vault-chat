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

func TestAuthGRPCHandler_PublishDeviceTrust(t *testing.T) {
	updatedAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	state := &domain.DeviceTrust{
		UserID: handlerUserID, Version: 2, ListWire: []byte("list"), LinkWire: []byte("link"), UpdatedAt: updatedAt,
	}
	svc := mocks.NewMockAuthService(t)
	h := handler.NewAuthGRPCHandler(svc)
	svc.EXPECT().PublishDeviceTrust(mock.Anything, "access", uint64(2), []byte("list"), []byte("link")).Return(state, nil)

	resp, err := h.PublishDeviceTrust(context.Background(), &authv1.PublishDeviceTrustRequest{
		AccessToken: "access", Version: 2, ListWire: []byte("list"), LinkWire: []byte("link"),
	})
	require.NoError(t, err)
	require.Equal(t, handlerUserID, resp.GetTrust().GetUserId())
	require.Equal(t, uint64(2), resp.GetTrust().GetVersion())
	require.Equal(t, []byte("list"), resp.GetTrust().GetListWire())
	require.Equal(t, []byte("link"), resp.GetTrust().GetLinkWire())
	require.Equal(t, updatedAt.Unix(), resp.GetTrust().GetUpdatedAt().GetSeconds())
}

func TestAuthGRPCHandler_GetDeviceTrust(t *testing.T) {
	state := &domain.DeviceTrust{
		UserID: handlerUserID, Version: 1, ListWire: []byte("list"), UpdatedAt: time.Unix(1, 0).UTC(),
	}
	svc := mocks.NewMockAuthService(t)
	h := handler.NewAuthGRPCHandler(svc)
	svc.EXPECT().GetDeviceTrust(mock.Anything, "access", handlerUserID).Return(state, nil)

	resp, err := h.GetDeviceTrust(context.Background(), &authv1.GetDeviceTrustRequest{
		AccessToken: "access", UserId: handlerUserID,
	})
	require.NoError(t, err)
	require.Equal(t, state.UserID, resp.GetTrust().GetUserId())
	require.Equal(t, state.ListWire, resp.GetTrust().GetListWire())
	require.Nil(t, resp.GetTrust().GetLinkWire())
}

func TestAuthGRPCHandler_DeviceTrustErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		code    codes.Code
		message string
	}{
		{name: "invalid", err: validator.ErrInvalidDeviceTrust, code: codes.InvalidArgument, message: "invalid device trust state"},
		{name: "conflict", err: service.ErrDeviceTrustConflict, code: codes.AlreadyExists, message: "device trust version conflict"},
		{name: "missing", err: service.ErrDeviceTrustNotFound, code: codes.NotFound, message: "device trust not found"},
		{name: "unavailable", err: service.ErrDeviceUnavailable, code: codes.Unavailable, message: "device identity unavailable"},
		{name: "unauthenticated", err: service.ErrInvalidToken, code: codes.Unauthenticated, message: "invalid token"},
	} {
		t.Run(tc.name+" publish", func(t *testing.T) {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().PublishDeviceTrust(mock.Anything, "access", uint64(1), []byte("list"), []byte(nil)).Return(nil, tc.err)
			_, err := h.PublishDeviceTrust(context.Background(), &authv1.PublishDeviceTrustRequest{
				AccessToken: "access", Version: 1, ListWire: []byte("list"),
			})
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
		})
		t.Run(tc.name+" get", func(t *testing.T) {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().GetDeviceTrust(mock.Anything, "access", handlerUserID).Return(nil, tc.err)
			_, err := h.GetDeviceTrust(context.Background(), &authv1.GetDeviceTrustRequest{
				AccessToken: "access", UserId: handlerUserID,
			})
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
		})
	}

	t.Run("internal errors and nil states are opaque", func(t *testing.T) {
		for _, result := range []struct {
			state *domain.DeviceTrust
			err   error
		}{{state: nil, err: nil}, {state: nil, err: errors.New("sensitive backend detail")}} {
			svc := mocks.NewMockAuthService(t)
			h := handler.NewAuthGRPCHandler(svc)
			svc.EXPECT().GetDeviceTrust(mock.Anything, "access", handlerUserID).Return(result.state, result.err)
			_, err := h.GetDeviceTrust(context.Background(), &authv1.GetDeviceTrustRequest{
				AccessToken: "access", UserId: handlerUserID,
			})
			require.Equal(t, codes.Internal, status.Code(err))
			require.Equal(t, "internal error", status.Convert(err).Message())
		}
	})
}
