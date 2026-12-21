package router_test

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	handlermocks "github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
	middlewaremocks "github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
)

const routerDeviceID = "33333333-3333-4333-8333-333333333333"

func newDeviceRouterFixture(t *testing.T) *fixture {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	f := &fixture{
		auth:      handlermocks.NewMockAuthClient(t),
		chat:      handlermocks.NewMockChatClient(t),
		validator: middlewaremocks.NewMockTokenValidator(t),
		limiter:   middlewaremocks.NewMockLimiter(t),
	}
	f.handler = router.New(router.Deps{
		Auth:           handler.NewAuthHandler(f.auth, logger),
		Health:         handler.NewHealth(map[string]handler.Check{"auth": func(context.Context) error { return nil }}, logger),
		TokenValidator: f.validator,
		Limiter:        f.limiter,
		Logger:         logger,
		MaxBodyBytes:   8 << 10,
		RequestTimeout: time.Second,
	})
	return f
}

func TestRouter_DeviceRoutesRequireIdentity(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/devices/enrollment/challenge"},
		{http.MethodPost, "/api/v1/devices/enrollment/complete"},
		{http.MethodGet, "/api/v1/devices/" + routerDeviceID},
		{http.MethodDelete, "/api/v1/devices/" + routerDeviceID},
		{http.MethodPut, "/api/v1/devices/trust"},
		{http.MethodGet, "/api/v1/users/" + routerDeviceID + "/device-trust"},
	} {
		f := newDeviceRouterFixture(t)
		f.allow("ip:203.0.113.7")
		rec := f.serve(httptest.NewRequest(tc.method, tc.path, nil))
		require.Equal(t, http.StatusUnauthorized, rec.Code, tc.method+" "+tc.path)
	}
}

func TestRouter_DeviceEnrollmentRoutes(t *testing.T) {
	publicKey := []byte{1, 2, 3}
	challenge := []byte{4, 5, 6}
	signature := []byte{7, 8, 9}
	key64 := base64.StdEncoding.EncodeToString(publicKey)
	challenge64 := base64.StdEncoding.EncodeToString(challenge)
	signature64 := base64.StdEncoding.EncodeToString(signature)
	expiresAt := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	enrolledAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

	f := newDeviceRouterFixture(t)
	for range 4 {
		f.allow("ip:203.0.113.7")
		f.allow("user:u-1")
	}
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Times(4)
	f.auth.EXPECT().BeginDeviceEnrollment(mock.Anything, &authv1.BeginDeviceEnrollmentRequest{
		AccessToken: "tok", DeviceId: routerDeviceID, PublicKey: publicKey,
	}).Return(&authv1.BeginDeviceEnrollmentResponse{
		Challenge: challenge, ExpiresAt: timestamppb.New(expiresAt), Audience: "vault-chat-auth",
	}, nil)
	f.auth.EXPECT().CompleteDeviceEnrollment(mock.Anything, &authv1.CompleteDeviceEnrollmentRequest{
		AccessToken: "tok", DeviceId: routerDeviceID, PublicKey: publicKey,
		Challenge: challenge, Signature: signature,
	}).Return(&authv1.CompleteDeviceEnrollmentResponse{Device: &authv1.Device{
		DeviceId: routerDeviceID, PublicKey: publicKey, Algorithm: "ed25519", EnrolledAt: timestamppb.New(enrolledAt),
	}}, nil)
	f.auth.EXPECT().GetDevice(mock.Anything, &authv1.GetDeviceRequest{
		AccessToken: "tok", DeviceId: routerDeviceID,
	}).Return(&authv1.GetDeviceResponse{Device: &authv1.Device{
		DeviceId: routerDeviceID, PublicKey: publicKey, Algorithm: "ed25519", EnrolledAt: timestamppb.New(enrolledAt),
	}}, nil)
	f.auth.EXPECT().RevokeDevice(mock.Anything, &authv1.RevokeDeviceRequest{
		AccessToken: "tok", DeviceId: routerDeviceID,
	}).Return(&authv1.RevokeDeviceResponse{}, nil)

	requests := []*http.Request{
		httptest.NewRequest(http.MethodPost, "/api/v1/devices/enrollment/challenge",
			strings.NewReader(`{"device_id":"`+routerDeviceID+`","public_key":"`+key64+`"}`)),
		httptest.NewRequest(http.MethodPost, "/api/v1/devices/enrollment/complete",
			strings.NewReader(`{"device_id":"`+routerDeviceID+`","public_key":"`+key64+`","challenge":"`+challenge64+`","signature":"`+signature64+`"}`)),
		httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+routerDeviceID, nil),
		httptest.NewRequest(http.MethodDelete, "/api/v1/devices/"+routerDeviceID, nil),
	}
	wantCodes := []int{http.StatusOK, http.StatusOK, http.StatusOK, http.StatusNoContent}
	for i, req := range requests {
		if req.Body != nil && req.Method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer tok")
		rec := f.serve(req)
		require.Equal(t, wantCodes[i], rec.Code, req.Method+" "+req.URL.Path)
		if req.Method == http.MethodGet {
			require.Contains(t, rec.Body.String(), routerDeviceID)
		}
	}
}

func TestRouter_DeviceTrustRoutes(t *testing.T) {
	updatedAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	f := newDeviceRouterFixture(t)
	for range 2 {
		f.allow("ip:203.0.113.7")
		f.allow("user:u-1")
	}
	f.validator.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "tok"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: "u-1"}, nil).Times(2)
	f.auth.EXPECT().PublishDeviceTrust(mock.Anything, &authv1.PublishDeviceTrustRequest{
		AccessToken: "tok", Version: 1, ListWire: []byte{0xab}, LinkWire: nil,
	}).Return(&authv1.PublishDeviceTrustResponse{Trust: &authv1.DeviceTrust{
		UserId: "u-1", Version: 1, ListWire: []byte{0xab}, UpdatedAt: timestamppb.New(updatedAt),
	}}, nil)
	f.auth.EXPECT().GetDeviceTrust(mock.Anything, &authv1.GetDeviceTrustRequest{
		AccessToken: "tok", UserId: "u-2",
	}).Return(&authv1.GetDeviceTrustResponse{Trust: &authv1.DeviceTrust{
		UserId: "u-2", Version: 1, ListWire: []byte{0xcd}, UpdatedAt: timestamppb.New(updatedAt),
	}}, nil)

	publish := httptest.NewRequest(http.MethodPut, "/api/v1/devices/trust", strings.NewReader(`{"version":1,"list_wire":"ab"}`))
	publish.Header.Set("Content-Type", "application/json")
	publish.Header.Set("Authorization", "Bearer tok")
	require.Equal(t, http.StatusOK, f.serve(publish).Code)
	get := httptest.NewRequest(http.MethodGet, "/api/v1/users/u-2/device-trust", nil)
	get.Header.Set("Authorization", "Bearer tok")
	rec := f.serve(get)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"list_wire":"cd"`)
}

func TestRouter_DeviceCollectionIsNotListed(t *testing.T) {
	f := newFixture(t)
	f.allow("ip:203.0.113.7")
	require.Equal(t, http.StatusNotFound, f.serve(httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)).Code)
}
