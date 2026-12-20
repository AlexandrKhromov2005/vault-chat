package handler_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
)

const gatewayDeviceID = "33333333-3333-4333-8333-333333333333"

func deviceRequest(method, target, body string, authenticated bool) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if authenticated {
		r = r.WithContext(middleware.WithIdentity(context.Background(), middleware.Identity{UserID: "u-1", Token: "access-1"}))
	}
	return r
}

func TestAuthHandler_BeginDeviceEnrollment(t *testing.T) {
	expiresAt := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	publicKey := []byte{1, 2, 3}
	challenge := []byte{4, 5, 6}
	key64 := base64.StdEncoding.EncodeToString(publicKey)
	challenge64 := base64.StdEncoding.EncodeToString(challenge)

	t.Run("returns the bounded challenge for the caller", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().BeginDeviceEnrollment(mock.Anything, &authv1.BeginDeviceEnrollmentRequest{
			AccessToken: "access-1", DeviceId: gatewayDeviceID, PublicKey: publicKey,
		}).Return(&authv1.BeginDeviceEnrollmentResponse{
			Challenge: challenge, ExpiresAt: timestamppb.New(expiresAt), Audience: "vault-chat-auth",
		}, nil)
		rec := httptest.NewRecorder()
		h.BeginDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/api/v1/devices/enrollment/challenge",
			`{"device_id":"`+gatewayDeviceID+`","public_key":"`+key64+`"}`, true))
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"challenge":"`+challenge64+`","expires_at":"2030-01-01T00:00:00Z","audience":"vault-chat-auth"}`, rec.Body.String())
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		h.BeginDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/", `{}`, false))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("malformed and oversized bodies never reach auth", func(t *testing.T) {
		for _, body := range []string{
			``, `{}`, `{"device_id":1}`, `{"device_id":"d","public_key":"not-base64!"}`,
			`{"device_id":"d","public_key":"` + key64 + `","algorithm":"ed25519"}`,
			`{"device_id":"d","public_key":"` + key64 + `"} {}`,
			`{"device_id":"d","public_key":"` + strings.Repeat("A", 9<<10) + `"}`,
		} {
			h, _, _ := newAuthHandler(t)
			rec := httptest.NewRecorder()
			req := deviceRequest(http.MethodPost, "/", body, true)
			req.Body = http.MaxBytesReader(rec, req.Body, 8<<10)
			h.BeginDeviceEnrollment(rec, req)
			require.Contains(t, []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge}, rec.Code, body)
		}
	})

	t.Run("oversized trailing body returns 413", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		body := `{"device_id":"d","public_key":"` + key64 + `"}` + strings.Repeat(" ", 9<<10)
		req := deviceRequest(http.MethodPost, "/", body, true)
		req.Body = http.MaxBytesReader(rec, req.Body, 8<<10)
		h.BeginDeviceEnrollment(rec, req)
		require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})

	t.Run("auth errors keep their meaning and never log key material", func(t *testing.T) {
		for code, want := range map[codes.Code]int{
			codes.InvalidArgument:    http.StatusBadRequest,
			codes.Unauthenticated:    http.StatusUnauthorized,
			codes.AlreadyExists:      http.StatusConflict,
			codes.FailedPrecondition: http.StatusConflict,
			codes.Unavailable:        http.StatusServiceUnavailable,
			codes.Internal:           http.StatusInternalServerError,
		} {
			h, client, logs := newAuthHandler(t)
			client.EXPECT().BeginDeviceEnrollment(mock.Anything, mock.Anything).Return(nil, status.Error(code, "synthetic"))
			rec := httptest.NewRecorder()
			h.BeginDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/",
				`{"device_id":"`+gatewayDeviceID+`","public_key":"`+key64+`"}`, true))
			require.Equal(t, want, rec.Code, code.String())
			require.NotContains(t, logs.String(), key64, "public keys are not logged")
		}
	})
}

func TestAuthHandler_CompleteDeviceEnrollment(t *testing.T) {
	enrolledAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	publicKey := []byte{1, 2, 3}
	challenge := []byte{4, 5, 6}
	signature := []byte{7, 8, 9}
	key64 := base64.StdEncoding.EncodeToString(publicKey)
	challenge64 := base64.StdEncoding.EncodeToString(challenge)
	signature64 := base64.StdEncoding.EncodeToString(signature)
	validBody := `{"device_id":"` + gatewayDeviceID + `","public_key":"` + key64 +
		`","challenge":"` + challenge64 + `","signature":"` + signature64 + `"}`

	t.Run("forwards the proof and returns the device", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().CompleteDeviceEnrollment(mock.Anything, &authv1.CompleteDeviceEnrollmentRequest{
			AccessToken: "access-1", DeviceId: gatewayDeviceID, PublicKey: publicKey,
			Challenge: challenge, Signature: signature,
		}).Return(&authv1.CompleteDeviceEnrollmentResponse{Device: &authv1.Device{
			DeviceId: gatewayDeviceID, PublicKey: publicKey, Algorithm: "ed25519",
			EnrolledAt: timestamppb.New(enrolledAt),
		}}, nil)
		rec := httptest.NewRecorder()
		h.CompleteDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/api/v1/devices/enrollment/complete", validBody, true))
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"device_id":"`+gatewayDeviceID+`","public_key":"`+key64+
			`","algorithm":"ed25519","enrolled_at":"2030-01-02T03:04:05Z"}`, rec.Body.String())
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		h.CompleteDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/", validBody, false))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("malformed base64 is rejected before auth", func(t *testing.T) {
		for _, body := range []string{
			``, `{}`,
			`{"device_id":"d","public_key":"","challenge":"` + challenge64 + `","signature":"` + signature64 + `"}`,
			`{"device_id":"d","public_key":"` + key64 + `","challenge":"!","signature":"` + signature64 + `"}`,
			`{"device_id":"d","public_key":"` + key64 + `","challenge":"` + challenge64 + `","signature":""}`,
			`{"device_id":"d","public_key":"` + key64 + `","challenge":"` + challenge64 + `","signature":"` + signature64 + `","algorithm":"ed25519"}`,
			`{"device_id":"d","public_key":"` + key64 + `","challenge":"` + challenge64 + `","signature":"` + signature64 + `"} {}`,
		} {
			h, _, _ := newAuthHandler(t)
			rec := httptest.NewRecorder()
			h.CompleteDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/", body, true))
			require.Equal(t, http.StatusBadRequest, rec.Code, body)
		}
	})

	t.Run("nil device response is internal", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().CompleteDeviceEnrollment(mock.Anything, mock.Anything).
			Return(&authv1.CompleteDeviceEnrollmentResponse{}, nil)
		rec := httptest.NewRecorder()
		h.CompleteDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/", validBody, true))
		require.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("auth errors keep their meaning", func(t *testing.T) {
		for code, want := range map[codes.Code]int{
			codes.InvalidArgument:    http.StatusBadRequest,
			codes.Unauthenticated:    http.StatusUnauthorized,
			codes.AlreadyExists:      http.StatusConflict,
			codes.FailedPrecondition: http.StatusConflict,
			codes.Unavailable:        http.StatusServiceUnavailable,
			codes.Internal:           http.StatusInternalServerError,
		} {
			h, client, logs := newAuthHandler(t)
			client.EXPECT().CompleteDeviceEnrollment(mock.Anything, mock.Anything).Return(nil, status.Error(code, "synthetic"))
			rec := httptest.NewRecorder()
			h.CompleteDeviceEnrollment(rec, deviceRequest(http.MethodPost, "/", validBody, true))
			require.Equal(t, want, rec.Code, code.String())
			require.NotContains(t, logs.String(), signature64, "signatures are not logged")
		}
	})
}

func TestAuthHandler_GetDevice(t *testing.T) {
	enrolledAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	revokedAt := enrolledAt.Add(time.Hour)
	publicKey := []byte{1, 2, 3}
	key64 := base64.StdEncoding.EncodeToString(publicKey)

	t.Run("returns the caller's device including revocation state", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().GetDevice(mock.Anything, &authv1.GetDeviceRequest{
			AccessToken: "access-1", DeviceId: gatewayDeviceID,
		}).Return(&authv1.GetDeviceResponse{Device: &authv1.Device{
			DeviceId: gatewayDeviceID, PublicKey: publicKey, Algorithm: "ed25519",
			EnrolledAt: timestamppb.New(enrolledAt), RevokedAt: timestamppb.New(revokedAt),
		}}, nil)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodGet, "/api/v1/devices/"+gatewayDeviceID, ``, true)
		req.SetPathValue("device_id", gatewayDeviceID)
		h.GetDevice(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"device_id":"`+gatewayDeviceID+`","public_key":"`+key64+
			`","algorithm":"ed25519","enrolled_at":"2030-01-02T03:04:05Z","revoked_at":"2030-01-02T04:04:05Z"}`,
			rec.Body.String())
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodGet, "/", ``, false)
		req.SetPathValue("device_id", gatewayDeviceID)
		h.GetDevice(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("nil device response is internal", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().GetDevice(mock.Anything, mock.Anything).Return(&authv1.GetDeviceResponse{}, nil)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodGet, "/", ``, true)
		req.SetPathValue("device_id", gatewayDeviceID)
		h.GetDevice(rec, req)
		require.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("auth errors keep their meaning", func(t *testing.T) {
		for code, want := range map[codes.Code]int{
			codes.InvalidArgument: http.StatusBadRequest,
			codes.Unauthenticated: http.StatusUnauthorized,
			codes.NotFound:        http.StatusNotFound,
			codes.Unavailable:     http.StatusServiceUnavailable,
			codes.Internal:        http.StatusInternalServerError,
		} {
			h, client, _ := newAuthHandler(t)
			client.EXPECT().GetDevice(mock.Anything, mock.Anything).Return(nil, status.Error(code, "synthetic"))
			rec := httptest.NewRecorder()
			req := deviceRequest(http.MethodGet, "/", ``, true)
			req.SetPathValue("device_id", gatewayDeviceID)
			h.GetDevice(rec, req)
			require.Equal(t, want, rec.Code, code.String())
		}
	})
}

func TestAuthHandler_RevokeDevice(t *testing.T) {
	t.Run("success is no content", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().RevokeDevice(mock.Anything, &authv1.RevokeDeviceRequest{
			AccessToken: "access-1", DeviceId: gatewayDeviceID,
		}).Return(&authv1.RevokeDeviceResponse{}, nil)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodDelete, "/api/v1/devices/"+gatewayDeviceID, ``, true)
		req.SetPathValue("device_id", gatewayDeviceID)
		h.RevokeDevice(rec, req)
		require.Equal(t, http.StatusNoContent, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.Empty(t, rec.Body.String())
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodDelete, "/", ``, false)
		req.SetPathValue("device_id", gatewayDeviceID)
		h.RevokeDevice(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("auth errors keep their meaning", func(t *testing.T) {
		for code, want := range map[codes.Code]int{
			codes.InvalidArgument: http.StatusBadRequest,
			codes.Unauthenticated: http.StatusUnauthorized,
			codes.NotFound:        http.StatusNotFound,
			codes.Unavailable:     http.StatusServiceUnavailable,
			codes.Internal:        http.StatusInternalServerError,
		} {
			h, client, _ := newAuthHandler(t)
			client.EXPECT().RevokeDevice(mock.Anything, mock.Anything).Return(nil, status.Error(code, "synthetic"))
			rec := httptest.NewRecorder()
			req := deviceRequest(http.MethodDelete, "/", ``, true)
			req.SetPathValue("device_id", gatewayDeviceID)
			h.RevokeDevice(rec, req)
			require.Equal(t, want, rec.Code, code.String())
		}
	})
}
