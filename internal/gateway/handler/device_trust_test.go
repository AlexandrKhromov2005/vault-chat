package handler_test

import (
	"bytes"
	"encoding/hex"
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
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
)

func TestAuthHandler_PublishDeviceTrust(t *testing.T) {
	updatedAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	listWire := []byte{0, 1, 0xab, 0xff}
	linkWire := []byte{2, 3}
	h, client, _ := newAuthHandler(t)
	client.EXPECT().PublishDeviceTrust(mock.Anything, &authv1.PublishDeviceTrustRequest{
		AccessToken: "access-1", Version: 2, ListWire: listWire, LinkWire: linkWire,
	}).Return(&authv1.PublishDeviceTrustResponse{Trust: &authv1.DeviceTrust{
		UserId: gatewayDeviceID, Version: 2, ListWire: listWire, LinkWire: linkWire, UpdatedAt: timestamppb.New(updatedAt),
	}}, nil)

	rec := httptest.NewRecorder()
	h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/api/v1/devices/trust",
		`{"version":2,"list_wire":"0001abff","link_wire":"0203"}`, true))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"user_id":"`+gatewayDeviceID+`","version":2,"list_wire":"0001abff","link_wire":"0203","updated_at":"2030-01-02T03:04:05Z"}`, rec.Body.String())
}

func TestAuthHandler_PublishDeviceTrustBudgetAndCanonicalHex(t *testing.T) {
	t.Run("maximum list and link fit", func(t *testing.T) {
		listWire := bytes.Repeat([]byte{0xab}, 65536)
		linkWire := bytes.Repeat([]byte{0xcd}, 65536)
		h, client, _ := newAuthHandler(t)
		client.EXPECT().PublishDeviceTrust(mock.Anything, &authv1.PublishDeviceTrustRequest{
			AccessToken: "access-1", Version: 2, ListWire: listWire, LinkWire: linkWire,
		}).Return(&authv1.PublishDeviceTrustResponse{Trust: &authv1.DeviceTrust{
			UserId: gatewayDeviceID, Version: 2, ListWire: listWire, LinkWire: linkWire, UpdatedAt: timestamppb.New(time.Unix(1, 0)),
		}}, nil)
		rec := httptest.NewRecorder()
		body := `{"version":2,"list_wire":"` + hex.EncodeToString(listWire) + `","link_wire":"` + hex.EncodeToString(linkWire) + `"}`
		h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/", body, true))
		require.Equal(t, http.StatusOK, rec.Code)
	})

	for name, body := range map[string]string{
		"empty list":      `{"version":1,"list_wire":""}`,
		"odd hex":         `{"version":1,"list_wire":"0"}`,
		"uppercase hex":   `{"version":1,"list_wire":"AB"}`,
		"non hex":         `{"version":1,"list_wire":"zz"}`,
		"odd link":        `{"version":2,"list_wire":"00","link_wire":"0"}`,
		"uppercase link":  `{"version":2,"list_wire":"00","link_wire":"AB"}`,
		"oversized list":  `{"version":1,"list_wire":"` + strings.Repeat("00", 65537) + `"}`,
		"oversized link":  `{"version":2,"list_wire":"00","link_wire":"` + strings.Repeat("00", 65537) + `"}`,
		"unknown field":   `{"version":1,"list_wire":"00","unexpected":true}`,
		"trailing object": `{"version":1,"list_wire":"00"} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _ := newAuthHandler(t)
			rec := httptest.NewRecorder()
			h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/", body, true))
			require.Equal(t, http.StatusBadRequest, rec.Code, body)
		})
	}

	t.Run("body budget is enforced", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/", strings.Repeat(" ", 281*1024), true))
		require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/", `{"version":1,"list_wire":"00"}`, false))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})
}

func TestAuthHandler_PublishDeviceTrustBackendErrors(t *testing.T) {
	for code, want := range map[codes.Code]int{
		codes.InvalidArgument: http.StatusBadRequest,
		codes.Unauthenticated: http.StatusUnauthorized,
		codes.AlreadyExists:   http.StatusConflict,
		codes.Unavailable:     http.StatusServiceUnavailable,
		codes.Internal:        http.StatusInternalServerError,
	} {
		h, client, logs := newAuthHandler(t)
		client.EXPECT().PublishDeviceTrust(mock.Anything, mock.Anything).Return(nil, status.Error(code, "synthetic-secret"))
		rec := httptest.NewRecorder()
		h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/", `{"version":1,"list_wire":"deadbeef"}`, true))
		require.Equal(t, want, rec.Code, code.String())
		require.NotContains(t, logs.String(), "deadbeef", "wire is not logged")
	}

	h, client, _ := newAuthHandler(t)
	client.EXPECT().PublishDeviceTrust(mock.Anything, mock.Anything).Return(&authv1.PublishDeviceTrustResponse{}, nil)
	rec := httptest.NewRecorder()
	h.PublishDeviceTrust(rec, deviceRequest(http.MethodPut, "/", `{"version":1,"list_wire":"00"}`, true))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestAuthHandler_GetDeviceTrust(t *testing.T) {
	updatedAt := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	t.Run("returns opaque lowercase hex", func(t *testing.T) {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().GetDeviceTrust(mock.Anything, &authv1.GetDeviceTrustRequest{
			AccessToken: "access-1", UserId: gatewayDeviceID,
		}).Return(&authv1.GetDeviceTrustResponse{Trust: &authv1.DeviceTrust{
			UserId: gatewayDeviceID, Version: 1, ListWire: []byte{0xab, 0xff}, UpdatedAt: timestamppb.New(updatedAt),
		}}, nil)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodGet, "/", "", true)
		req.SetPathValue("user_id", gatewayDeviceID)
		h.GetDeviceTrust(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"user_id":"`+gatewayDeviceID+`","version":1,"list_wire":"abff","updated_at":"2030-01-02T03:04:05Z"}`, rec.Body.String())
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodGet, "/", "", false)
		req.SetPathValue("user_id", gatewayDeviceID)
		h.GetDeviceTrust(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	for code, want := range map[codes.Code]int{
		codes.InvalidArgument: http.StatusBadRequest,
		codes.Unauthenticated: http.StatusUnauthorized,
		codes.NotFound:        http.StatusNotFound,
		codes.Unavailable:     http.StatusServiceUnavailable,
		codes.Internal:        http.StatusInternalServerError,
	} {
		h, client, _ := newAuthHandler(t)
		client.EXPECT().GetDeviceTrust(mock.Anything, mock.Anything).Return(nil, status.Error(code, "synthetic"))
		rec := httptest.NewRecorder()
		req := deviceRequest(http.MethodGet, "/", "", true)
		req.SetPathValue("user_id", gatewayDeviceID)
		h.GetDeviceTrust(rec, req)
		require.Equal(t, want, rec.Code, code.String())
	}

	h, client, _ := newAuthHandler(t)
	client.EXPECT().GetDeviceTrust(mock.Anything, mock.Anything).Return(&authv1.GetDeviceTrustResponse{}, nil)
	rec := httptest.NewRecorder()
	req := deviceRequest(http.MethodGet, "/", "", true)
	req.SetPathValue("user_id", gatewayDeviceID)
	h.GetDeviceTrust(rec, req)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}
