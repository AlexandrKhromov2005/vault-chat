package handler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
)

const (
	keyPackageTakeActorUUID  = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	keyPackageTakeRoomUUID   = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
	keyPackageTakePeerUUID   = "c3d4e5f6-a7b8-4c9d-8e1f-2a3b4c5d6e7f"
	keyPackageTakeDeviceUUID = "d4e5f6a7-b8c9-4d0e-9f2a-3b4c5d6e7f80"
	keyPackageTakeOtherUUID  = "e5f6a7b8-c9d0-4e1f-8a2b-4c5d6e7f8091"
	keyPackageTakeToken      = "synthetic-access-token"
	keyPackageTakeVersion    = "7"
)

type keyPackageTakeTestClient struct {
	*mocks.MockChatClient
	calls int
	take  func(context.Context, *chatv1.TakeKeyPackageForRoomRequest, ...grpc.CallOption) (*chatv1.TakeKeyPackageForRoomResponse, error)
}

func (c *keyPackageTakeTestClient) TakeKeyPackageForRoom(
	ctx context.Context,
	in *chatv1.TakeKeyPackageForRoomRequest,
	opts ...grpc.CallOption,
) (*chatv1.TakeKeyPackageForRoomResponse, error) {
	c.calls++
	if c.take == nil {
		panic("unexpected TakeKeyPackageForRoom RPC")
	}
	return c.take(ctx, in, opts...)
}

func newKeyPackageTakeHandler(
	t *testing.T,
	take func(context.Context, *chatv1.TakeKeyPackageForRoomRequest, ...grpc.CallOption) (*chatv1.TakeKeyPackageForRoomResponse, error),
) (*handler.ChatHandler, *keyPackageTakeTestClient, *bytes.Buffer) {
	t.Helper()
	client := &keyPackageTakeTestClient{
		MockChatClient: mocks.NewMockChatClient(t),
		take:           take,
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	return handler.NewChatHandler(client, logger), client, &logs
}

func noKeyPackageTakeRPC(t *testing.T) func(context.Context, *chatv1.TakeKeyPackageForRoomRequest, ...grpc.CallOption) (*chatv1.TakeKeyPackageForRoomResponse, error) {
	return func(context.Context, *chatv1.TakeKeyPackageForRoomRequest, ...grpc.CallOption) (*chatv1.TakeKeyPackageForRoomResponse, error) {
		t.Fatal("unexpected TakeKeyPackageForRoom RPC")
		return nil, nil
	}
}

func keyPackageTakeBody(deviceID, version string) string {
	return `{"peer_device_id":"` + deviceID + `","peer_trust_version":"` + version + `"}`
}

func keyPackageTakeIdentity() middleware.Identity {
	return middleware.Identity{UserID: keyPackageTakeActorUUID, Token: keyPackageTakeToken}
}

func keyPackageTakeRequest(body string, identity *middleware.Identity) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/rooms/"+keyPackageTakeRoomUUID+"/key-packages/take", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("room_id", keyPackageTakeRoomUUID)
	if identity != nil {
		r = r.WithContext(middleware.WithIdentity(r.Context(), *identity))
	}
	return r
}

func keyPackageTakeAuthenticatedRequest(body string) *http.Request {
	identity := keyPackageTakeIdentity()
	return keyPackageTakeRequest(body, &identity)
}

func keyPackageTakeBackendResponse(now time.Time) *chatv1.TakeKeyPackageForRoomResponse {
	wire := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	digest := sha256.Sum256(wire)
	return &chatv1.TakeKeyPackageForRoomResponse{
		RoomId:       keyPackageTakeRoomUUID,
		UserId:       keyPackageTakePeerUUID,
		DeviceId:     keyPackageTakeDeviceUUID,
		Reference:    bytes.Repeat([]byte{0xab}, 32),
		Wire:         wire,
		WireDigest:   digest[:],
		TrustVersion: 7,
		NotBefore:    timestamppb.New(now.Add(-time.Hour)),
		NotAfter:     timestamppb.New(now.Add(time.Hour)),
	}
}

func requireKeyPackageTakeRejected(t *testing.T, req *http.Request, wantStatus int, wantCode string, forbidden ...string) {
	t.Helper()
	h, client, logs := newKeyPackageTakeHandler(t, noKeyPackageTakeRPC(t))
	rec := httptest.NewRecorder()
	h.TakeKeyPackageForRoom(rec, req)
	require.Equal(t, wantStatus, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, wantCode, body.Error.Code)
	for _, value := range forbidden {
		require.NotContains(t, rec.Body.String(), value)
		require.NotContains(t, logs.String(), value)
	}
	require.NotContains(t, rec.Body.String(), keyPackageTakeToken)
	require.NotContains(t, logs.String(), keyPackageTakeToken)
	require.Equal(t, 0, client.calls)
}

func requireKeyPackageTakeBackendResponseRejected(t *testing.T, resp *chatv1.TakeKeyPackageForRoomResponse) {
	t.Helper()
	h, client, logs := newKeyPackageTakeHandler(t, func(
		context.Context,
		*chatv1.TakeKeyPackageForRoomRequest,
		...grpc.CallOption,
	) (*chatv1.TakeKeyPackageForRoomResponse, error) {
		return resp, nil
	})
	rec := httptest.NewRecorder()
	h.TakeKeyPackageForRoom(rec, keyPackageTakeAuthenticatedRequest(
		keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion),
	))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"error":{"code":"internal","message":"internal error"}}`, rec.Body.String())
	require.Equal(t, 1, client.calls)
	require.Empty(t, logs.String())
}

func TestChatHandler_TakeKeyPackageForRoomForwardsTokenAndReturnsCanonicalResponse(t *testing.T) {
	now := time.Now()
	wire := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	reference := bytes.Repeat([]byte{0xab}, 32)
	digest := sha256.Sum256(wire)
	notBefore := timestamppb.New(now.Add(-time.Hour))
	notAfter := timestamppb.New(now.Add(time.Hour))

	var captured *chatv1.TakeKeyPackageForRoomRequest
	h, client, logs := newKeyPackageTakeHandler(t, func(
		ctx context.Context,
		in *chatv1.TakeKeyPackageForRoomRequest,
		_ ...grpc.CallOption,
	) (*chatv1.TakeKeyPackageForRoomResponse, error) {
		md, ok := metadata.FromOutgoingContext(ctx)
		require.True(t, ok)
		require.Equal(t, []string{"Bearer " + keyPackageTakeToken}, md.Get("authorization"))
		captured = in
		return &chatv1.TakeKeyPackageForRoomResponse{
			RoomId:       keyPackageTakeRoomUUID,
			UserId:       keyPackageTakePeerUUID,
			DeviceId:     keyPackageTakeDeviceUUID,
			Reference:    reference,
			Wire:         wire,
			WireDigest:   digest[:],
			TrustVersion: 7,
			NotBefore:    notBefore,
			NotAfter:     notAfter,
		}, nil
	})

	req := keyPackageTakeAuthenticatedRequest(
		keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion),
	)
	req.Header.Set("Authorization", "Bearer synthetic-header-token")
	rec := httptest.NewRecorder()
	h.TakeKeyPackageForRoom(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.Equal(t, 1, client.calls)
	require.NotNil(t, captured)
	require.Equal(t, keyPackageTakeRoomUUID, captured.GetRoomId())
	require.Equal(t, keyPackageTakeDeviceUUID, captured.GetPeerDeviceId())
	require.Equal(t, uint64(7), captured.GetPeerTrustVersion())
	require.JSONEq(t, `{"room_id":"`+keyPackageTakeRoomUUID+
		`","user_id":"`+keyPackageTakePeerUUID+
		`","device_id":"`+keyPackageTakeDeviceUUID+
		`","reference":"`+hex.EncodeToString(reference)+
		`","wire":"`+hex.EncodeToString(wire)+
		`","wire_digest":"`+hex.EncodeToString(digest[:])+
		`","trust_version":"7","not_before":"`+strconv.FormatInt(notBefore.GetSeconds(), 10)+
		`","not_after":"`+strconv.FormatInt(notAfter.GetSeconds(), 10)+`"}`,
		rec.Body.String())
	require.NotContains(t, rec.Body.String(), keyPackageTakeToken)
	require.Empty(t, logs.String())
}

func TestChatHandler_TakeKeyPackageForRoomRejectsUnauthenticatedAndInvalidActor(t *testing.T) {
	body := keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion)
	for _, tc := range []struct {
		name     string
		identity *middleware.Identity
	}{
		{"missing identity", nil},
		{"missing token", &middleware.Identity{UserID: keyPackageTakeActorUUID, Token: ""}},
		{"empty actor", &middleware.Identity{UserID: "", Token: keyPackageTakeToken}},
		{"nil actor uuid", &middleware.Identity{UserID: "00000000-0000-0000-0000-000000000000", Token: keyPackageTakeToken}},
		{"uppercase actor uuid", &middleware.Identity{UserID: strings.ToUpper(keyPackageTakeActorUUID), Token: keyPackageTakeToken}},
		{"urn actor uuid", &middleware.Identity{UserID: "urn:uuid:" + keyPackageTakeActorUUID, Token: keyPackageTakeToken}},
		{"malformed actor", &middleware.Identity{UserID: "SENTINEL_ACTOR_SECRET", Token: keyPackageTakeToken}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := keyPackageTakeRequest(body, tc.identity)
			requireKeyPackageTakeRejected(t, req, http.StatusUnauthorized, "unauthenticated", "SENTINEL_ACTOR_SECRET")
		})
	}
}

func TestChatHandler_TakeKeyPackageForRoomRejectsInvalidInputBeforeRPC(t *testing.T) {
	t.Run("room", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			value string
		}{
			{"nil uuid", "00000000-0000-0000-0000-000000000000"},
			{"uppercase", strings.ToUpper(keyPackageTakeRoomUUID)},
			{"urn uuid", "urn:uuid:" + keyPackageTakeRoomUUID},
			{"unhyphenated", strings.ReplaceAll(keyPackageTakeRoomUUID, "-", "")},
			{"malformed", "SENTINEL_ROOM_SECRET"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := keyPackageTakeAuthenticatedRequest(keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion))
				req.SetPathValue("room_id", tc.value)
				requireKeyPackageTakeRejected(t, req, http.StatusBadRequest, "invalid_argument", "SENTINEL_ROOM_SECRET")
			})
		}
	})

	t.Run("device", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			value string
		}{
			{"empty", ""},
			{"nil uuid", "00000000-0000-0000-0000-000000000000"},
			{"uppercase", strings.ToUpper(keyPackageTakeDeviceUUID)},
			{"urn uuid", "urn:uuid:" + keyPackageTakeDeviceUUID},
			{"unhyphenated", strings.ReplaceAll(keyPackageTakeDeviceUUID, "-", "")},
			{"malformed", "SENTINEL_DEVICE_SECRET"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := keyPackageTakeAuthenticatedRequest(keyPackageTakeBody(tc.value, keyPackageTakeVersion))
				requireKeyPackageTakeRejected(t, req, http.StatusBadRequest, "invalid_argument", "SENTINEL_DEVICE_SECRET")
			})
		}
	})

	t.Run("version", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			value string
		}{
			{"empty", ""},
			{"zero", "0"},
			{"negative", "-1"},
			{"leading zero", "01"},
			{"plus sign", "+1"},
			{"nonnumeric", "SENTINEL_VERSION_SECRET"},
			{"too large", "9223372036854775808"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := keyPackageTakeAuthenticatedRequest(keyPackageTakeBody(keyPackageTakeDeviceUUID, tc.value))
				requireKeyPackageTakeRejected(t, req, http.StatusBadRequest, "invalid_argument", "SENTINEL_VERSION_SECRET")
			})
		}
	})

	t.Run("body", func(t *testing.T) {
		valid := keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion)
		for _, tc := range []struct {
			name string
			body string
		}{
			{"empty", ""},
			{"whitespace only", "   "},
			{"null root", "null"},
			{"array root", "[]"},
			{"duplicate device", `{"peer_device_id":"` + keyPackageTakeDeviceUUID + `","peer_device_id":"` + keyPackageTakeOtherUUID + `","peer_trust_version":"` + keyPackageTakeVersion + `"}`},
			{"duplicate version", `{"peer_device_id":"` + keyPackageTakeDeviceUUID + `","peer_trust_version":"7","peer_trust_version":"8"}`},
			{"unknown field", `{"peer_device_id":"` + keyPackageTakeDeviceUUID + `","peer_trust_version":"` + keyPackageTakeVersion + `","SENTINEL_SECRET":"x"}`},
			{"trailing object", valid + `{}`},
			{"trailing garbage", valid + ` x`},
			{"non-string device", `{"peer_device_id":123,"peer_trust_version":"` + keyPackageTakeVersion + `"}`},
			{"non-string version", `{"peer_device_id":"` + keyPackageTakeDeviceUUID + `","peer_trust_version":7}`},
			{"null device", `{"peer_device_id":null,"peer_trust_version":"` + keyPackageTakeVersion + `"}`},
			{"object version", `{"peer_device_id":"` + keyPackageTakeDeviceUUID + `","peer_trust_version":{}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := keyPackageTakeAuthenticatedRequest(tc.body)
				requireKeyPackageTakeRejected(t, req, http.StatusBadRequest, "invalid_json", "SENTINEL_SECRET")
			})
		}
	})

	t.Run("content type", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			value string
		}{
			{"text plain", "text/plain"},
			{"empty", ""},
			{"wrong suffix", "application/json-secret"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := keyPackageTakeAuthenticatedRequest(keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion))
				req.Header.Set("Content-Type", tc.value)
				requireKeyPackageTakeRejected(t, req, http.StatusUnsupportedMediaType, "unsupported_media_type", "SENTINEL_SECRET")
			})
		}
	})

	t.Run("body cap", func(t *testing.T) {
		oversized := `{"peer_device_id":"` + strings.Repeat("a", 2048) +
			`","peer_trust_version":"` + keyPackageTakeVersion + `"}`
		req := keyPackageTakeAuthenticatedRequest(oversized)
		requireKeyPackageTakeRejected(t, req, http.StatusRequestEntityTooLarge, "body_too_large", strings.Repeat("a", 32))

		trailing := keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion) + strings.Repeat(" ", 2049)
		req = keyPackageTakeAuthenticatedRequest(trailing)
		requireKeyPackageTakeRejected(t, req, http.StatusRequestEntityTooLarge, "body_too_large")
	})
}

func TestChatHandler_TakeKeyPackageForRoomRejectsInvalidBackendResponse(t *testing.T) {
	t.Run("nil response", func(t *testing.T) {
		requireKeyPackageTakeBackendResponseRejected(t, nil)
	})

	for _, tc := range []struct {
		name   string
		mutate func(*chatv1.TakeKeyPackageForRoomResponse, time.Time)
	}{
		{"wrong room", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.RoomId = keyPackageTakeOtherUUID
		}},
		{"wrong device", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.DeviceId = keyPackageTakeOtherUUID
		}},
		{"noncanonical user", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.UserId = strings.ToUpper(keyPackageTakePeerUUID)
		}},
		{"user equals actor", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.UserId = keyPackageTakeActorUUID
		}},
		{"short reference", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.Reference = []byte{0xab}
		}},
		{"all-zero reference", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.Reference = make([]byte, 32)
		}},
		{"wrong digest", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.WireDigest = make([]byte, sha256.Size)
		}},
		{"empty wire", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.Wire = nil
			digest := sha256.Sum256(nil)
			resp.WireDigest = digest[:]
		}},
		{"oversized wire", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.Wire = bytes.Repeat([]byte{0x01}, 16385)
			digest := sha256.Sum256(resp.Wire)
			resp.WireDigest = digest[:]
		}},
		{"nil not_before", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.NotBefore = nil
		}},
		{"nil not_after", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.NotAfter = nil
		}},
		{"zero not_before", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.NotBefore = &timestamppb.Timestamp{Seconds: 0}
		}},
		{"invalid not_before nanos", func(resp *chatv1.TakeKeyPackageForRoomResponse, now time.Time) {
			resp.NotBefore = &timestamppb.Timestamp{Seconds: now.Unix(), Nanos: 1_000_000_000}
		}},
		{"non-increasing window", func(resp *chatv1.TakeKeyPackageForRoomResponse, _ time.Time) {
			resp.NotAfter = resp.NotBefore
		}},
		{"lifetime too long", func(resp *chatv1.TakeKeyPackageForRoomResponse, now time.Time) {
			resp.NotBefore = timestamppb.New(now.Add(-time.Hour))
			resp.NotAfter = timestamppb.New(now.Add(29 * 24 * time.Hour))
		}},
		{"future not_before", func(resp *chatv1.TakeKeyPackageForRoomResponse, now time.Time) {
			resp.NotBefore = timestamppb.New(now.Add(time.Hour))
			resp.NotAfter = timestamppb.New(now.Add(2 * time.Hour))
		}},
		{"expired not_after", func(resp *chatv1.TakeKeyPackageForRoomResponse, now time.Time) {
			resp.NotBefore = timestamppb.New(now.Add(-2 * time.Hour))
			resp.NotAfter = timestamppb.New(now.Add(-time.Hour))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			resp := keyPackageTakeBackendResponse(now)
			tc.mutate(resp, now)
			requireKeyPackageTakeBackendResponseRejected(t, resp)
		})
	}
}

func TestChatHandler_TakeKeyPackageForRoomMapsBackendErrorsWithoutLeakingDetails(t *testing.T) {
	const backendDetail = "SENTINEL_BACKEND_DETAIL_10.0.0.5:50051"

	for _, tc := range []struct {
		name        string
		err         error
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{"not found", status.Error(codes.NotFound, backendDetail), http.StatusNotFound, "not_found", "key package unavailable"},
		{"rate limited", status.Error(codes.ResourceExhausted, backendDetail), http.StatusTooManyRequests, "rate_limited", "key package take limit reached"},
		{"unauthenticated", status.Error(codes.Unauthenticated, backendDetail), http.StatusUnauthorized, "unauthenticated", "authentication required"},
		{"internal", status.Error(codes.Internal, backendDetail), http.StatusInternalServerError, "internal", "key package request failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, client, logs := newKeyPackageTakeHandler(t, func(
				context.Context,
				*chatv1.TakeKeyPackageForRoomRequest,
				...grpc.CallOption,
			) (*chatv1.TakeKeyPackageForRoomResponse, error) {
				return nil, tc.err
			})
			rec := httptest.NewRecorder()
			h.TakeKeyPackageForRoom(rec, keyPackageTakeAuthenticatedRequest(
				keyPackageTakeBody(keyPackageTakeDeviceUUID, keyPackageTakeVersion),
			))
			require.Equal(t, tc.wantStatus, rec.Code)
			require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			require.Empty(t, rec.Header().Get("Retry-After"))
			var body struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Equal(t, tc.wantCode, body.Error.Code)
			require.Equal(t, tc.wantMessage, body.Error.Message)
			require.NotContains(t, rec.Body.String(), backendDetail)
			require.NotContains(t, logs.String(), backendDetail)
			require.NotContains(t, rec.Body.String(), keyPackageTakeToken)
			require.NotContains(t, logs.String(), keyPackageTakeToken)
			require.Equal(t, 1, client.calls)
		})
	}
}
