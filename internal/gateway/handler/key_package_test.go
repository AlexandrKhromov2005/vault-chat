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
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
)

var keyPackageRefHex = strings.Repeat("ab", 32)

type keyPackageTestClient struct {
	*mocks.MockAuthClient
	publish func(context.Context, *authv1.PublishKeyPackageRequest) (*authv1.PublishKeyPackageResponse, error)
}

func (c *keyPackageTestClient) PublishKeyPackage(
	ctx context.Context,
	in *authv1.PublishKeyPackageRequest,
	_ ...grpc.CallOption,
) (*authv1.PublishKeyPackageResponse, error) {
	if c.publish == nil {
		panic("unexpected PublishKeyPackage call")
	}
	return c.publish(ctx, in)
}

func newKeyPackageHandler(
	t *testing.T,
	publish func(context.Context, *authv1.PublishKeyPackageRequest) (*authv1.PublishKeyPackageResponse, error),
) (*handler.AuthHandler, *bytes.Buffer) {
	t.Helper()
	client := &keyPackageTestClient{
		MockAuthClient: mocks.NewMockAuthClient(t),
		publish:        publish,
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	return handler.NewAuthHandler(client, logger), &logs
}

func keyPackageRequest(body string, authenticated bool) *http.Request {
	r := deviceRequest(http.MethodPut, "/", body, authenticated)
	r.SetPathValue("device_id", gatewayDeviceID)
	r.SetPathValue("ref", keyPackageRefHex)
	return r
}

func validKeyPackageBody() string {
	return `{"wire":"010203","trust_version":"3","not_before":"1893456000","not_after":"1893628800"}`
}

func noKeyPackageRPC(t *testing.T) func(context.Context, *authv1.PublishKeyPackageRequest) (*authv1.PublishKeyPackageResponse, error) {
	return func(context.Context, *authv1.PublishKeyPackageRequest) (*authv1.PublishKeyPackageResponse, error) {
		t.Fatal("unexpected PublishKeyPackage RPC")
		return nil, nil
	}
}

func TestAuthHandler_PublishKeyPackage(t *testing.T) {
	reference := bytes.Repeat([]byte{0xab}, 32)
	wire := []byte{1, 2, 3}
	digest := sha256.Sum256(wire)
	publishedAt := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	t.Run("forwards the authenticated owner and returns bounded metadata", func(t *testing.T) {
		h, logs := newKeyPackageHandler(t, func(
			_ context.Context,
			req *authv1.PublishKeyPackageRequest,
		) (*authv1.PublishKeyPackageResponse, error) {
			require.Equal(t, "access-1", req.GetAccessToken())
			require.Equal(t, gatewayDeviceID, req.GetDeviceId())
			require.Equal(t, reference, req.GetReference())
			require.Equal(t, wire, req.GetWire())
			require.Equal(t, uint64(3), req.GetTrustVersion())
			require.Equal(t, int64(1893456000), req.GetNotBefore().GetSeconds())
			require.Equal(t, int32(0), req.GetNotBefore().GetNanos())
			require.Equal(t, int64(1893628800), req.GetNotAfter().GetSeconds())
			require.Equal(t, int32(0), req.GetNotAfter().GetNanos())
			return &authv1.PublishKeyPackageResponse{
				Accepted: true,
				KeyPackage: &authv1.KeyPackagePublication{
					DeviceId:     gatewayDeviceID,
					Reference:    reference,
					WireDigest:   digest[:],
					TrustVersion: 3,
					NotBefore:    &timestamppb.Timestamp{Seconds: 1893456000},
					NotAfter:     &timestamppb.Timestamp{Seconds: 1893628800},
					PublishedAt:  timestamppb.New(publishedAt.Add(500 * time.Millisecond)),
				},
			}, nil
		})

		rec := httptest.NewRecorder()
		h.PublishKeyPackage(rec, keyPackageRequest(validKeyPackageBody(), true))
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"device_id":"`+gatewayDeviceID+
			`","reference":"`+hex.EncodeToString(reference)+
			`","wire_digest":"`+hex.EncodeToString(digest[:])+
			`","trust_version":"3","not_before":"1893456000","not_after":"1893628800","published_at":"`+
			strconv.FormatInt(publishedAt.Unix(), 10)+`"}`, rec.Body.String())
		require.NotContains(t, rec.Body.String(), `"wire":`)
		require.NotContains(t, rec.Body.String(), "access-1")
		require.Empty(t, logs.String(), "successful publication must not log request payload")
	})

	t.Run("accepts maximum wire and timestamp bounds", func(t *testing.T) {
		maxWire := bytes.Repeat([]byte{0xa5}, 16384)
		maxDigest := sha256.Sum256(maxWire)
		body := `{"wire":"` + hex.EncodeToString(maxWire) +
			`","trust_version":"9223372036854775807","not_before":"-62135596800","not_after":"253402300799"}`
		h, _ := newKeyPackageHandler(t, func(
			_ context.Context,
			req *authv1.PublishKeyPackageRequest,
		) (*authv1.PublishKeyPackageResponse, error) {
			require.Equal(t, maxWire, req.GetWire())
			require.Equal(t, uint64(1<<63-1), req.GetTrustVersion())
			require.Equal(t, int64(-62135596800), req.GetNotBefore().GetSeconds())
			require.Equal(t, int64(253402300799), req.GetNotAfter().GetSeconds())
			return &authv1.PublishKeyPackageResponse{
				Accepted: true,
				KeyPackage: &authv1.KeyPackagePublication{
					DeviceId:     gatewayDeviceID,
					Reference:    reference,
					WireDigest:   maxDigest[:],
					TrustVersion: uint64(1<<63 - 1),
					NotBefore:    &timestamppb.Timestamp{Seconds: -62135596800},
					NotAfter:     &timestamppb.Timestamp{Seconds: 253402300799},
					PublishedAt:  timestamppb.New(publishedAt),
				},
			}, nil
		})

		rec := httptest.NewRecorder()
		h.PublishKeyPackage(rec, keyPackageRequest(body, true))
		require.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("unauthenticated request never reaches auth", func(t *testing.T) {
		h, _ := newKeyPackageHandler(t, noKeyPackageRPC(t))
		rec := httptest.NewRecorder()
		h.PublishKeyPackage(rec, keyPackageRequest(validKeyPackageBody(), false))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("without keyPackage capability returns unavailable", func(t *testing.T) {
		h, _, _ := newAuthHandler(t)
		rec := httptest.NewRecorder()
		h.PublishKeyPackage(rec, keyPackageRequest(validKeyPackageBody(), true))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

func TestAuthHandler_PublishKeyPackageRejectsInvalidInput(t *testing.T) {
	t.Run("device id", func(t *testing.T) {
		for name, deviceID := range map[string]string{
			"nil uuid":      "00000000-0000-0000-0000-000000000000",
			"uppercase":     "00000000-0000-4000-8000-0000000000AA",
			"urn uuid":      "urn:uuid:" + gatewayDeviceID,
			"unhyphenated":  strings.ReplaceAll(gatewayDeviceID, "-", ""),
			"malformed":     "SECRET-not-a-uuid",
			"empty":         "",
			"wrong version": "33333333-3333-4333-8333-33333333333z",
		} {
			t.Run(name, func(t *testing.T) {
				h, _ := newKeyPackageHandler(t, noKeyPackageRPC(t))
				req := keyPackageRequest(validKeyPackageBody(), true)
				req.SetPathValue("device_id", deviceID)
				rec := httptest.NewRecorder()
				h.PublishKeyPackage(rec, req)
				require.Equal(t, http.StatusBadRequest, rec.Code)
				require.NotContains(t, rec.Body.String(), "SECRET")
			})
		}
	})

	t.Run("reference", func(t *testing.T) {
		for name, reference := range map[string]string{
			"empty":     "",
			"short":     keyPackageRefHex[:63],
			"long":      keyPackageRefHex + "a",
			"uppercase": strings.ToUpper(keyPackageRefHex),
			"all zero":  strings.Repeat("0", 64),
			"non hex":   strings.Repeat("g", 64),
			"malformed": "SECRET" + strings.Repeat("a", 58),
		} {
			t.Run(name, func(t *testing.T) {
				h, _ := newKeyPackageHandler(t, noKeyPackageRPC(t))
				req := keyPackageRequest(validKeyPackageBody(), true)
				req.SetPathValue("ref", reference)
				rec := httptest.NewRecorder()
				h.PublishKeyPackage(rec, req)
				require.Equal(t, http.StatusBadRequest, rec.Code)
				require.NotContains(t, rec.Body.String(), "SECRET")
			})
		}
	})

	t.Run("body", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty":            ``,
			"malformed":        `{"wire":`,
			"malformed secret": `{"wire":"SENTINEL_SECRET`,
			"array":            `[]`,
			"null":             `null`,
			"unknown user":     `{"wire":"01","trust_version":"1","not_before":"1","not_after":"2","user_id":"u-2"}`,
			"unknown secret":   `{"SENTINEL_SECRET":1}`,
			"trailing object":  validKeyPackageBody() + ` {}`,
			"trailing garbage": validKeyPackageBody() + ` x`,
			"wire empty":       `{"wire":"","trust_version":"1","not_before":"1","not_after":"2"}`,
			"wire odd":         `{"wire":"0","trust_version":"1","not_before":"1","not_after":"2"}`,
			"wire uppercase":   `{"wire":"AB","trust_version":"1","not_before":"1","not_after":"2"}`,
			"wire non hex":     `{"wire":"0g","trust_version":"1","not_before":"1","not_after":"2"}`,
			"wire number":      `{"wire":1,"trust_version":"1","not_before":"1","not_after":"2"}`,
			"wire too long":    `{"wire":"` + strings.Repeat("ab", 16385) + `","trust_version":"1","not_before":"1","not_after":"2"}`,
			"trust number":     `{"wire":"01","trust_version":1,"not_before":"1","not_after":"2"}`,
			"trust zero":       `{"wire":"01","trust_version":"0","not_before":"1","not_after":"2"}`,
			"trust negative":   `{"wire":"01","trust_version":"-1","not_before":"1","not_after":"2"}`,
			"trust leading 0":  `{"wire":"01","trust_version":"01","not_before":"1","not_after":"2"}`,
			"trust too large":  `{"wire":"01","trust_version":"9223372036854775808","not_before":"1","not_after":"2"}`,
			"trust nonnumeric": `{"wire":"01","trust_version":"x","not_before":"1","not_after":"2"}`,
			"before number":    `{"wire":"01","trust_version":"1","not_before":1,"not_after":"2"}`,
			"before empty":     `{"wire":"01","trust_version":"1","not_before":"","not_after":"2"}`,
			"before leading 0": `{"wire":"01","trust_version":"1","not_before":"01","not_after":"2"}`,
			"before -0":        `{"wire":"01","trust_version":"1","not_before":"-0","not_after":"2"}`,
			"before plus":      `{"wire":"01","trust_version":"1","not_before":"+1","not_after":"2"}`,
			"before too small": `{"wire":"01","trust_version":"1","not_before":"-62135596801","not_after":"2"}`,
			"before too large": `{"wire":"01","trust_version":"1","not_before":"253402300800","not_after":"2"}`,
			"after invalid":    `{"wire":"01","trust_version":"1","not_before":"1","not_after":"253402300800"}`,
		} {
			t.Run(name, func(t *testing.T) {
				h, _ := newKeyPackageHandler(t, noKeyPackageRPC(t))
				rec := httptest.NewRecorder()
				h.PublishKeyPackage(rec, keyPackageRequest(body, true))
				require.Equal(t, http.StatusBadRequest, rec.Code)
				require.NotContains(t, rec.Body.String(), "SENTINEL_SECRET")
			})
		}
	})

	t.Run("content type", func(t *testing.T) {
		h, _ := newKeyPackageHandler(t, noKeyPackageRPC(t))
		req := keyPackageRequest(validKeyPackageBody(), true)
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.PublishKeyPackage(rec, req)
		require.Equal(t, http.StatusUnsupportedMediaType, rec.Code)
	})

	t.Run("body cap", func(t *testing.T) {
		for name, body := range map[string]string{
			"oversized":          strings.Repeat(" ", (40<<10)+1),
			"oversized trailing": validKeyPackageBody() + strings.Repeat(" ", (40<<10)+1),
		} {
			t.Run(name, func(t *testing.T) {
				h, _ := newKeyPackageHandler(t, noKeyPackageRPC(t))
				rec := httptest.NewRecorder()
				h.PublishKeyPackage(rec, keyPackageRequest(body, true))
				require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
			})
		}
	})
}

func TestAuthHandler_PublishKeyPackageBackendErrors(t *testing.T) {
	reference := bytes.Repeat([]byte{0xab}, 32)
	for _, tc := range []struct {
		name    string
		err     error
		status  int
		code    string
		message string
	}{
		{"invalid argument", status.Error(codes.InvalidArgument, "invalid key package"),
			http.StatusBadRequest, "invalid_argument", "invalid key package"},
		{"unauthenticated", status.Error(codes.Unauthenticated, "invalid token"),
			http.StatusUnauthorized, "unauthenticated", "invalid token"},
		{"foreign device", status.Error(codes.NotFound, "device not found"),
			http.StatusNotFound, "not_found", "device not found"},
		{"stale trust", status.Error(codes.FailedPrecondition, "key package trust version stale"),
			http.StatusConflict, "failed_precondition", "key package trust version stale"},
		{"conflict", status.Error(codes.AlreadyExists, "key package conflict"),
			http.StatusConflict, "already_exists", "key package conflict"},
		{"budget", status.Error(codes.ResourceExhausted, "key package publication budget exceeded"),
			http.StatusTooManyRequests, "rate_limited", "key package publication budget exceeded"},
		{"limit", status.Error(codes.ResourceExhausted, "key package limit reached"),
			http.StatusTooManyRequests, "rate_limited", "key package limit reached"},
		{"unavailable", status.Error(codes.Unavailable, "synthetic-secret"),
			http.StatusServiceUnavailable, "unavailable", "upstream service unavailable"},
		{"internal", status.Error(codes.Internal, "synthetic-secret"),
			http.StatusInternalServerError, "internal", "internal error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, logs := newKeyPackageHandler(t, func(
				context.Context,
				*authv1.PublishKeyPackageRequest,
			) (*authv1.PublishKeyPackageResponse, error) {
				return nil, tc.err
			})
			rec := httptest.NewRecorder()
			h.PublishKeyPackage(rec, keyPackageRequest(validKeyPackageBody(), true))
			require.Equal(t, tc.status, rec.Code)
			require.Empty(t, rec.Header().Get("Retry-After"))
			var body struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			require.Equal(t, tc.code, body.Error.Code)
			require.Equal(t, tc.message, body.Error.Message)
			require.NotContains(t, rec.Body.String(), "010203")
			require.NotContains(t, rec.Body.String(), "access-1")
			require.NotContains(t, logs.String(), "010203")
			require.NotContains(t, logs.String(), "access-1")
			require.NotContains(t, logs.String(), hex.EncodeToString(reference))
		})
	}
}

func TestAuthHandler_PublishKeyPackageRejectsInvalidBackendResponse(t *testing.T) {
	reference := bytes.Repeat([]byte{0xab}, 32)
	digest := sha256.Sum256([]byte{1, 2, 3})
	for name, resp := range map[string]*authv1.PublishKeyPackageResponse{
		"nil response":             nil,
		"not accepted":             {KeyPackage: &authv1.KeyPackagePublication{DeviceId: gatewayDeviceID, Reference: reference, WireDigest: digest[:], TrustVersion: 3, NotBefore: &timestamppb.Timestamp{Seconds: 1893456000}, NotAfter: &timestamppb.Timestamp{Seconds: 1893628800}, PublishedAt: &timestamppb.Timestamp{Seconds: 1893456001}}},
		"wrong digest":             {Accepted: true, KeyPackage: &authv1.KeyPackagePublication{DeviceId: gatewayDeviceID, Reference: reference, WireDigest: make([]byte, 32), TrustVersion: 3, NotBefore: &timestamppb.Timestamp{Seconds: 1893456000}, NotAfter: &timestamppb.Timestamp{Seconds: 1893628800}, PublishedAt: &timestamppb.Timestamp{Seconds: 1893456001}}},
		"zero published timestamp": {Accepted: true, KeyPackage: &authv1.KeyPackagePublication{DeviceId: gatewayDeviceID, Reference: reference, WireDigest: digest[:], TrustVersion: 3, NotBefore: &timestamppb.Timestamp{Seconds: 1893456000}, NotAfter: &timestamppb.Timestamp{Seconds: 1893628800}, PublishedAt: &timestamppb.Timestamp{Seconds: 0}}},
		"missing key package":      {Accepted: true},
		"missing timestamps": {
			Accepted: true,
			KeyPackage: &authv1.KeyPackagePublication{
				DeviceId:     gatewayDeviceID,
				Reference:    reference,
				WireDigest:   digest[:],
				TrustVersion: 3,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newKeyPackageHandler(t, func(
				context.Context,
				*authv1.PublishKeyPackageRequest,
			) (*authv1.PublishKeyPackageResponse, error) {
				return resp, nil
			})
			rec := httptest.NewRecorder()
			h.PublishKeyPackage(rec, keyPackageRequest(validKeyPackageBody(), true))
			require.Equal(t, http.StatusInternalServerError, rec.Code)
		})
	}
}
