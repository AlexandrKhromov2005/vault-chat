package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

const (
	maxKeyPackageBodyBytes       = 40 << 10
	maxKeyPackageWireBytes       = 16384
	keyPackageReferenceBytes     = 32
	maxKeyPackageTrustVersion    = uint64(1<<63 - 1)
	canonicalKeyPackageBodyError = "invalid JSON body"
)

// keyPackageClient is the narrow Auth capability this route needs. AuthClient
// stays unchanged so existing mocks do not need to be regenerated; the real
// generated client satisfies both.
type keyPackageClient interface {
	PublishKeyPackage(
		ctx context.Context,
		in *authv1.PublishKeyPackageRequest,
		opts ...grpc.CallOption,
	) (*authv1.PublishKeyPackageResponse, error)
}

type keyPackagePublishRequest struct {
	Wire         string `json:"wire"`
	TrustVersion string `json:"trust_version"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
}

type keyPackagePublicationResponse struct {
	DeviceID     string `json:"device_id"`
	Reference    string `json:"reference"`
	WireDigest   string `json:"wire_digest"`
	TrustVersion string `json:"trust_version"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
	PublishedAt  string `json:"published_at"`
}

// decodeKeyPackageJSON parses exactly one object with no unknown fields. Its
// errors are deliberately generic so malformed input is never echoed back.
func decodeKeyPackageJSON(r *http.Request) (*keyPackagePublishRequest, *requestError) {
	mediaType, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(mediaType), "application/json") {
		return nil, &requestError{http.StatusUnsupportedMediaType, "unsupported_media_type",
			"Content-Type must be application/json"}
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req *keyPackagePublishRequest
	if err := dec.Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxBytesErr):
			return nil, &requestError{http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large"}
		case errors.Is(err, os.ErrDeadlineExceeded) || r.Context().Err() != nil:
			return nil, &requestError{http.StatusRequestTimeout, "request_timeout", "request body was not received in time"}
		case errors.Is(err, io.EOF):
			return nil, &requestError{http.StatusBadRequest, "invalid_json", "request body is empty"}
		default:
			return nil, &requestError{http.StatusBadRequest, "invalid_json", canonicalKeyPackageBodyError}
		}
	}
	if req == nil {
		return nil, &requestError{http.StatusBadRequest, "invalid_json", canonicalKeyPackageBodyError}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		var maxBytesErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxBytesErr):
			return nil, &requestError{http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large"}
		case errors.Is(err, os.ErrDeadlineExceeded) || r.Context().Err() != nil:
			return nil, &requestError{http.StatusRequestTimeout, "request_timeout", "request body was not received in time"}
		default:
			return nil, &requestError{http.StatusBadRequest, "invalid_json",
				"request body must contain a single JSON value"}
		}
	}
	return req, nil
}

func decodeKeyPackageLowerHex(value string, minBytes, maxBytes int) ([]byte, bool) {
	if len(value)%2 != 0 || len(value)/2 < minBytes || len(value)/2 > maxBytes {
		return nil, false
	}
	for i := range len(value) {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, false
		}
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func decodeKeyPackageReference(value string) ([]byte, bool) {
	reference, ok := decodeKeyPackageLowerHex(value, keyPackageReferenceBytes, keyPackageReferenceBytes)
	if !ok {
		return nil, false
	}
	for _, b := range reference {
		if b != 0 {
			return reference, true
		}
	}
	return nil, false
}

func parseKeyPackageTrustVersion(value string) (uint64, bool) {
	if value == "" || value[0] < '1' || value[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	version, err := strconv.ParseUint(value, 10, 64)
	if err != nil || version > maxKeyPackageTrustVersion {
		return 0, false
	}
	return version, true
}

func parseKeyPackageUnixSeconds(value string) (int64, bool) {
	if value == "" {
		return 0, false
	}
	digits := value
	if value[0] == '-' {
		digits = value[1:]
		if digits == "" {
			return 0, false
		}
	}
	if digits[0] == '0' {
		if len(digits) != 1 || value[0] == '-' {
			return 0, false
		}
	} else if digits[0] < '1' || digits[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, false
	}
	if (&timestamppb.Timestamp{Seconds: seconds}).CheckValid() != nil {
		return 0, false
	}
	return seconds, true
}

func keyPackageTimestampSeconds(ts *timestamppb.Timestamp) (int64, bool) {
	if ts == nil || ts.CheckValid() != nil {
		return 0, false
	}
	return ts.GetSeconds(), true
}

func keyPackageJSON(kp *authv1.KeyPackagePublication) *keyPackagePublicationResponse {
	if kp == nil {
		return nil
	}
	notBefore, ok := keyPackageTimestampSeconds(kp.GetNotBefore())
	if !ok {
		return nil
	}
	notAfter, ok := keyPackageTimestampSeconds(kp.GetNotAfter())
	if !ok {
		return nil
	}
	publishedAt, ok := keyPackageTimestampSeconds(kp.GetPublishedAt())
	if !ok || publishedAt <= 0 {
		return nil
	}
	return &keyPackagePublicationResponse{
		DeviceID:     kp.GetDeviceId(),
		Reference:    hex.EncodeToString(kp.GetReference()),
		WireDigest:   hex.EncodeToString(kp.GetWireDigest()),
		TrustVersion: strconv.FormatUint(kp.GetTrustVersion(), 10),
		NotBefore:    strconv.FormatInt(notBefore, 10),
		NotAfter:     strconv.FormatInt(notAfter, 10),
		PublishedAt:  strconv.FormatInt(publishedAt, 10),
	}
}

// keyPackageBackendError maps Auth failures without the account admission
// Retry-After: the KeyPackage publication budget is a rolling 24-hour quota.
func (h *AuthHandler) keyPackageBackendError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	statusCode, code, message := response.FromGRPC(err)
	if statusCode >= http.StatusInternalServerError {
		h.logger.ErrorContext(r.Context(), "auth backend call failed", "operation", operation, "error", err)
	}
	response.Error(w, statusCode, code, message)
}

// PublishKeyPackage handles PUT /api/v1/devices/{device_id}/key-packages/{ref}
// behind middleware.Authenticate. The caller is always the token owner.
func (h *AuthHandler) PublishKeyPackage(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	deviceID := r.PathValue("device_id")
	deviceUUID, err := uuid.Parse(deviceID)
	if err != nil || deviceUUID == uuid.Nil || deviceUUID.String() != deviceID {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device identifier")
		return
	}
	reference, ok := decodeKeyPackageReference(r.PathValue("ref"))
	if !ok {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid key package reference")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxKeyPackageBodyBytes)
	req, decodeErr := decodeKeyPackageJSON(r)
	if decodeErr != nil {
		decodeErr.write(w)
		return
	}
	wire, ok := decodeKeyPackageLowerHex(req.Wire, 1, maxKeyPackageWireBytes)
	if !ok {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid key package wire")
		return
	}
	trustVersion, ok := parseKeyPackageTrustVersion(req.TrustVersion)
	if !ok {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid key package trust version")
		return
	}
	notBefore, ok := parseKeyPackageUnixSeconds(req.NotBefore)
	if !ok {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid key package not_before")
		return
	}
	notAfter, ok := parseKeyPackageUnixSeconds(req.NotAfter)
	if !ok {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid key package not_after")
		return
	}

	client, ok := h.client.(keyPackageClient)
	if !ok {
		response.Error(w, http.StatusServiceUnavailable, "unavailable", "key package publication unavailable")
		return
	}
	resp, err := client.PublishKeyPackage(r.Context(), &authv1.PublishKeyPackageRequest{
		AccessToken:  identity.Token,
		DeviceId:     deviceID,
		Reference:    reference,
		Wire:         wire,
		TrustVersion: trustVersion,
		NotBefore:    &timestamppb.Timestamp{Seconds: notBefore},
		NotAfter:     &timestamppb.Timestamp{Seconds: notAfter},
	})
	if err != nil {
		h.keyPackageBackendError(w, r, "publish_key_package", err)
		return
	}
	metadata := resp.GetKeyPackage()
	keyPackage := keyPackageJSON(metadata)
	digest := sha256.Sum256(wire)
	if !resp.GetAccepted() || keyPackage == nil || metadata.GetDeviceId() != deviceID ||
		!bytes.Equal(metadata.GetReference(), reference) || !bytes.Equal(metadata.GetWireDigest(), digest[:]) ||
		metadata.GetTrustVersion() != trustVersion || metadata.GetNotBefore().GetSeconds() != notBefore ||
		metadata.GetNotAfter().GetSeconds() != notAfter || metadata.GetNotBefore().GetNanos() != 0 ||
		metadata.GetNotAfter().GetNanos() != 0 {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, keyPackage)
}
