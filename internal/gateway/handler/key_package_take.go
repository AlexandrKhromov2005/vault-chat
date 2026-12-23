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
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

const (
	maxKeyPackageTakeBodyBytes = 2 << 10
	maxKeyPackageTakeLifetime  = 28 * 24 * time.Hour
	maxKeyPackageTakeRecvBytes = 20 * 1024
)

// keyPackageTakeClient is the narrow Chat capability the take route needs.
// ChatClient stays unchanged so existing mocks do not need to be regenerated;
// the real generated client satisfies both.
type keyPackageTakeClient interface {
	TakeKeyPackageForRoom(
		ctx context.Context,
		in *chatv1.TakeKeyPackageForRoomRequest,
		opts ...grpc.CallOption,
	) (*chatv1.TakeKeyPackageForRoomResponse, error)
}

type keyPackageTakeRequest struct {
	PeerDeviceID     string `json:"peer_device_id"`
	PeerTrustVersion string `json:"peer_trust_version"`
}

type keyPackageTakeResponse struct {
	RoomID       string `json:"room_id"`
	UserID       string `json:"user_id"`
	DeviceID     string `json:"device_id"`
	Reference    string `json:"reference"`
	Wire         string `json:"wire"`
	WireDigest   string `json:"wire_digest"`
	TrustVersion string `json:"trust_version"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
}

func keyPackageTakeBodyError() *requestError {
	return &requestError{http.StatusBadRequest, "invalid_json", canonicalKeyPackageBodyError}
}

func keyPackageTakeJSONError(r *http.Request, err error, empty bool) *requestError {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr):
		return &requestError{http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large"}
	case errors.Is(err, os.ErrDeadlineExceeded) || r.Context().Err() != nil:
		return &requestError{http.StatusRequestTimeout, "request_timeout", "request body was not received in time"}
	case empty && errors.Is(err, io.EOF):
		return &requestError{http.StatusBadRequest, "invalid_json", "request body is empty"}
	default:
		return keyPackageTakeBodyError()
	}
}

// decodeKeyPackageTakeJSON parses exactly one flat object with no unknown,
// trailing, or duplicate fields. Its errors are deliberately generic so
// malformed input is never echoed back.
func decodeKeyPackageTakeJSON(r *http.Request) (*keyPackageTakeRequest, *requestError) {
	mediaType, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(mediaType), "application/json") {
		return nil, &requestError{http.StatusUnsupportedMediaType, "unsupported_media_type",
			"Content-Type must be application/json"}
	}

	dec := json.NewDecoder(r.Body)
	token, err := dec.Token()
	if err != nil {
		return nil, keyPackageTakeJSONError(r, err, true)
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, keyPackageTakeBodyError()
	}

	req := &keyPackageTakeRequest{}
	seen := make(map[string]struct{}, 2)
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, keyPackageTakeJSONError(r, err, false)
		}
		key, ok := token.(string)
		if !ok {
			return nil, keyPackageTakeBodyError()
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, keyPackageTakeBodyError()
		}
		seen[key] = struct{}{}

		token, err = dec.Token()
		if err != nil {
			return nil, keyPackageTakeJSONError(r, err, false)
		}
		value, ok := token.(string)
		if !ok {
			return nil, keyPackageTakeBodyError()
		}
		switch key {
		case "peer_device_id":
			req.PeerDeviceID = value
		case "peer_trust_version":
			req.PeerTrustVersion = value
		default:
			return nil, keyPackageTakeBodyError()
		}
	}
	token, err = dec.Token()
	if err != nil {
		return nil, keyPackageTakeJSONError(r, err, false)
	}
	if delim, ok := token.(json.Delim); !ok || delim != '}' {
		return nil, keyPackageTakeBodyError()
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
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

func canonicalKeyPackageUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func keyPackageTakeTimestamp(ts *timestamppb.Timestamp) (time.Time, string, bool) {
	if ts == nil || ts.CheckValid() != nil || ts.GetSeconds() <= 0 {
		return time.Time{}, "", false
	}
	return ts.AsTime(), strconv.FormatInt(ts.GetSeconds(), 10), true
}

func keyPackageTakeAllZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

func keyPackageTakeJSON(
	resp *chatv1.TakeKeyPackageForRoomResponse,
	roomID, deviceID string,
	trustVersion uint64,
	actorID string,
) (*keyPackageTakeResponse, bool) {
	if resp == nil || resp.GetRoomId() != roomID || resp.GetDeviceId() != deviceID ||
		resp.GetTrustVersion() != trustVersion {
		return nil, false
	}
	userID := resp.GetUserId()
	if !canonicalKeyPackageUUID(userID) {
		return nil, false
	}
	if !canonicalKeyPackageUUID(actorID) || actorID == userID {
		return nil, false
	}
	reference := resp.GetReference()
	if len(reference) != keyPackageReferenceBytes || keyPackageTakeAllZero(reference) {
		return nil, false
	}
	wire := resp.GetWire()
	if len(wire) < 1 || len(wire) > maxKeyPackageWireBytes {
		return nil, false
	}
	digest := sha256.Sum256(wire)
	if len(resp.GetWireDigest()) != sha256.Size || !bytes.Equal(resp.GetWireDigest(), digest[:]) {
		return nil, false
	}
	notBefore, notBeforeSeconds, ok := keyPackageTakeTimestamp(resp.GetNotBefore())
	if !ok {
		return nil, false
	}
	notAfter, notAfterSeconds, ok := keyPackageTakeTimestamp(resp.GetNotAfter())
	if !ok || !notAfter.After(notBefore) || notAfter.Sub(notBefore) > maxKeyPackageTakeLifetime {
		return nil, false
	}
	now := time.Now()
	if now.Before(notBefore) || !now.Before(notAfter) {
		return nil, false
	}
	return &keyPackageTakeResponse{
		RoomID:       roomID,
		UserID:       userID,
		DeviceID:     deviceID,
		Reference:    hex.EncodeToString(reference),
		Wire:         hex.EncodeToString(wire),
		WireDigest:   hex.EncodeToString(digest[:]),
		TrustVersion: strconv.FormatUint(resp.GetTrustVersion(), 10),
		NotBefore:    notBeforeSeconds,
		NotAfter:     notAfterSeconds,
	}, true
}

// TakeKeyPackageForRoom handles POST
// /api/v1/rooms/{room_id}/key-packages/take behind middleware.Authenticate.
// The caller is always the token owner; the peer is resolved by Chat.
func (h *ChatHandler) TakeKeyPackageForRoom(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	identity, _ := middleware.IdentityFromContext(r.Context())
	if !canonicalKeyPackageUUID(identity.UserID) {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "invalid identity")
		return
	}

	roomID := r.PathValue("room_id")
	if !canonicalKeyPackageUUID(roomID) {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid room identifier")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxKeyPackageTakeBodyBytes)
	req, decodeErr := decodeKeyPackageTakeJSON(r)
	if decodeErr != nil {
		decodeErr.write(w)
		return
	}
	peerDeviceID := req.PeerDeviceID
	if !canonicalKeyPackageUUID(peerDeviceID) {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device identifier")
		return
	}
	trustVersion, ok := parseKeyPackageTrustVersion(req.PeerTrustVersion)
	if !ok {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid key package trust version")
		return
	}

	client, ok := h.client.(keyPackageTakeClient)
	if !ok {
		response.Error(w, http.StatusServiceUnavailable, "unavailable", "key package take unavailable")
		return
	}
	resp, err := client.TakeKeyPackageForRoom(ctx, &chatv1.TakeKeyPackageForRoomRequest{
		RoomId:           roomID,
		PeerDeviceId:     peerDeviceID,
		PeerTrustVersion: trustVersion,
	}, grpc.MaxCallRecvMsgSize(maxKeyPackageTakeRecvBytes))
	if err != nil {
		code, tag, _ := response.FromGRPC(err)
		message := "key package request failed"
		switch code {
		case http.StatusNotFound, http.StatusConflict:
			message = "key package unavailable"
		case http.StatusTooManyRequests:
			message = "key package take limit reached"
		case http.StatusUnauthorized:
			message = "authentication required"
		}
		response.Error(w, code, tag, message)
		return
	}
	body, ok := keyPackageTakeJSON(resp, roomID, peerDeviceID, trustVersion, identity.UserID)
	if !ok {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, body)
}
