package handler

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

const maxDeviceBodyBytes = 8 << 10
const maxDeviceTrustBodyBytes = 280 << 10
const maxDeviceTrustWireBytes = 65536

var errEmptyDeviceField = errors.New("empty device field")

type deviceBeginRequest struct {
	DeviceID  string `json:"device_id"`
	PublicKey string `json:"public_key"`
}

type deviceCompleteRequest struct {
	DeviceID  string `json:"device_id"`
	PublicKey string `json:"public_key"`
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

type deviceChallengeResponse struct {
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
	Audience  string    `json:"audience"`
}

type deviceResponse struct {
	DeviceID   string     `json:"device_id"`
	PublicKey  string     `json:"public_key"`
	Algorithm  string     `json:"algorithm"`
	EnrolledAt time.Time  `json:"enrolled_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

type deviceTrustPublishRequest struct {
	Version  uint64 `json:"version"`
	ListWire string `json:"list_wire"`
	LinkWire string `json:"link_wire"`
}

type deviceTrustResponse struct {
	UserID    string    `json:"user_id"`
	Version   uint64    `json:"version"`
	ListWire  string    `json:"list_wire"`
	LinkWire  string    `json:"link_wire,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

func decodeDeviceBase64(value string) ([]byte, error) {
	if value == "" {
		return nil, errEmptyDeviceField
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) == 0 {
		return nil, errEmptyDeviceField
	}
	return decoded, nil
}

func decodeDeviceTrustHex(value string, allowEmpty bool) ([]byte, error) {
	if value == "" {
		if allowEmpty {
			return nil, nil
		}
		return nil, errEmptyDeviceField
	}
	if len(value)%2 != 0 || len(value) > maxDeviceTrustWireBytes*2 {
		return nil, errEmptyDeviceField
	}
	for i := range len(value) {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return nil, errEmptyDeviceField
		}
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) == 0 {
		return nil, errEmptyDeviceField
	}
	return decoded, nil
}

func deviceTrustJSON(state *authv1.DeviceTrust) *deviceTrustResponse {
	if state == nil {
		return nil
	}
	return &deviceTrustResponse{
		UserID: state.GetUserId(), Version: state.GetVersion(),
		ListWire: hex.EncodeToString(state.GetListWire()), LinkWire: hex.EncodeToString(state.GetLinkWire()),
		UpdatedAt: state.GetUpdatedAt().AsTime(),
	}
}

func deviceJSON(device *authv1.Device) *deviceResponse {
	if device == nil {
		return nil
	}
	out := &deviceResponse{
		DeviceID:   device.GetDeviceId(),
		PublicKey:  base64.StdEncoding.EncodeToString(device.GetPublicKey()),
		Algorithm:  device.GetAlgorithm(),
		EnrolledAt: device.GetEnrolledAt().AsTime(),
	}
	if device.GetRevokedAt() != nil {
		revokedAt := device.GetRevokedAt().AsTime()
		out.RevokedAt = &revokedAt
	}
	return out
}

// BeginDeviceEnrollment handles POST /api/v1/devices/enrollment/challenge
// behind middleware.Authenticate.
func (h *AuthHandler) BeginDeviceEnrollment(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxDeviceBodyBytes)
	var req deviceBeginRequest
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	publicKey, err := decodeDeviceBase64(req.PublicKey)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device public key")
		return
	}
	resp, err := h.client.BeginDeviceEnrollment(r.Context(), &authv1.BeginDeviceEnrollmentRequest{
		AccessToken: identity.Token,
		DeviceId:    req.DeviceID,
		PublicKey:   publicKey,
	})
	if err != nil {
		h.backendError(w, r, "begin_device_enrollment", err)
		return
	}
	if len(resp.GetChallenge()) == 0 || resp.GetExpiresAt() == nil {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, deviceChallengeResponse{
		Challenge: base64.StdEncoding.EncodeToString(resp.GetChallenge()),
		ExpiresAt: resp.GetExpiresAt().AsTime(),
		Audience:  resp.GetAudience(),
	})
}

// CompleteDeviceEnrollment handles POST /api/v1/devices/enrollment/complete
// behind middleware.Authenticate.
func (h *AuthHandler) CompleteDeviceEnrollment(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxDeviceBodyBytes)
	var req deviceCompleteRequest
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	publicKey, err := decodeDeviceBase64(req.PublicKey)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device public key")
		return
	}
	challenge, err := decodeDeviceBase64(req.Challenge)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device enrollment challenge")
		return
	}
	signature, err := decodeDeviceBase64(req.Signature)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device enrollment signature")
		return
	}
	resp, err := h.client.CompleteDeviceEnrollment(r.Context(), &authv1.CompleteDeviceEnrollmentRequest{
		AccessToken: identity.Token,
		DeviceId:    req.DeviceID,
		PublicKey:   publicKey,
		Challenge:   challenge,
		Signature:   signature,
	})
	if err != nil {
		h.backendError(w, r, "complete_device_enrollment", err)
		return
	}
	device := deviceJSON(resp.GetDevice())
	if device == nil {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, device)
}

// GetDevice handles GET /api/v1/devices/{device_id} behind
// middleware.Authenticate. Only the owning user can read the record.
func (h *AuthHandler) GetDevice(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	resp, err := h.client.GetDevice(r.Context(), &authv1.GetDeviceRequest{
		AccessToken: identity.Token,
		DeviceId:    r.PathValue("device_id"),
	})
	if err != nil {
		h.backendError(w, r, "get_device", err)
		return
	}
	device := deviceJSON(resp.GetDevice())
	if device == nil {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, device)
}

// RevokeDevice handles DELETE /api/v1/devices/{device_id} behind
// middleware.Authenticate. Only the owning user can revoke the record.
func (h *AuthHandler) RevokeDevice(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if _, err := h.client.RevokeDevice(r.Context(), &authv1.RevokeDeviceRequest{
		AccessToken: identity.Token,
		DeviceId:    r.PathValue("device_id"),
	}); err != nil {
		h.backendError(w, r, "revoke_device", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// PublishDeviceTrust handles PUT /api/v1/devices/trust for the token owner.
func (h *AuthHandler) PublishDeviceTrust(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxDeviceTrustBodyBytes)
	var req deviceTrustPublishRequest
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	listWire, err := decodeDeviceTrustHex(req.ListWire, false)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device trust wire")
		return
	}
	linkWire, err := decodeDeviceTrustHex(req.LinkWire, true)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid device trust wire")
		return
	}
	resp, err := h.client.PublishDeviceTrust(r.Context(), &authv1.PublishDeviceTrustRequest{
		AccessToken: identity.Token, Version: req.Version, ListWire: listWire, LinkWire: linkWire,
	})
	if err != nil {
		h.backendError(w, r, "publish_device_trust", err)
		return
	}
	state := deviceTrustJSON(resp.GetTrust())
	if state == nil {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, state)
}

// GetDeviceTrust handles GET /api/v1/users/{user_id}/device-trust.
func (h *AuthHandler) GetDeviceTrust(w http.ResponseWriter, r *http.Request) {
	identity, ok := middleware.IdentityFromContext(r.Context())
	if !ok || identity.Token == "" {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	resp, err := h.client.GetDeviceTrust(r.Context(), &authv1.GetDeviceTrustRequest{
		AccessToken: identity.Token, UserId: r.PathValue("user_id"),
	})
	if err != nil {
		h.backendError(w, r, "get_device_trust", err)
		return
	}
	state := deviceTrustJSON(resp.GetTrust())
	if state == nil {
		response.Error(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	response.JSON(w, http.StatusOK, state)
}
