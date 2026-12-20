package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

var (
	// ErrDeviceUnavailable is returned when device identity storage is not configured.
	ErrDeviceUnavailable = errors.New("service: device identity unavailable")
	// ErrDeviceEnrollmentInvalid masks invalid signatures, wrong bindings,
	// expired challenges and replays.
	ErrDeviceEnrollmentInvalid = errors.New("service: invalid device enrollment proof")
	// ErrDeviceKeyConflict is returned when a device ID already has another key.
	ErrDeviceKeyConflict = errors.New("service: device key conflict")
	// ErrDeviceRevoked is returned when a device record is permanently revoked.
	ErrDeviceRevoked = errors.New("service: device revoked")
	// ErrDeviceLimit is returned when the user already has the maximum active devices.
	ErrDeviceLimit = errors.New("service: device limit reached")
	// ErrDeviceNotFound is returned for absent and foreign-owned devices alike.
	ErrDeviceNotFound = errors.New("service: device not found")
	// ErrDeviceTrustConflict rejects changed retries, rollback and skipped versions.
	ErrDeviceTrustConflict = errors.New("service: device trust version conflict")
	// ErrDeviceTrustNotFound is returned when the target has no trust state.
	ErrDeviceTrustNotFound = errors.New("service: device trust not found")
)

// DeviceRepository stores device identities and single-use enrollment challenges.
type DeviceRepository interface {
	CreateDeviceChallenge(ctx context.Context, challenge *domain.DeviceChallenge) (time.Time, error)
	CompleteDeviceEnrollment(ctx context.Context, enrollment *domain.DeviceEnrollment) (*domain.Device, error)
	GetDevice(ctx context.Context, userID, deviceID string) (*domain.Device, error)
	RevokeDevice(ctx context.Context, userID, deviceID string) error
	PublishDeviceTrust(ctx context.Context, state *domain.DeviceTrust) (*domain.DeviceTrust, error)
	GetDeviceTrust(ctx context.Context, userID string) (*domain.DeviceTrust, error)
}

// DeviceEnrollmentChallenge is the server's single-use enrollment challenge.
type DeviceEnrollmentChallenge struct {
	Challenge []byte
	ExpiresAt time.Time
	Audience  string
}

// WithDevices enables authenticated Ed25519 device identity enrollment.
func WithDevices(repo DeviceRepository) Option {
	return func(s *Service) { s.devices = repo }
}

func (s *Service) deviceAccess(ctx context.Context, accessToken string) (string, string, error) {
	if len(accessToken) == 0 || len(accessToken) > validator.MaxDeviceAccessTokenLength {
		return "", "", ErrInvalidToken
	}
	claims, login, err := s.parse(ctx, accessToken, jwt.AccessToken)
	if err != nil {
		return "", "", err
	}
	userID, err := validator.CanonicalUserID(claims.UserID)
	if err != nil {
		return "", "", ErrInvalidToken
	}
	return userID, login, nil
}

// BeginDeviceEnrollment authenticates the access token and issues a random
// 32-byte challenge bound to the caller, login session, device UUID, public
// key and server audience. Only the challenge hash is stored.
func (s *Service) BeginDeviceEnrollment(ctx context.Context, accessToken, deviceID string, publicKey []byte) (*DeviceEnrollmentChallenge, error) {
	userID, login, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	deviceID, err = validator.CanonicalDeviceID(deviceID)
	if err != nil {
		return nil, err
	}
	if err := validator.ValidateDevicePublicKey(publicKey); err != nil {
		return nil, err
	}
	if s.devices == nil {
		return nil, ErrDeviceUnavailable
	}

	challenge := make([]byte, validator.DeviceChallengeSize)
	if _, err := rand.Read(challenge); err != nil {
		return nil, fmt.Errorf("begin device enrollment: generate challenge: %w", err)
	}
	digest := sha256.Sum256(challenge)
	expiresAt, err := s.devices.CreateDeviceChallenge(ctx, &domain.DeviceChallenge{
		UserID:        userID,
		SessionID:     login,
		DeviceID:      deviceID,
		PublicKey:     append([]byte(nil), publicKey...),
		ChallengeHash: digest[:],
		Audience:      validator.DeviceEnrollmentAudience,
	})
	if errors.Is(err, repository.ErrSessionRevoked) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, fmt.Errorf("begin device enrollment: %w", err)
	}
	s.logger.InfoContext(ctx, "device enrollment challenge issued", "user_id", userID, "device_id", deviceID)
	return &DeviceEnrollmentChallenge{
		Challenge: challenge,
		ExpiresAt: expiresAt,
		Audience:  validator.DeviceEnrollmentAudience,
	}, nil
}

// CompleteDeviceEnrollment verifies the fixed Ed25519 statement and atomically
// consumes the matching challenge. An identical retry for the same active
// device/key is idempotent; a conflicting key or revoked record is rejected.
func (s *Service) CompleteDeviceEnrollment(
	ctx context.Context,
	accessToken, deviceID string,
	publicKey, challenge, signature []byte,
) (*domain.Device, error) {
	userID, login, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	deviceID, err = validator.CanonicalDeviceID(deviceID)
	if err != nil {
		return nil, err
	}
	if err := validator.ValidateDevicePublicKey(publicKey); err != nil {
		return nil, err
	}
	if err := validator.ValidateDeviceChallenge(challenge); err != nil {
		return nil, err
	}
	if err := validator.ValidateDeviceSignature(signature); err != nil {
		return nil, err
	}
	statement, err := validator.CanonicalDeviceEnrollmentStatement(
		validator.DeviceEnrollmentAudience, userID, deviceID, challenge, publicKey,
	)
	if err != nil {
		return nil, err
	}
	if !validator.VerifyDeviceEnrollmentSignature(publicKey, statement, signature) {
		return nil, ErrDeviceEnrollmentInvalid
	}
	if s.devices == nil {
		return nil, ErrDeviceUnavailable
	}

	digest := sha256.Sum256(challenge)
	device, err := s.devices.CompleteDeviceEnrollment(ctx, &domain.DeviceEnrollment{
		UserID:        userID,
		SessionID:     login,
		DeviceID:      deviceID,
		PublicKey:     append([]byte(nil), publicKey...),
		ChallengeHash: digest[:],
		Audience:      validator.DeviceEnrollmentAudience,
	})
	switch {
	case errors.Is(err, repository.ErrDeviceChallengeInvalid):
		return nil, ErrDeviceEnrollmentInvalid
	case errors.Is(err, repository.ErrDeviceKeyConflict):
		return nil, ErrDeviceKeyConflict
	case errors.Is(err, repository.ErrDeviceRevoked):
		return nil, ErrDeviceRevoked
	case errors.Is(err, repository.ErrDeviceLimit):
		return nil, ErrDeviceLimit
	case errors.Is(err, repository.ErrSessionRevoked):
		return nil, ErrInvalidToken
	case err != nil:
		return nil, fmt.Errorf("complete device enrollment: %w", err)
	}
	if device == nil {
		return nil, fmt.Errorf("complete device enrollment: repository returned no device")
	}
	s.logger.InfoContext(ctx, "device identity enrolled", "user_id", userID, "device_id", deviceID)
	return device, nil
}

// GetDevice returns one device record owned by the access token's user.
func (s *Service) GetDevice(ctx context.Context, accessToken, deviceID string) (*domain.Device, error) {
	userID, _, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	deviceID, err = validator.CanonicalDeviceID(deviceID)
	if err != nil {
		return nil, err
	}
	if s.devices == nil {
		return nil, ErrDeviceUnavailable
	}
	device, err := s.devices.GetDevice(ctx, userID, deviceID)
	switch {
	case errors.Is(err, repository.ErrDeviceNotFound):
		return nil, ErrDeviceNotFound
	case err != nil:
		return nil, fmt.Errorf("get device: %w", err)
	}
	if device == nil {
		return nil, ErrDeviceNotFound
	}
	return device, nil
}

// RevokeDevice permanently revokes one device record owned by the access
// token's user. Repeating revocation of an owned record is idempotent.
func (s *Service) RevokeDevice(ctx context.Context, accessToken, deviceID string) error {
	userID, _, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return err
	}
	deviceID, err = validator.CanonicalDeviceID(deviceID)
	if err != nil {
		return err
	}
	if s.devices == nil {
		return ErrDeviceUnavailable
	}
	if err := s.devices.RevokeDevice(ctx, userID, deviceID); err != nil {
		if errors.Is(err, repository.ErrDeviceNotFound) {
			return ErrDeviceNotFound
		}
		return fmt.Errorf("revoke device: %w", err)
	}
	s.logger.InfoContext(ctx, "device identity revoked", "user_id", userID, "device_id", deviceID)
	return nil
}

// PublishDeviceTrust binds an opaque client-verified update to the token owner.
func (s *Service) PublishDeviceTrust(
	ctx context.Context,
	accessToken string,
	version uint64,
	listWire, linkWire []byte,
) (*domain.DeviceTrust, error) {
	userID, _, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	if err := validator.ValidateDeviceTrust(version, listWire, linkWire); err != nil {
		return nil, err
	}
	if s.devices == nil {
		return nil, ErrDeviceUnavailable
	}
	state, err := s.devices.PublishDeviceTrust(ctx, &domain.DeviceTrust{
		UserID: userID, Version: version,
		ListWire: append([]byte(nil), listWire...), LinkWire: append([]byte(nil), linkWire...),
	})
	switch {
	case errors.Is(err, repository.ErrDeviceTrustConflict):
		return nil, ErrDeviceTrustConflict
	case err != nil:
		return nil, fmt.Errorf("publish device trust: %w", err)
	}
	if state == nil {
		return nil, fmt.Errorf("publish device trust: repository returned no state")
	}
	s.logger.InfoContext(ctx, "device trust published", "user_id", userID, "version", state.Version)
	return state, nil
}

// GetDeviceTrust returns opaque state to any authenticated caller.
func (s *Service) GetDeviceTrust(ctx context.Context, accessToken, targetUserID string) (*domain.DeviceTrust, error) {
	if _, _, err := s.deviceAccess(ctx, accessToken); err != nil {
		return nil, err
	}
	targetUserID, err := validator.CanonicalUserID(targetUserID)
	if err != nil {
		return nil, err
	}
	if s.devices == nil {
		return nil, ErrDeviceUnavailable
	}
	state, err := s.devices.GetDeviceTrust(ctx, targetUserID)
	switch {
	case errors.Is(err, repository.ErrDeviceTrustNotFound):
		return nil, ErrDeviceTrustNotFound
	case err != nil:
		return nil, fmt.Errorf("get device trust: %w", err)
	}
	if state == nil {
		return nil, ErrDeviceTrustNotFound
	}
	return state, nil
}
