package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

var (
	// ErrKeyPackageUnavailable is returned when key package storage is not configured.
	ErrKeyPackageUnavailable = errors.New("service: key package publication unavailable")
	// ErrKeyPackageConflict rejects relabeling and changed metadata retries.
	ErrKeyPackageConflict = errors.New("service: key package conflict")
	// ErrKeyPackageStale rejects publication against an obsolete trust version.
	ErrKeyPackageStale = errors.New("service: key package trust version stale")
	// ErrKeyPackageLimit is returned when a device already has the maximum eligible packages.
	ErrKeyPackageLimit = errors.New("service: key package limit reached")
	// ErrKeyPackageBudget is returned when a device or user publication budget is exhausted.
	ErrKeyPackageBudget = errors.New("service: key package publication budget exceeded")
	// ErrKeyPackageTakeUnavailable is returned when key package take storage is not configured.
	ErrKeyPackageTakeUnavailable = errors.New("service: key package take unavailable")
	// ErrKeyPackageNotFound masks absent, foreign, revoked and stale take targets.
	ErrKeyPackageNotFound = errors.New("service: key package not found")
)

// KeyPackageRepository stores ordinary MLS KeyPackages. It is optional and
// distinct from DeviceRepository so existing device-only fixtures stay small.
type KeyPackageRepository interface {
	PublishKeyPackage(ctx context.Context, keyPackage *domain.KeyPackage) (*domain.KeyPackage, error)
}

// KeyPackageTakeRepository atomically consumes one ordinary MLS KeyPackage.
// It is an optional narrow contract separate from KeyPackageRepository so
// publication-only fixtures and mocks remain valid.
type KeyPackageTakeRepository interface {
	TakeKeyPackage(ctx context.Context, userID, deviceID string, trustVersion uint64) (*domain.KeyPackage, error)
}

// WithKeyPackages enables authenticated ordinary KeyPackage publication.
func WithKeyPackages(repo KeyPackageRepository) Option {
	return func(s *Service) { s.keyPackages = repo }
}

// PublishKeyPackage stores one ordinary MLS KeyPackage for an active device
// owned by the access token's user. The user ID is always derived from the
// validated token; callers cannot choose it. Validation mirrors the repository
// storage contract before any storage call, and the returned value is sanitized
// so the opaque wire is never propagated beyond the repository boundary.
func (s *Service) PublishKeyPackage(
	ctx context.Context,
	accessToken, deviceID string,
	reference, wire []byte,
	trustVersion uint64,
	notBefore, notAfter time.Time,
) (*domain.KeyPackage, error) {
	userID, _, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	canonicalDeviceID, err := validator.CanonicalDeviceID(deviceID)
	if err != nil || canonicalDeviceID != deviceID {
		return nil, validator.ErrInvalidKeyPackage
	}
	notBefore = notBefore.UTC().Truncate(time.Microsecond)
	notAfter = notAfter.UTC().Truncate(time.Microsecond)
	if bytes.Equal(reference, make([]byte, validator.KeyPackageReferenceSize)) {
		return nil, validator.ErrInvalidKeyPackage
	}
	if err := validator.ValidateKeyPackage(
		userID, deviceID, reference, wire, trustVersion, notBefore, notAfter,
	); err != nil {
		return nil, err
	}
	if s.keyPackages == nil {
		return nil, ErrKeyPackageUnavailable
	}

	published, err := s.keyPackages.PublishKeyPackage(ctx, &domain.KeyPackage{
		UserID:       userID,
		DeviceID:     deviceID,
		Reference:    append([]byte(nil), reference...),
		Wire:         append([]byte(nil), wire...),
		TrustVersion: trustVersion,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	})
	switch {
	case errors.Is(err, repository.ErrKeyPackageStale):
		return nil, ErrKeyPackageStale
	case errors.Is(err, repository.ErrKeyPackageConflict):
		return nil, ErrKeyPackageConflict
	case errors.Is(err, repository.ErrKeyPackagePublicationBudget):
		return nil, ErrKeyPackageBudget
	case errors.Is(err, repository.ErrKeyPackageLimit):
		return nil, ErrKeyPackageLimit
	case errors.Is(err, repository.ErrDeviceNotFound):
		return nil, ErrDeviceNotFound
	case errors.Is(err, repository.ErrDeviceRevoked):
		return nil, ErrDeviceRevoked
	case errors.Is(err, repository.ErrDeviceTrustNotFound):
		return nil, ErrDeviceTrustNotFound
	case err != nil:
		return nil, fmt.Errorf("publish key package: %w", err)
	}
	if published == nil {
		return nil, fmt.Errorf("publish key package: repository returned no key package")
	}

	result := &domain.KeyPackage{
		UserID:       published.UserID,
		DeviceID:     published.DeviceID,
		Reference:    append([]byte(nil), published.Reference...),
		WireDigest:   append([]byte(nil), published.WireDigest...),
		TrustVersion: published.TrustVersion,
		NotBefore:    published.NotBefore,
		NotAfter:     published.NotAfter,
		PublishedAt:  published.PublishedAt,
	}
	s.logger.InfoContext(ctx, "key package published",
		"user_id", userID, "device_id", deviceID, "trust_version", result.TrustVersion)
	return result, nil
}

// TakeKeyPackageForRoom atomically consumes one ordinary MLS KeyPackage for
// the peer device of an encrypted direct room already authorized by the
// internal Chat service. The actor comes only from the validated access token;
// the room is structural context asserted by Chat and is validated only for
// canonical form here. Absent, foreign, revoked and stale targets are masked
// as one safe error. There is no last-resort fallback and no retry after
// consumption: exactly one repository call is made and its wire is returned
// once. Logs never include the wire, digest or access token.
func (s *Service) TakeKeyPackageForRoom(
	ctx context.Context,
	accessToken, roomID, peerUserID, peerDeviceID string,
	peerTrustVersion uint64,
) (*domain.KeyPackage, error) {
	actorID, _, err := s.deviceAccess(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	canonicalRoom, err := validator.CanonicalUserID(roomID)
	if err != nil || canonicalRoom != roomID {
		return nil, validator.ErrInvalidKeyPackage
	}
	canonicalPeer, err := validator.CanonicalUserID(peerUserID)
	if err != nil || canonicalPeer != peerUserID {
		return nil, validator.ErrInvalidKeyPackage
	}
	canonicalPeerDevice, err := validator.CanonicalDeviceID(peerDeviceID)
	if err != nil || canonicalPeerDevice != peerDeviceID {
		return nil, validator.ErrInvalidKeyPackage
	}
	if actorID == canonicalPeer {
		return nil, validator.ErrInvalidKeyPackage
	}
	if err := validator.ValidateKeyPackageOwner(canonicalPeer, canonicalPeerDevice, peerTrustVersion); err != nil {
		return nil, validator.ErrInvalidKeyPackage
	}
	taker, ok := s.keyPackages.(KeyPackageTakeRepository)
	if !ok {
		return nil, ErrKeyPackageTakeUnavailable
	}

	taken, err := taker.TakeKeyPackage(ctx, canonicalPeer, canonicalPeerDevice, peerTrustVersion)
	switch {
	case errors.Is(err, repository.ErrKeyPackageNotFound),
		errors.Is(err, repository.ErrDeviceNotFound),
		errors.Is(err, repository.ErrDeviceRevoked),
		errors.Is(err, repository.ErrDeviceTrustNotFound),
		errors.Is(err, repository.ErrKeyPackageStale):
		return nil, ErrKeyPackageNotFound
	case err != nil:
		return nil, fmt.Errorf("take key package: %w", err)
	}
	if taken == nil || taken.UserID != canonicalPeer || taken.DeviceID != canonicalPeerDevice ||
		taken.TrustVersion != peerTrustVersion || taken.ConsumedAt == nil ||
		len(taken.Reference) != validator.KeyPackageReferenceSize ||
		bytes.Equal(taken.Reference, make([]byte, validator.KeyPackageReferenceSize)) ||
		len(taken.WireDigest) != sha256.Size || len(taken.Wire) == 0 || len(taken.Wire) > validator.MaxKeyPackageWireBytes {
		return nil, fmt.Errorf("take key package: repository returned invalid key package")
	}
	digest := sha256.Sum256(taken.Wire)
	if !bytes.Equal(taken.WireDigest, digest[:]) || !taken.NotBefore.Before(taken.NotAfter) {
		return nil, fmt.Errorf("take key package: repository returned invalid metadata")
	}
	result := &domain.KeyPackage{
		UserID:       taken.UserID,
		DeviceID:     taken.DeviceID,
		Reference:    append([]byte(nil), taken.Reference...),
		WireDigest:   append([]byte(nil), taken.WireDigest...),
		Wire:         append([]byte(nil), taken.Wire...),
		TrustVersion: taken.TrustVersion,
		NotBefore:    taken.NotBefore,
		NotAfter:     taken.NotAfter,
		PublishedAt:  taken.PublishedAt,
		ConsumedAt:   taken.ConsumedAt,
	}
	s.logger.InfoContext(ctx, "room key package taken",
		"user_id", actorID, "room_id", canonicalRoom,
		"peer_user_id", canonicalPeer, "peer_device_id", canonicalPeerDevice,
		"trust_version", peerTrustVersion)
	return result, nil
}
