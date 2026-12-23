package service

import (
	"bytes"
	"context"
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
)

// KeyPackageRepository stores ordinary MLS KeyPackages. It is optional and
// distinct from DeviceRepository so existing device-only fixtures stay small.
type KeyPackageRepository interface {
	PublishKeyPackage(ctx context.Context, keyPackage *domain.KeyPackage) (*domain.KeyPackage, error)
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
