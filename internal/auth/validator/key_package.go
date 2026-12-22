package validator

import (
	"errors"
	"time"
)

const (
	// MaxKeyPackageWireBytes bounds one opaque wire KeyPackage.
	MaxKeyPackageWireBytes = 16384
	// KeyPackageReferenceSize is the declared hash reference size in bytes.
	KeyPackageReferenceSize = 32
	// MaxKeyPackageLifetime is the maximum declared not_after - not_before.
	MaxKeyPackageLifetime = 28 * 24 * time.Hour
	// MinKeyPackageRemaining is the minimum remaining lifetime required for
	// storage and Add eligibility.
	MinKeyPackageRemaining = 24 * time.Hour
)

// ErrInvalidKeyPackage rejects malformed KeyPackage storage metadata and
// wire bounds without interpreting the opaque MLS payload.
var ErrInvalidKeyPackage = errors.New("invalid key package")

// ValidateKeyPackageOwner checks canonical user/device IDs and that the trust
// version is a positive uint that fits PostgreSQL BIGINT.
func ValidateKeyPackageOwner(userID, deviceID string, trustVersion uint64) error {
	canonicalUser, err := CanonicalUserID(userID)
	if err != nil || canonicalUser != userID {
		return ErrInvalidKeyPackage
	}
	canonicalDevice, err := CanonicalDeviceID(deviceID)
	if err != nil || canonicalDevice != deviceID {
		return ErrInvalidKeyPackage
	}
	if trustVersion == 0 || trustVersion > MaxDeviceTrustVersion {
		return ErrInvalidKeyPackage
	}
	return nil
}

// ValidateKeyPackage checks untrusted storage metadata before the database
// applies DB-clock lifetime constraints. It does not validate MLS contents.
func ValidateKeyPackage(
	userID, deviceID string,
	reference, wire []byte,
	trustVersion uint64,
	notBefore, notAfter time.Time,
) error {
	if err := ValidateKeyPackageOwner(userID, deviceID, trustVersion); err != nil {
		return err
	}
	if len(reference) != KeyPackageReferenceSize ||
		len(wire) == 0 || len(wire) > MaxKeyPackageWireBytes {
		return ErrInvalidKeyPackage
	}
	if notBefore.IsZero() || notAfter.IsZero() || !notBefore.Before(notAfter) ||
		notAfter.Sub(notBefore) > MaxKeyPackageLifetime {
		return ErrInvalidKeyPackage
	}
	return nil
}
