package repository

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

const (
	// MaxKeyPackagesPerDevice bounds eligible unconsumed ordinary KeyPackages of
	// one device for the current published trust version.
	MaxKeyPackagesPerDevice = 16
	// MaxKeyPackageRetirementBatch bounds rows retired by one repository call.
	MaxKeyPackageRetirementBatch = 64
)

// Rolling 24-hour admission budgets count every stored publication, including
// consumed, retired and obsolete trust-version rows.
const (
	MaxKeyPackagePublicationsPerDevice = 64
	MaxKeyPackagePublicationsPerUser   = 512
)

var (
	// ErrKeyPackageConflict rejects relabeling, changed metadata and retries
	// of consumed, retired or no-longer-eligible tombstones.
	ErrKeyPackageConflict = errors.New("repository: key package conflict")
	// ErrKeyPackageLimit is returned when a device has 16 eligible packages.
	ErrKeyPackageLimit = errors.New("repository: key package limit reached")
	// ErrKeyPackagePublicationBudget is returned when a device or user has
	// exhausted its rolling 24-hour key package publication budget.
	ErrKeyPackagePublicationBudget = errors.New("repository: key package publication budget exceeded")
	// ErrKeyPackageNotFound is returned when no eligible package can be taken.
	ErrKeyPackageNotFound = errors.New("repository: key package not found")
	// ErrKeyPackageStale rejects publication or take against an obsolete trust version.
	ErrKeyPackageStale = errors.New("repository: key package trust version stale")
)

const keyPackageColumns = `user_id::text, device_id::text, reference, wire_digest, wire,
	trust_version, not_before, not_after, published_at, consumed_at, retired_at`

func scanKeyPackage(row pgx.Row) (*domain.KeyPackage, error) {
	var (
		keyPackage domain.KeyPackage
		version    int64
	)
	if err := row.Scan(&keyPackage.UserID, &keyPackage.DeviceID, &keyPackage.Reference,
		&keyPackage.WireDigest, &keyPackage.Wire, &version, &keyPackage.NotBefore,
		&keyPackage.NotAfter, &keyPackage.PublishedAt, &keyPackage.ConsumedAt,
		&keyPackage.RetiredAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrKeyPackageNotFound
		}
		return nil, fmt.Errorf("scan key package: %w", err)
	}
	keyPackage.TrustVersion = uint64(version)
	return &keyPackage, nil
}

func currentDeviceTrustVersion(ctx context.Context, tx pgx.Tx, userID string) (uint64, error) {
	var version int64
	err := tx.QueryRow(ctx, `SELECT version FROM device_trust_states WHERE user_id=$1::uuid FOR SHARE`, userID).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrDeviceTrustNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("load device trust version: %w", err)
	}
	return uint64(version), nil
}

func ensureActiveKeyPackageDevice(ctx context.Context, tx pgx.Tx, userID, deviceID string) error {
	var revokedAt *time.Time
	err := tx.QueryRow(ctx, `SELECT revoked_at FROM devices
WHERE user_id=$1::uuid AND device_id=$2::uuid FOR SHARE`, userID, deviceID).Scan(&revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeviceNotFound
	}
	if err != nil {
		return fmt.Errorf("load key package device: %w", err)
	}
	if revokedAt != nil {
		return ErrDeviceRevoked
	}
	return nil
}

// checkKeyPackagePublicationBudget bounds new rows using the database clock
// captured in now. Both queries use the admission indexes and stop at the
// configured cap, so historical tombstones are never fully counted.
func checkKeyPackagePublicationBudget(ctx context.Context, tx pgx.Tx, userID, deviceID string, now time.Time) error {
	var recent int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (
	SELECT 1 FROM mls_key_packages
	WHERE user_id=$1::uuid AND device_id=$2::uuid
	  AND published_at >= $3::timestamptz - interval '24 hours'
	LIMIT $4
) recent`, userID, deviceID, now, MaxKeyPackagePublicationsPerDevice).Scan(&recent); err != nil {
		return fmt.Errorf("count device key package publications: %w", err)
	}
	if recent >= MaxKeyPackagePublicationsPerDevice {
		return ErrKeyPackagePublicationBudget
	}

	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (
	SELECT 1 FROM mls_key_packages
	WHERE user_id=$1::uuid
	  AND published_at >= $2::timestamptz - interval '24 hours'
	LIMIT $3
) recent`, userID, now, MaxKeyPackagePublicationsPerUser).Scan(&recent); err != nil {
		return fmt.Errorf("count user key package publications: %w", err)
	}
	if recent >= MaxKeyPackagePublicationsPerUser {
		return ErrKeyPackagePublicationBudget
	}
	return nil
}

// PublishKeyPackage stores one ordinary KeyPackage for an active enrolled
// device at the user's current published trust version. Wire, reference and
// lifetime are untrusted opaque inputs: this method enforces storage bounds
// and one-way metadata immutability, not MLS signatures or room membership.
// An identical retry of a still-eligible unconsumed entry is idempotent.
func (r *SessionRepository) PublishKeyPackage(ctx context.Context, keyPackage *domain.KeyPackage) (*domain.KeyPackage, error) {
	if keyPackage == nil {
		return nil, fmt.Errorf("publish key package: %w", validator.ErrInvalidKeyPackage)
	}
	notBefore := keyPackage.NotBefore.UTC().Truncate(time.Microsecond)
	notAfter := keyPackage.NotAfter.UTC().Truncate(time.Microsecond)
	if err := validator.ValidateKeyPackage(keyPackage.UserID, keyPackage.DeviceID,
		keyPackage.Reference, keyPackage.Wire, keyPackage.TrustVersion, notBefore, notAfter); err != nil {
		return nil, fmt.Errorf("publish key package: %w", err)
	}
	reference := append([]byte(nil), keyPackage.Reference...)
	wire := append([]byte(nil), keyPackage.Wire...)
	digest := sha256.Sum256(wire)
	digestBytes := digest[:]

	var published *domain.KeyPackage
	err := r.withUserLock(ctx, keyPackage.UserID, func(tx pgx.Tx) error {
		currentVersion, err := currentDeviceTrustVersion(ctx, tx, keyPackage.UserID)
		if err != nil {
			return err
		}
		if currentVersion != keyPackage.TrustVersion {
			return ErrKeyPackageStale
		}
		if err := ensureActiveKeyPackageDevice(ctx, tx, keyPackage.UserID, keyPackage.DeviceID); err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return fmt.Errorf("load key package clock: %w", err)
		}
		if now.Before(notBefore) || notAfter.Before(now.Add(validator.MinKeyPackageRemaining)) {
			return fmt.Errorf("publish key package: %w", validator.ErrInvalidKeyPackage)
		}

		existing, err := scanKeyPackage(tx.QueryRow(ctx, `SELECT `+keyPackageColumns+`
FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3
FOR UPDATE`, keyPackage.UserID, keyPackage.DeviceID, reference))
		switch {
		case err == nil:
			if !bytes.Equal(existing.Reference, reference) ||
				!bytes.Equal(existing.WireDigest, digestBytes) ||
				!bytes.Equal(existing.Wire, wire) ||
				existing.TrustVersion != keyPackage.TrustVersion ||
				!existing.NotBefore.Equal(notBefore) || !existing.NotAfter.Equal(notAfter) ||
				existing.ConsumedAt != nil || existing.RetiredAt != nil || existing.Wire == nil ||
				now.Before(existing.NotBefore) ||
				existing.NotAfter.Before(now.Add(validator.MinKeyPackageRemaining)) {
				return ErrKeyPackageConflict
			}
			published = existing
			return nil
		case !errors.Is(err, ErrKeyPackageNotFound):
			return err
		}

		_, err = scanKeyPackage(tx.QueryRow(ctx, `SELECT `+keyPackageColumns+`
FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND wire_digest=$3
FOR UPDATE`, keyPackage.UserID, keyPackage.DeviceID, digestBytes))
		switch {
		case err == nil:
			return ErrKeyPackageConflict
		case !errors.Is(err, ErrKeyPackageNotFound):
			return err
		}

		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid
  AND consumed_at IS NULL AND retired_at IS NULL AND trust_version=$3
  AND not_before <= clock_timestamp()
  AND not_after >= clock_timestamp() + interval '24 hours'`,
			keyPackage.UserID, keyPackage.DeviceID, int64(keyPackage.TrustVersion)).Scan(&count); err != nil {
			return fmt.Errorf("count key packages: %w", err)
		}
		if count >= MaxKeyPackagesPerDevice {
			return ErrKeyPackageLimit
		}
		if err := checkKeyPackagePublicationBudget(ctx, tx, keyPackage.UserID, keyPackage.DeviceID, now); err != nil {
			return err
		}

		inserted, err := scanKeyPackage(tx.QueryRow(ctx, `INSERT INTO mls_key_packages
(user_id, device_id, reference, wire_digest, wire, trust_version, not_before, not_after, published_at)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, clock_timestamp())
RETURNING `+keyPackageColumns,
			keyPackage.UserID, keyPackage.DeviceID, reference, digestBytes, wire,
			int64(keyPackage.TrustVersion), notBefore, notAfter))
		if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
			return ErrKeyPackageConflict
		}
		if err != nil {
			return fmt.Errorf("store key package: %w", err)
		}
		published = inserted
		return nil
	})
	if err != nil {
		return nil, err
	}
	return published, nil
}

// TakeKeyPackage atomically consumes one eligible ordinary KeyPackage for the
// device and current published trust version, returning its original wire only
// after the transaction commits. Consumed tombstones keep reference, digest
// and metadata but clear wire. It is a repository primitive only; callers must
// still authorize future room membership and delivery in the service layer.
func (r *SessionRepository) TakeKeyPackage(
	ctx context.Context,
	userID, deviceID string,
	trustVersion uint64,
) (*domain.KeyPackage, error) {
	if err := validator.ValidateKeyPackageOwner(userID, deviceID, trustVersion); err != nil {
		return nil, fmt.Errorf("take key package: %w", err)
	}
	var taken *domain.KeyPackage
	err := r.withUserLock(ctx, userID, func(tx pgx.Tx) error {
		currentVersion, err := currentDeviceTrustVersion(ctx, tx, userID)
		if err != nil {
			return err
		}
		if currentVersion != trustVersion {
			return ErrKeyPackageStale
		}
		if err := ensureActiveKeyPackageDevice(ctx, tx, userID, deviceID); err != nil {
			return err
		}

		row, err := scanKeyPackage(tx.QueryRow(ctx, `SELECT `+keyPackageColumns+`
FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid
  AND consumed_at IS NULL AND retired_at IS NULL AND trust_version=$3
  AND not_before <= clock_timestamp()
  AND not_after >= clock_timestamp() + interval '24 hours'
ORDER BY not_after, published_at, reference
FOR UPDATE LIMIT 1`, userID, deviceID, int64(trustVersion)))
		if err != nil {
			return err
		}
		originalWire := append([]byte(nil), row.Wire...)

		var consumedAt time.Time
		err = tx.QueryRow(ctx, `UPDATE mls_key_packages
SET consumed_at=clock_timestamp(), wire=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3 AND consumed_at IS NULL
  AND retired_at IS NULL AND trust_version=$4 AND not_before <= clock_timestamp()
  AND not_after >= clock_timestamp() + interval '24 hours'
RETURNING consumed_at`, userID, deviceID, row.Reference, int64(trustVersion)).Scan(&consumedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrKeyPackageNotFound
		}
		if err != nil {
			return fmt.Errorf("consume key package: %w", err)
		}
		row.Wire = originalWire
		row.ConsumedAt = &consumedAt
		taken = row
		return nil
	})
	if err != nil {
		return nil, err
	}
	return taken, nil
}

// RetireKeyPackages permanently clears the wire of ineligible, unconsumed ordinary
// KeyPackages of one known device in a bounded deterministic batch. A row is
// eligible for retirement only when its declared lifetime has actually expired, its
// trust_version is strictly older than an existing current device trust state,
// or its owning device is revoked. Missing trust state is never treated as an
// obsolete version. Metadata, reference and wire digest are preserved forever;
// retired tombstones clear wire and never return it. The per-user lock and row
// locks serialize retirement with publish, take, trust publication and device
// revocation; the returned count is valid only after commit.
func (r *SessionRepository) RetireKeyPackages(ctx context.Context, userID, deviceID string) (int, error) {
	canonicalUser, err := validator.CanonicalUserID(userID)
	if err != nil || canonicalUser != userID {
		return 0, fmt.Errorf("retire key packages: %w", validator.ErrInvalidKeyPackage)
	}
	canonicalDevice, err := validator.CanonicalDeviceID(deviceID)
	if err != nil || canonicalDevice != deviceID {
		return 0, fmt.Errorf("retire key packages: %w", validator.ErrInvalidKeyPackage)
	}

	var retired int
	err = r.withUserLock(ctx, userID, func(tx pgx.Tx) error {
		var trustVersion int64
		hasTrust := true
		err := tx.QueryRow(ctx, `SELECT version FROM device_trust_states
WHERE user_id=$1::uuid FOR SHARE`, userID).Scan(&trustVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			hasTrust = false
		} else if err != nil {
			return fmt.Errorf("load key package retirement trust: %w", err)
		}

		var revokedAt *time.Time
		err = tx.QueryRow(ctx, `SELECT revoked_at FROM devices
WHERE user_id=$1::uuid AND device_id=$2::uuid FOR SHARE`, userID, deviceID).Scan(&revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceNotFound
		}
		if err != nil {
			return fmt.Errorf("load key package retirement device: %w", err)
		}

		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return fmt.Errorf("load key package retirement clock: %w", err)
		}
		var currentTrust any
		if hasTrust {
			currentTrust = trustVersion
		}

		tag, err := tx.Exec(ctx, `WITH batch AS MATERIALIZED (
	SELECT reference FROM mls_key_packages
	WHERE user_id=$1::uuid AND device_id=$2::uuid
	  AND consumed_at IS NULL AND retired_at IS NULL
	  AND ($4::boolean OR not_after < $3
	       OR ($5::bigint IS NOT NULL AND trust_version < $5))
	ORDER BY not_after, trust_version, reference
	FOR UPDATE LIMIT $6
)
UPDATE mls_key_packages AS kp
SET retired_at=$3, wire=NULL
FROM batch
WHERE kp.user_id=$1::uuid AND kp.device_id=$2::uuid
  AND kp.reference=batch.reference
  AND kp.consumed_at IS NULL AND kp.retired_at IS NULL`,
			userID, deviceID, now, revokedAt != nil, currentTrust, MaxKeyPackageRetirementBatch)
		if err != nil {
			return fmt.Errorf("retire key packages: %w", err)
		}
		retired = int(tag.RowsAffected())
		return nil
	})
	if err != nil {
		return 0, err
	}
	return retired, nil
}
