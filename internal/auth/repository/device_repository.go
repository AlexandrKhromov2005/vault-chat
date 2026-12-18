package repository

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

// MaxDevicesPerUser bounds active (non-revoked) device identities of one user.
const MaxDevicesPerUser = 16

var (
	// ErrDeviceChallengeInvalid masks wrong bindings, expiry and replay.
	ErrDeviceChallengeInvalid = errors.New("repository: device enrollment challenge invalid")
	// ErrDeviceKeyConflict is returned when a device ID already has another key.
	ErrDeviceKeyConflict = errors.New("repository: device key conflict")
	// ErrDeviceRevoked is returned when a device record has been revoked.
	ErrDeviceRevoked = errors.New("repository: device revoked")
	// ErrDeviceLimit is returned when the active device limit is reached.
	ErrDeviceLimit = errors.New("repository: device limit reached")
	// ErrDeviceNotFound is returned for absent devices and foreign owners alike.
	ErrDeviceNotFound = errors.New("repository: device not found")
)

const deviceColumns = `user_id::text, device_id::text, algorithm, public_key,
	enrolled_session_id::text, created_at, revoked_at`

func scanDevice(row pgx.Row) (*domain.Device, error) {
	var (
		device    domain.Device
		revokedAt *time.Time
	)
	if err := row.Scan(&device.UserID, &device.DeviceID, &device.Algorithm, &device.PublicKey,
		&device.EnrolledSessionID, &device.EnrolledAt, &revokedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDeviceNotFound
		}
		return nil, fmt.Errorf("scan device: %w", err)
	}
	device.RevokedAt = revokedAt
	return &device, nil
}

// CreateDeviceChallenge stores a hashed single-use challenge for one login
// session and device, replacing any earlier outstanding challenge for that
// session/device. It takes the per-user session lock and checks the login under
// it, so a revoked login cannot obtain a challenge.
func (r *SessionRepository) CreateDeviceChallenge(ctx context.Context, c *domain.DeviceChallenge) (time.Time, error) {
	if c == nil || len(c.ChallengeHash) != validator.DeviceChallengeSize ||
		len(c.PublicKey) != validator.DevicePublicKeySize ||
		len(c.Audience) == 0 || len(c.Audience) > validator.MaxDeviceAudienceLength {
		return time.Time{}, fmt.Errorf("create device challenge: invalid input")
	}
	var expiresAt time.Time
	err := r.withUserLock(ctx, c.UserID, func(tx pgx.Tx) error {
		active, err := r.isActive(ctx, tx, c.UserID, c.SessionID)
		if err != nil {
			return fmt.Errorf("check device challenge session: %w", err)
		}
		if !active {
			return ErrSessionRevoked
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_enrollment_challenges
WHERE user_id=$1::uuid AND expires_at<=clock_timestamp()`, c.UserID); err != nil {
			return fmt.Errorf("prune device challenges: %w", err)
		}
		err = tx.QueryRow(ctx, `INSERT INTO device_enrollment_challenges
(challenge_hash,user_id,session_id,device_id,public_key,audience,expires_at,created_at)
VALUES ($1,$2::uuid,$3::uuid,$4::uuid,$5,$6,clock_timestamp()+interval '5 minutes',clock_timestamp())
ON CONFLICT (session_id,device_id) DO UPDATE SET
	challenge_hash=EXCLUDED.challenge_hash,
	user_id=EXCLUDED.user_id,
	public_key=EXCLUDED.public_key,
	audience=EXCLUDED.audience,
	expires_at=EXCLUDED.expires_at,
	created_at=EXCLUDED.created_at
RETURNING expires_at`,
			c.ChallengeHash, c.UserID, c.SessionID, c.DeviceID, c.PublicKey, c.Audience).Scan(&expiresAt)
		if err != nil {
			return fmt.Errorf("store device challenge: %w", err)
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return expiresAt, nil
}

// CompleteDeviceEnrollment atomically consumes a matching challenge and
// enrolls a new device, or returns an existing active device with the same key
// idempotently. Existing revoked records and conflicting keys are never
// overwritten. The per-user session lock serializes enrollments, revocations
// and session changes.
func (r *SessionRepository) CompleteDeviceEnrollment(ctx context.Context, e *domain.DeviceEnrollment) (*domain.Device, error) {
	if e == nil || len(e.ChallengeHash) != validator.DeviceChallengeSize ||
		len(e.PublicKey) != validator.DevicePublicKeySize ||
		len(e.Audience) == 0 || len(e.Audience) > validator.MaxDeviceAudienceLength {
		return nil, fmt.Errorf("complete device enrollment: invalid input")
	}
	var enrolled *domain.Device
	err := r.withUserLock(ctx, e.UserID, func(tx pgx.Tx) error {
		active, err := r.isActive(ctx, tx, e.UserID, e.SessionID)
		if err != nil {
			return fmt.Errorf("check device enrollment session: %w", err)
		}
		if !active {
			return ErrSessionRevoked
		}

		existing, err := scanDevice(tx.QueryRow(ctx,
			`SELECT `+deviceColumns+` FROM devices WHERE user_id=$1::uuid AND device_id=$2::uuid FOR UPDATE`,
			e.UserID, e.DeviceID))
		switch {
		case err == nil:
			if existing.RevokedAt != nil {
				return ErrDeviceRevoked
			}
			if !bytes.Equal(existing.PublicKey, e.PublicKey) {
				return ErrDeviceKeyConflict
			}
			enrolled = existing
			return nil
		case !errors.Is(err, ErrDeviceNotFound):
			return err
		}

		var consumed []byte
		err = tx.QueryRow(ctx, `DELETE FROM device_enrollment_challenges
WHERE challenge_hash=$1 AND user_id=$2::uuid AND session_id=$3::uuid
	AND device_id=$4::uuid AND public_key=$5 AND audience=$6
	AND expires_at>clock_timestamp()
RETURNING challenge_hash`,
			e.ChallengeHash, e.UserID, e.SessionID, e.DeviceID, e.PublicKey, e.Audience).Scan(&consumed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceChallengeInvalid
		}
		if err != nil {
			return fmt.Errorf("consume device challenge: %w", err)
		}

		var activeDevices int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices
WHERE user_id=$1::uuid AND revoked_at IS NULL`, e.UserID).Scan(&activeDevices); err != nil {
			return fmt.Errorf("count active devices: %w", err)
		}
		if activeDevices >= MaxDevicesPerUser {
			return ErrDeviceLimit
		}

		device, err := scanDevice(tx.QueryRow(ctx, `INSERT INTO devices
(user_id,device_id,algorithm,public_key,enrolled_session_id,created_at)
VALUES ($1::uuid,$2::uuid,$3,$4,$5::uuid,clock_timestamp())
RETURNING `+deviceColumns,
			e.UserID, e.DeviceID, validator.DeviceAlgorithmEd25519, e.PublicKey, e.SessionID))
		if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
			return ErrDeviceKeyConflict
		}
		if err != nil {
			return fmt.Errorf("store device: %w", err)
		}
		enrolled = device

		if _, err := tx.Exec(ctx, `DELETE FROM device_enrollment_challenges
WHERE user_id=$1::uuid AND device_id=$2::uuid`, e.UserID, e.DeviceID); err != nil {
			return fmt.Errorf("delete consumed device challenges: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return enrolled, nil
}

// GetDevice returns one device record of userID, including revoked records.
// Foreign devices are indistinguishable from absent ones.
func (r *SessionRepository) GetDevice(ctx context.Context, userID, deviceID string) (*domain.Device, error) {
	return scanDevice(r.pool.QueryRow(ctx,
		`SELECT `+deviceColumns+` FROM devices WHERE user_id=$1::uuid AND device_id=$2::uuid`,
		userID, deviceID))
}

// RevokeDevice permanently revokes one device record of userID. Revoking an
// already revoked device is idempotent; unknown and foreign devices return
// ErrDeviceNotFound.
func (r *SessionRepository) RevokeDevice(ctx context.Context, userID, deviceID string) error {
	return r.withUserLock(ctx, userID, func(tx pgx.Tx) error {
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at FROM devices
WHERE user_id=$1::uuid AND device_id=$2::uuid FOR UPDATE`, userID, deviceID).Scan(&revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceNotFound
		}
		if err != nil {
			return fmt.Errorf("load device for revocation: %w", err)
		}
		if revokedAt == nil {
			if _, err := tx.Exec(ctx, `UPDATE devices SET revoked_at=clock_timestamp()
WHERE user_id=$1::uuid AND device_id=$2::uuid`, userID, deviceID); err != nil {
				return fmt.Errorf("revoke device: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_enrollment_challenges
WHERE user_id=$1::uuid AND device_id=$2::uuid`, userID, deviceID); err != nil {
			return fmt.Errorf("delete revoked device challenges: %w", err)
		}
		return nil
	})
}
