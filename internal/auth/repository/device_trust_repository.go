package repository

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

var (
	// ErrDeviceTrustConflict rejects rollback, skipped versions and changed retries.
	ErrDeviceTrustConflict = errors.New("repository: device trust version conflict")
	// ErrDeviceTrustNotFound is returned when a user has no published trust state.
	ErrDeviceTrustNotFound = errors.New("repository: device trust not found")
)

const deviceTrustColumns = `user_id::text,version,list_wire,link_wire,updated_at`

func scanDeviceTrust(row pgx.Row) (*domain.DeviceTrust, error) {
	var (
		state   domain.DeviceTrust
		version int64
	)
	if err := row.Scan(&state.UserID, &version, &state.ListWire, &state.LinkWire, &state.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDeviceTrustNotFound
		}
		return nil, fmt.Errorf("scan device trust: %w", err)
	}
	state.Version = uint64(version)
	return &state, nil
}

func validDeviceTrust(state *domain.DeviceTrust) error {
	if state == nil {
		return validator.ErrInvalidDeviceTrust
	}
	canonical, err := validator.CanonicalUserID(state.UserID)
	if err != nil || canonical != state.UserID {
		return validator.ErrInvalidDeviceTrust
	}
	return validator.ValidateDeviceTrust(state.Version, state.ListWire, state.LinkWire)
}

// PublishDeviceTrust stores opaque client-verified wire with monotonic versions.
// Repeating the current version and identical bytes is idempotent.
func (r *SessionRepository) PublishDeviceTrust(ctx context.Context, state *domain.DeviceTrust) (*domain.DeviceTrust, error) {
	if err := validDeviceTrust(state); err != nil {
		return nil, fmt.Errorf("publish device trust: %w", err)
	}
	listWire := append([]byte(nil), state.ListWire...)
	var linkWire []byte
	if state.LinkWire != nil {
		linkWire = append([]byte(nil), state.LinkWire...)
	}
	var published *domain.DeviceTrust
	err := r.withUserLock(ctx, state.UserID, func(tx pgx.Tx) error {
		current, err := scanDeviceTrust(tx.QueryRow(ctx,
			`SELECT `+deviceTrustColumns+` FROM device_trust_states WHERE user_id=$1::uuid`, state.UserID))
		switch {
		case err == nil:
			if current.Version == state.Version && bytes.Equal(current.ListWire, listWire) &&
				bytes.Equal(current.LinkWire, linkWire) {
				published = current
				return nil
			}
			if state.Version != current.Version+1 {
				return ErrDeviceTrustConflict
			}
			updated, err := scanDeviceTrust(tx.QueryRow(ctx, `UPDATE device_trust_states
	SET version=$2,list_wire=$3,link_wire=$4,updated_at=clock_timestamp()
	WHERE user_id=$1::uuid RETURNING `+deviceTrustColumns,
				state.UserID, int64(state.Version), listWire, linkWire))
			if err != nil {
				return fmt.Errorf("update device trust: %w", err)
			}
			published = updated
			return nil
		case !errors.Is(err, ErrDeviceTrustNotFound):
			return err
		default:
			if state.Version != 1 {
				return ErrDeviceTrustConflict
			}
			inserted, err := scanDeviceTrust(tx.QueryRow(ctx, `INSERT INTO device_trust_states
	(user_id,version,list_wire,link_wire,updated_at)
	VALUES ($1::uuid,$2,$3,$4,clock_timestamp()) RETURNING `+deviceTrustColumns,
				state.UserID, int64(state.Version), listWire, linkWire))
			if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
				return ErrDeviceTrustConflict
			}
			if err != nil {
				return fmt.Errorf("insert device trust: %w", err)
			}
			published = inserted
			return nil
		}
	})
	if err != nil {
		return nil, err
	}
	return published, nil
}

// GetDeviceTrust returns the current opaque state without asserting its validity.
func (r *SessionRepository) GetDeviceTrust(ctx context.Context, userID string) (*domain.DeviceTrust, error) {
	canonical, err := validator.CanonicalUserID(userID)
	if err != nil || canonical != userID {
		return nil, fmt.Errorf("get device trust: %w", validator.ErrInvalidDeviceTrust)
	}
	return scanDeviceTrust(r.pool.QueryRow(ctx,
		`SELECT `+deviceTrustColumns+` FROM device_trust_states WHERE user_id=$1::uuid`, userID))
}
