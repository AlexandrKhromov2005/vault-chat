package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

var (
	// ErrSessionRevoked is returned when an operation requires an active
	// session but the session was revoked (logout or revoke-all).
	ErrSessionRevoked = errors.New("repository: session revoked")
	// ErrSessionReused is returned when a session that was already replaced by
	// rotation is rotated again, i.e. its refresh token was used twice.
	ErrSessionReused = errors.New("repository: rotated session reused")
)

// SessionRepository persists login sessions in PostgreSQL.
type SessionRepository struct {
	pool           *pgxpool.Pool
	legacyDeadline *time.Time
}

// NewSessionRepository creates a repository on top of the given connection pool.
func NewSessionRepository(pool *pgxpool.Pool, deadline ...*time.Time) *SessionRepository {
	r := &SessionRepository{pool: pool}
	if len(deadline) > 0 {
		r.legacyDeadline = deadline[0]
	}
	return r
}

// activeSession is the rule for a session row "current", joined with its
// user "u", that keeps its login active; deadline is the parameter holding
// the legacy email verification deadline.
func activeSession(deadline string) string {
	return `current.revoked_at IS NULL AND current.expires_at>clock_timestamp()
AND u.account_kind='human' AND current.credential_version=u.credential_version
AND (u.email_verified_at IS NOT NULL OR (NOT u.email_verification_required
AND (` + deadline + `::timestamptz IS NULL OR clock_timestamp()<` + deadline + `)))`
}

// rowQuerier is a pool or a transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ActiveFamily returns the login (session family) of sessionID while the
// login is active, and "" when it is not. It checks the family, so refresh
// rotation does not invalidate requests already using the previous access
// token; logout and reuse revoke it. The id stays the same for the whole login.
func (r *SessionRepository) ActiveFamily(ctx context.Context, userID, sessionID string) (string, error) {
	return r.activeFamily(ctx, r.pool, userID, sessionID)
}

// IsActive reports whether the login of sessionID is active.
func (r *SessionRepository) IsActive(ctx context.Context, userID, sessionID string) (bool, error) {
	return r.isActive(ctx, r.pool, userID, sessionID)
}

func (r *SessionRepository) isActive(ctx context.Context, q rowQuerier, userID, sessionID string) (bool, error) {
	family, err := r.activeFamily(ctx, q, userID, sessionID)
	return family != "", err
}

func (r *SessionRepository) activeFamily(ctx context.Context, q rowQuerier, userID, sessionID string) (string, error) {
	var family string
	err := q.QueryRow(ctx, `SELECT original.family_id::text
FROM sessions original JOIN sessions current ON current.family_id=original.family_id
JOIN users u ON u.id=current.user_id
WHERE original.id=$1::uuid AND original.user_id=$2::uuid AND current.user_id=$2::uuid
AND `+activeSession("$3")+` LIMIT 1`, sessionID, userID, r.legacyDeadline).Scan(&family)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return family, err
}

// Create stores a new active session that starts a session family.
func (r *SessionRepository) Create(ctx context.Context, session *domain.Session) error {
	return r.withUserLock(ctx, session.UserID, func(tx pgx.Tx) error {
		if err := r.sessionUserCurrent(ctx, tx, session); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO sessions (id,user_id,family_id,expires_at,credential_version)
VALUES ($1::uuid,$2::uuid,$1::uuid,$3,$4)`, session.ID, session.UserID, session.ExpiresAt, session.CredentialVersion)
		return err
	})
}

func (r *SessionRepository) sessionUserCurrent(ctx context.Context, tx pgx.Tx, session *domain.Session) error {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT account_kind='human' AND credential_version=$2 AND
(email_verified_at IS NOT NULL OR (NOT email_verification_required AND
($3::timestamptz IS NULL OR clock_timestamp()<$3))) FROM users WHERE id=$1::uuid`,
		session.UserID, session.CredentialVersion, r.legacyDeadline).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !allowed {
		return ErrSessionRevoked
	}
	return nil
}

// Rotate atomically revokes the active session currentID of next.UserID and
// stores next in its place, in the same family, and returns next.
//
// A retry of a rotation that the client did not see is told apart from token
// reuse: if currentID was rotated less than retryWindow ago into a session
// that is still active and was never rotated itself, nothing changes and that
// session is returned instead, so the caller can issue its tokens again. Only
// the latest replaced session qualifies, so a token is never accepted after
// the client has moved on with its successor.
//
// Otherwise Rotate returns ErrSessionReused if currentID was already rotated,
// ErrSessionRevoked if it was revoked otherwise, and ErrNotFound if the user
// has no such session or it has expired.
func (r *SessionRepository) Rotate(ctx context.Context, currentID string, next *domain.Session, retryWindow time.Duration) (*domain.Session, error) {
	active := next
	err := r.withUserLock(ctx, next.UserID, func(tx pgx.Tx) error {
		if err := r.sessionUserCurrent(ctx, tx, next); err != nil {
			return err
		}
		// Waiting for the user lock must not consume the new retry window.
		const revoke = `UPDATE sessions SET revoked_at = clock_timestamp(), replaced_by = $3::uuid
			WHERE id = $1::uuid AND user_id = $2::uuid AND credential_version=$4
			AND revoked_at IS NULL AND expires_at > clock_timestamp()
			RETURNING family_id`
		var familyID string
		err := tx.QueryRow(ctx, revoke, currentID, next.UserID, next.ID, next.CredentialVersion).Scan(&familyID)
		if errors.Is(err, pgx.ErrNoRows) {
			active, err = retriedRotation(ctx, tx, currentID, next.UserID, retryWindow, next.CredentialVersion)
			return err
		}
		if err != nil {
			return fmt.Errorf("failed to revoke session: %w", err)
		}

		const insert = `INSERT INTO sessions (id, user_id, family_id, expires_at,credential_version)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4,$5)`
		if _, err := tx.Exec(ctx, insert, next.ID, next.UserID, familyID, next.ExpiresAt, next.CredentialVersion); err != nil {
			return fmt.Errorf("failed to insert session: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return active, nil
}

// RevokeFamily revokes the session sessionID of userID together with every
// session that descends from the same login, so that logging out with a
// token that was already rotated still ends the login. Revoking an unknown or
// already revoked session is a no-op.
func (r *SessionRepository) RevokeFamily(ctx context.Context, userID, sessionID string) error {
	return r.withUserLock(ctx, userID, func(tx pgx.Tx) error {
		const query = `UPDATE sessions SET revoked_at = now()
			WHERE family_id = (SELECT family_id FROM sessions WHERE id = $2::uuid AND user_id = $1::uuid)
			AND revoked_at IS NULL`

		if _, err := tx.Exec(ctx, query, userID, sessionID); err != nil {
			return fmt.Errorf("failed to revoke session family: %w", err)
		}
		return nil
	})
}

// RevokeAllForUser revokes every active session of the user and returns how
// many sessions were revoked.
func (r *SessionRepository) RevokeAllForUser(ctx context.Context, userID string) (int64, error) {
	var revoked int64
	err := r.withUserLock(ctx, userID, func(tx pgx.Tx) error {
		const query = `UPDATE sessions SET revoked_at = now()
			WHERE user_id = $1::uuid AND revoked_at IS NULL`

		tag, err := tx.Exec(ctx, query, userID)
		if err != nil {
			return fmt.Errorf("failed to revoke user sessions: %w", err)
		}
		revoked = tag.RowsAffected()
		return nil
	})
	return revoked, err
}

// withUserLock runs fn in a transaction holding a lock on the sessions of
// userID. Row locks alone are not enough: a revoking statement started while
// a rotation is in flight cannot see the session the rotation inserts, so the
// new session would survive. Serializing every revoking transaction of a user
// guarantees each one sees the outcome of the previous one. The lock key is
// derived from the canonical form of the uuid, so every spelling of userID
// takes the same lock.
func (r *SessionRepository) withUserLock(ctx context.Context, userID string, fn func(tx pgx.Tx) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const lock = `SELECT pg_advisory_xact_lock(hashtextextended('auth.sessions:' || ($1::uuid)::text, 0))`
	if _, err := tx.Exec(ctx, lock, userID); err != nil {
		return fmt.Errorf("failed to lock user sessions: %w", err)
	}

	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}
	return nil
}

// retriedRotation returns the session that the inactive session id of userID
// was rotated into less than retryWindow ago, if that session is still active.
// Otherwise it explains why id could not be rotated.
func retriedRotation(ctx context.Context, tx pgx.Tx, id, userID string, retryWindow time.Duration, version int64) (*domain.Session, error) {
	// A rotated session keeps the time of its rotation in revoked_at: later
	// revocations only touch sessions that are still active. A successor
	// that is not revoked has not been rotated either.
	// now() is fixed at transaction start, before a potentially long lock wait;
	// evaluate both deadlines against the wall clock after taking the lock.
	const query = `SELECT current.revoked_at IS NOT NULL, current.replaced_by IS NOT NULL, current.credential_version,
			successor.id::text, successor.expires_at
		FROM sessions current
		LEFT JOIN sessions successor ON successor.id = current.replaced_by
			AND successor.user_id = current.user_id AND successor.credential_version=$4
			AND current.revoked_at > clock_timestamp() - make_interval(secs => $3)
			AND successor.revoked_at IS NULL AND successor.expires_at > clock_timestamp()
		WHERE current.id = $1::uuid AND current.user_id = $2::uuid`
	var (
		revoked, rotated bool
		storedVersion    int64
		successorID      *string
		successorExpiry  *time.Time
	)
	err := tx.QueryRow(ctx, query, id, userID, retryWindow.Seconds(), version).
		Scan(&revoked, &rotated, &storedVersion, &successorID, &successorExpiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load session: %w", err)
	}
	if storedVersion != version {
		return nil, ErrSessionRevoked
	}
	switch {
	case successorID != nil:
		return &domain.Session{ID: *successorID, UserID: userID, ExpiresAt: *successorExpiry, CredentialVersion: version}, nil
	case rotated:
		return nil, ErrSessionReused
	case revoked:
		return nil, ErrSessionRevoked
	default:
		return nil, ErrNotFound // exists, not revoked, therefore expired
	}
}
