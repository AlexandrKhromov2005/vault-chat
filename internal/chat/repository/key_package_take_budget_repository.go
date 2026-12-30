package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

const (
	// MaxKeyPackageTakeAttemptsPerActor bounds successful take reservations of
	// one authenticated actor in a rolling 24-hour window.
	MaxKeyPackageTakeAttemptsPerActor = 32
	// MaxKeyPackageTakeAttemptsPerActorPeer bounds successful take reservations
	// for one actor-peer user pair in a rolling 24-hour window across devices,
	// trust versions and rooms.
	MaxKeyPackageTakeAttemptsPerActorPeer = 4
)

// ErrKeyPackageTakeBudget is returned when the actor or actor-peer rolling
// 24-hour reservation budget is exhausted.
var ErrKeyPackageTakeBudget = domain.ErrKeyPackageTakeBudget

// ReserveKeyPackageTake durably admits one future MLS KeyPackage take attempt
// by actorID for peerID. A successful reservation is committed before any Auth
// take can happen and counts even if that take fails or its response is lost;
// retries consume a new reservation. The transaction serializes all attempts
// of an actor across replicas with a namespaced advisory lock, reads the
// database clock once under that lock, prunes expired reservations for the
// actor, enforces both rolling 24-hour limits and stores only canonical user
// IDs and the reservation time.
func (r *RoomRepository) ReserveKeyPackageTake(ctx context.Context, actorID, peerID string) error {
	actor, err := validator.CanonicalID(actorID)
	if err != nil {
		return fmt.Errorf("reserve key package take actor: %w", err)
	}
	peer, err := validator.CanonicalID(peerID)
	if err != nil {
		return fmt.Errorf("reserve key package take peer: %w", err)
	}
	if actor == peer {
		return fmt.Errorf("reserve key package take: actor and peer must differ: %w", validator.ErrInvalidID)
	}

	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin key package take reservation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockKeyPackageTakeActor(ctx, tx, actor); err != nil {
		return err
	}
	if err := reserveKeyPackageTakeLocked(ctx, tx, actor, peer); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit key package take reservation: %w", err)
	}
	return nil
}

// Both legacy reservations and proof-bound direct room reservations use this
// exact namespace and lock ordering, so neither path bypasses the common cap.
func lockKeyPackageTakeActor(ctx context.Context, tx pgx.Tx, actor string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('chat.key_package_take:' || ($1::uuid)::text, 0))`, actor); err != nil {
		return fmt.Errorf("lock key package take actor: %w", err)
	}
	return nil
}

// reserveKeyPackageTakeLocked writes one budget row; its caller holds the actor
// lock, validated both IDs and commits before contacting Auth. No refund path.
func reserveKeyPackageTakeLocked(ctx context.Context, tx pgx.Tx, actor, peer string) error {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return fmt.Errorf("load key package take clock: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM key_package_take_reservations
WHERE actor_id=$1::uuid AND reserved_at < $2::timestamptz - interval '24 hours'`, actor, now); err != nil {
		return fmt.Errorf("prune key package take reservations: %w", err)
	}

	var recent int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (
	SELECT 1 FROM key_package_take_reservations
	WHERE actor_id=$1::uuid AND reserved_at >= $2::timestamptz - interval '24 hours'
	LIMIT $3
) recent`, actor, now, MaxKeyPackageTakeAttemptsPerActor).Scan(&recent); err != nil {
		return fmt.Errorf("count actor key package take reservations: %w", err)
	}
	if recent >= MaxKeyPackageTakeAttemptsPerActor {
		return ErrKeyPackageTakeBudget
	}

	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (
	SELECT 1 FROM key_package_take_reservations
	WHERE actor_id=$1::uuid AND peer_id=$2::uuid
	  AND reserved_at >= $3::timestamptz - interval '24 hours'
	LIMIT $4
) recent`, actor, peer, now, MaxKeyPackageTakeAttemptsPerActorPeer).Scan(&recent); err != nil {
		return fmt.Errorf("count peer key package take reservations: %w", err)
	}
	if recent >= MaxKeyPackageTakeAttemptsPerActorPeer {
		return ErrKeyPackageTakeBudget
	}

	if _, err := tx.Exec(ctx, `INSERT INTO key_package_take_reservations (actor_id, peer_id, reserved_at)
VALUES ($1::uuid, $2::uuid, $3::timestamptz)`, actor, peer, now); err != nil {
		return fmt.Errorf("store key package take reservation: %w", err)
	}
	return nil
}
