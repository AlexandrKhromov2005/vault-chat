package repository

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

// pairDirectRowQuerier is a pool or Chat's local reservation transaction.
type pairDirectRowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// getPairDirectForActor derives BOTH authoritative participants from the same
// Chat snapshot without any peer/owner/recipient request field. It checks both
// current membership rows and exact cardinality, not only actor membership.
// Share locks keep the observed room and pair rows stable during our Chat
// reservation transaction. This is not a distributed lock with Auth.
func getPairDirectForActor(ctx context.Context, q pairDirectRowQuerier, roomID, actorID string) (*domain.Room, error) {
	room, err := scanRoom(q.QueryRow(ctx, `SELECT `+roomColumns+` FROM rooms
JOIN room_members lo ON lo.room_id=rooms.id AND lo.user_id=rooms.direct_user_low
JOIN room_members hi ON hi.room_id=rooms.id AND hi.user_id=rooms.direct_user_high
WHERE rooms.id=$1::uuid AND rooms.kind='direct' AND rooms.private AND rooms.encryption_mode='e2ee_v1'
AND $2::uuid IN (rooms.direct_user_low,rooms.direct_user_high)
AND (SELECT count(*) FROM room_members WHERE room_id=rooms.id)=2 FOR SHARE OF rooms,lo,hi`, roomID, actorID))
	if err != nil {
		return nil, fmt.Errorf("get pair direct room: %w", err)
	}
	return room, nil
}

func validatePairDirectIDs(roomID, actorID string) error {
	for _, id := range []string{roomID, actorID} {
		canonical, err := validator.CanonicalID(id)
		if err != nil || canonical != id {
			return validator.ErrInvalidID
		}
	}
	return nil
}

// GetPairDirectForActor is a new narrow repository boundary only; no route
// uses it yet. The future handler supplies the verified actor identity.
func (r *RoomRepository) GetPairDirectForActor(ctx context.Context, roomID, actorID string) (*domain.Room, error) {
	if err := validatePairDirectIDs(roomID, actorID); err != nil {
		return nil, err
	}
	return getPairDirectForActor(ctx, r.pool, roomID, actorID)
}

// ReservePairTakeForActor combines direct-only authorization and a shared
// legacy/bound TAKE budget reservation in ONE Chat transaction. Never accepts
// an asserted peer ID. It commits before Auth is contacted; a reservation is
// never reused/refunded after a failed/uncertain Auth call. No cross-DB atomic
// membership claim: direct participants are immutable through current service
// APIs, and each later operation reauthorizes; privileged DB changes and a
// future membership-mutating workflow require a separate fencing design.
func (r *RoomRepository) ReservePairTakeForActor(ctx context.Context, roomID, actorID string) (*domain.Room, error) {
	if err := validatePairDirectIDs(roomID, actorID); err != nil {
		return nil, err
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("begin pair take reservation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockKeyPackageTakeActor(ctx, tx, actorID); err != nil {
		return nil, err
	}
	room, err := getPairDirectForActor(ctx, tx, roomID, actorID)
	if err != nil {
		return nil, err
	}
	// The SELECT derives both participants from the immutable direct columns.
	// Defense in depth: no reservation if the storage projection is malformed.
	if room == nil || room.ID != roomID || room.Kind != domain.Direct || room.EncryptionMode != domain.E2EEV1 || !room.Private || len(room.ParticipantIDs) != 2 || room.ParticipantIDs[0] == room.ParticipantIDs[1] {
		return nil, domain.ErrNotFound
	}
	peer := ""
	for _, p := range room.ParticipantIDs {
		canonical, e := validator.CanonicalID(p)
		if e != nil || canonical != p {
			return nil, domain.ErrNotFound
		}
		if p != actorID {
			peer = p
		}
	}
	if peer == "" || (room.ParticipantIDs[0] != actorID && room.ParticipantIDs[1] != actorID) {
		return nil, domain.ErrNotFound
	}
	if err = reserveKeyPackageTakeLocked(ctx, tx, actorID, peer); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit pair take reservation: %w", err)
	}
	return room, nil
}
