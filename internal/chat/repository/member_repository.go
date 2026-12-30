package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// ListMembers returns members ordered by user ID after an exclusive user ID.
// Membership and the page use one snapshot, so an empty page is still authorized.
func (r *RoomRepository) ListMembers(ctx context.Context, roomID, actorID, after string, limit int) ([]*domain.Member, error) {
	var cursor any
	if after != "" {
		cursor = after
	}
	rows, err := r.pool.Query(ctx, `SELECT m.user_id::text, m.joined_at,
  CASE WHEN r.owner_id = m.user_id THEN 'owner'
       WHEN r.kind = 'channel' AND r.encryption_mode = 'plain' THEN m.role
       WHEN m.user_id IS NOT NULL THEN 'member' ELSE NULL END FROM rooms r
  LEFT JOIN LATERAL (SELECT user_id, joined_at, role FROM room_members WHERE room_id=r.id
 AND ($3::uuid IS NULL OR user_id>$3::uuid) ORDER BY user_id LIMIT $4) m ON true
 WHERE r.id=$1::uuid AND EXISTS (SELECT 1 FROM room_members WHERE room_id=r.id AND user_id=$2::uuid)
 ORDER BY m.user_id`, roomID, actorID, cursor, limit)
	if err != nil {
		return nil, fmt.Errorf("query members: %w", err)
	}
	defer rows.Close()
	members := make([]*domain.Member, 0)
	authorized := false
	for rows.Next() {
		authorized = true
		// The left join has one null row for an authorized empty page.
		var userID *string
		var joined *time.Time
		var role *string
		if err := rows.Scan(&userID, &joined, &role); err != nil {
			return nil, fmt.Errorf("scan member: %w", err)
		}
		if userID != nil {
			if role == nil || joined == nil {
				return nil, errors.New("chat: invalid member roster row")
			}
			members = append(members, &domain.Member{UserID: *userID, JoinedAt: *joined, Role: domain.RoomRole(*role)})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read members: %w", err)
	}
	if !authorized {
		return nil, domain.ErrNotFound
	}
	return members, nil
}

// SetChannelMemberRole grants or revokes moderator in a plain channel under
// the room lock. Only the owner may change roles and ownership is rejected.
func (r *RoomRepository) SetChannelMemberRole(ctx context.Context, roomID, actorID, targetID string, role domain.RoomRole) (bool, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("begin member role change: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	room, err := lockMemberRoom(ctx, tx, roomID, actorID)
	if err != nil {
		return false, err
	}
	if err := requirePlainChannelOwner(room, actorID); err != nil {
		return false, err
	}
	if role != domain.RoleMember && role != domain.RoleModerator {
		return false, domain.ErrInvalidMemberRole
	}
	if sameID(room.OwnerID, targetID) {
		return false, domain.ErrOwnerMembership
	}
	var current string
	if err := tx.QueryRow(ctx, `SELECT role FROM room_members
  WHERE room_id=$1::uuid AND user_id=$2::uuid`, roomID, targetID).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, domain.ErrNotFound
		}
		return false, fmt.Errorf("read member role: %w", err)
	}
	changed := current != string(role)
	if changed {
		if _, err := tx.Exec(ctx, `UPDATE room_members SET role=$3
  WHERE room_id=$1::uuid AND user_id=$2::uuid`, roomID, targetID, string(role)); err != nil {
			return false, fmt.Errorf("update member role: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit member role change: %w", err)
	}
	return changed, nil
}

// RemoveChannelMember lets the owner remove another member under the room lock.
// Removing a nonmember succeeds, so a retried removal is idempotent.
func (r *RoomRepository) RemoveChannelMember(ctx context.Context, roomID, actorID, userID string) error {
	return r.changeMembership(ctx, roomID, actorID, userID, domain.MemberRemoved, func(room *domain.Room) error {
		if err := requireOwner(room, actorID); err != nil {
			return err
		}
		if sameID(room.OwnerID, userID) {
			return domain.ErrOwnerMembership
		}
		return nil
	})
}

// LeaveRoom removes the actor from a channel under the room lock. Dialogs cannot
// be left and the owner stays until ownership can be transferred.
func (r *RoomRepository) LeaveRoom(ctx context.Context, roomID, actorID string) error {
	return r.changeMembership(ctx, roomID, actorID, actorID, domain.MemberLeft, func(room *domain.Room) error {
		if room.Kind != domain.Channel {
			return domain.ErrForbidden
		}
		if sameID(room.OwnerID, actorID) {
			return domain.ErrOwnerMembership
		}
		return nil
	})
}

// changeMembership deletes a membership after authorize accepts the locked room
// and announces an effective deletion as kind.
func (r *RoomRepository) changeMembership(ctx context.Context, roomID, actorID, userID string, kind domain.EventKind, authorize func(*domain.Room) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin membership change: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	room, err := lockMemberRoom(ctx, tx, roomID, actorID)
	if err != nil {
		return err
	}
	if err := authorize(room); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, roomID, userID)
	if err != nil {
		return fmt.Errorf("delete membership: %w", err)
	}
	var events []domain.Event
	if tag.RowsAffected() > 0 {
		events, err = r.membershipEvent(ctx, tx, kind, room.ID, userID)
		if err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit membership change: %w", err)
	}
	r.notify(ctx, events...)
	return nil
}
