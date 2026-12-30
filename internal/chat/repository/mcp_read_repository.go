package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// ListGrantedRooms reads only the finite Auth grant intersected with both
// current memberships and plain-room mode. Membership and projection share
// one PostgreSQL statement snapshot, including the empty result case.
// Unlike ordinary ListForMember it never enumerates the rest of an agent's
// account, and there is no cursor, generic user token, or E2EE fallback.
func (r *RoomRepository) ListGrantedRooms(ctx context.Context, grant domain.MCPRoomGrant) ([]domain.MCPGrantedRoom, error) {
	if !grant.Valid(time.Now()) {
		return nil, domain.ErrForbidden
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	const query = `SELECT rooms.id::text,rooms.kind,rooms.encryption_mode,COALESCE(rooms.name,''),
COALESCE(rooms.direct_user_low::text,''),COALESCE(rooms.direct_user_high::text,''),messages.created_at
FROM rooms
JOIN room_members AS agent_member ON agent_member.room_id=rooms.id AND agent_member.user_id=$2::uuid
LEFT JOIN messages ON messages.room_id=rooms.id AND messages.sequence=rooms.message_sequence
WHERE rooms.id=ANY($3::uuid[]) AND rooms.encryption_mode='plain'
AND EXISTS (SELECT 1 FROM room_members AS owner_member WHERE owner_member.room_id=rooms.id AND owner_member.user_id=$1::uuid)
AND (rooms.kind='channel' OR (rooms.kind='direct' AND rooms.direct_user_low=LEAST($1::uuid,$2::uuid)
AND rooms.direct_user_high=GREATEST($1::uuid,$2::uuid)))
ORDER BY GREATEST(messages.created_at,agent_member.joined_at) DESC,rooms.id DESC LIMIT 32`
	rows, err := r.pool.Query(ctx, query, grant.OwnerID, grant.AgentID, grant.RoomIDs)
	if err != nil {
		return nil, fmt.Errorf("query granted rooms: %w", err)
	}
	defer rows.Close()
	rooms := make([]domain.MCPGrantedRoom, 0, len(grant.RoomIDs))
	for rows.Next() {
		var room domain.MCPGrantedRoom
		var low, high string
		if err := rows.Scan(&room.ID, &room.Kind, &room.EncryptionMode, &room.Name, &low, &high, &room.LastMessageAt); err != nil {
			return nil, fmt.Errorf("scan granted room: %w", err)
		}
		if room.Kind == domain.Direct {
			room.ParticipantIDs = []string{low, high}
		}
		rooms = append(rooms, room)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read granted rooms: %w", err)
	}
	if ctx.Err() != nil || !grant.ExpiresAt.After(time.Now()) {
		return nil, domain.ErrForbidden
	}
	return rooms, nil
}
