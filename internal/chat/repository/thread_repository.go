package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// lockThreadRoot locks the root of a new reply FOR UPDATE and requires it to
// be a top-level, undeleted message of the room (ADR 0017). The caller holds
// the room FOR UPDATE, so no edit, deletion or reaction of the root (they
// take the room FOR KEY SHARE) runs between this check and the commit; a
// separate statement sees a deletion committed while the reply waited.
func lockThreadRoot(ctx context.Context, tx pgx.Tx, roomID, rootID string) error {
	var parent *string
	var deleted bool
	err := tx.QueryRow(ctx, `SELECT thread_root_id::text, deleted_at IS NOT NULL FROM messages
 WHERE id=$1::uuid AND room_id=$2::uuid FOR UPDATE`, rootID, roomID).Scan(&parent, &deleted)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return domain.ErrNotFound
	case err != nil:
		return fmt.Errorf("lock thread root: %w", err)
	case parent != nil:
		return domain.ErrThreadRootIsReply
	case deleted:
		return domain.ErrThreadRootDeleted
	}
	return nil
}

// countReply counts a stored reply into its root. Replies of a room are
// serialized by the room lock, so the root's latest reply is this one.
func countReply(ctx context.Context, tx pgx.Tx, reply *domain.Message) error {
	tag, err := tx.Exec(ctx, `UPDATE messages SET reply_count=reply_count+1, last_reply_sequence=$3, last_reply_at=$4
 WHERE id=$1::uuid AND room_id=$2::uuid`, reply.ThreadRootID, reply.RoomID, reply.Sequence, reply.CreatedAt)
	if err != nil {
		return fmt.Errorf("count reply: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("count reply: root %s not updated", reply.ThreadRootID)
	}
	return nil
}

// sameRoot compares the thread places of two messages; empty is the main flow.
func sameRoot(first, second string) bool {
	if first == "" || second == "" {
		return first == second
	}
	return sameID(first, second)
}

// ListReplies returns the root of a thread and its replies newest first, with
// an exclusive room sequence cursor (ADR 0017).
func (r *RoomRepository) ListReplies(ctx context.Context, roomID, actorID, rootID string, before int64, limit int) (*domain.Message, []*domain.Message, error) {
	return r.threadReplies(ctx, `($3::bigint=0 OR sequence<$3) ORDER BY sequence DESC`, roomID, actorID, rootID, before, limit)
}

// ListRepliesAfter returns the root of a thread and its replies with a room
// sequence above after, oldest first.
func (r *RoomRepository) ListRepliesAfter(ctx context.Context, roomID, actorID, rootID string, after int64, limit int) (*domain.Message, []*domain.Message, error) {
	return r.threadReplies(ctx, `sequence>$3 ORDER BY sequence`, roomID, actorID, rootID, after, limit)
}

// threadReplies reads membership, the room mode, the root and one page
// selected and ordered by page, a constant SQL fragment over $3, in one
// read-only snapshot. Absent rooms, nonmembers, absent roots and roots of
// another room are not found; encrypted rooms are refused once membership is
// known. A deleted root is answered as its tombstone.
func (r *RoomRepository) threadReplies(ctx context.Context, page, roomID, actorID, rootID string, position int64, limit int) (*domain.Message, []*domain.Message, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, nil, fmt.Errorf("begin thread read: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var mode domain.EncryptionMode
	err = tx.QueryRow(ctx, `SELECT r.encryption_mode FROM rooms r
 JOIN room_members rm ON rm.room_id=r.id AND rm.user_id=$2::uuid
 WHERE r.id=$1::uuid`, roomID, actorID).Scan(&mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("authorize thread read: %w", err)
	}
	if mode != domain.Plain {
		return nil, nil, domain.ErrEncryptedThreadsUnsupported
	}
	root, err := scanMessage(tx.QueryRow(ctx, `SELECT `+messageColumns+` FROM messages WHERE id=$1::uuid AND room_id=$2::uuid`, rootID, roomID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read thread root: %w", err)
	}
	if root.ThreadRootID != "" {
		return nil, nil, domain.ErrThreadRootIsReply
	}
	rows, err := tx.Query(ctx, `SELECT `+messageColumns+` FROM messages
 WHERE room_id=$1::uuid AND thread_root_id=$2::uuid AND `+page+` LIMIT $4`, roomID, rootID, position, limit)
	if err != nil {
		return nil, nil, fmt.Errorf("query thread: %w", err)
	}
	defer rows.Close()
	replies := make([]*domain.Message, 0)
	for rows.Next() {
		reply, err := scanMessage(rows)
		if err != nil {
			return nil, nil, fmt.Errorf("scan thread: %w", err)
		}
		replies = append(replies, reply)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("read thread: %w", err)
	}
	return root, replies, nil
}
