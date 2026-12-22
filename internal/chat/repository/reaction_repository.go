package repository

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// SetReaction puts or removes the actor's reaction on a message of the room
// (ADR 0015). A change bumps the message's reaction version and is announced
// to the room members at its commit; a repeat changes and announces nothing.
func (r *RoomRepository) SetReaction(ctx context.Context, roomID, actorID, messageID string, reaction domain.Reaction, reacted bool) (*domain.MessageReactions, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin reaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Every write of a room locks it FOR UPDATE, so reactions queue with sends,
	// edits and membership changes, and the recipients read below are exactly
	// the members at the commit. A shared lock would let a stream of reactions
	// overtake a waiting send without bound: a new shared holder does not queue
	// behind a waiting exclusive one.
	var mode domain.EncryptionMode
	err = tx.QueryRow(ctx, `SELECT encryption_mode FROM rooms WHERE id=$1::uuid FOR UPDATE`, roomID).Scan(&mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lock reaction room: %w", err)
	}
	// A separate statement takes a fresh snapshot after the lock wait, as in
	// lockMemberRoom, so a membership change committed meanwhile is seen.
	var member bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid)`,
		roomID, actorID).Scan(&member); err != nil {
		return nil, fmt.Errorf("authorize reaction: %w", err)
	}
	if !member {
		return nil, domain.ErrNotFound
	}
	// The room lock already orders the reaction after a deletion in progress,
	// which erases reactions (ADR 0016), so the reaction reads the tombstone.
	// SHARE on the message keeps that true for a writer that locks only it.
	var deleted bool
	err = tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM messages WHERE id=$1::uuid AND room_id=$2::uuid FOR SHARE`,
		messageID, roomID).Scan(&deleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lock reaction message: %w", err)
	}
	if mode != domain.Plain {
		return nil, domain.ErrEncryptedReactionsUnsupported
	}
	if deleted {
		return nil, domain.ErrMessageDeleted
	}
	// The state row lock serializes the changes of one message; the bump is
	// rolled back with a repeat.
	var version int64
	if err := tx.QueryRow(ctx, `INSERT INTO message_reaction_state (message_id, version) VALUES ($1::uuid, 1)
 ON CONFLICT (message_id) DO UPDATE SET version=message_reaction_state.version+1 RETURNING version`, messageID).Scan(&version); err != nil {
		return nil, fmt.Errorf("advance reaction version: %w", err)
	}
	var tag pgconn.CommandTag
	if reacted {
		tag, err = tx.Exec(ctx, `INSERT INTO message_reactions (message_id, user_id, reaction) VALUES ($1::uuid, $2::uuid, $3)
 ON CONFLICT DO NOTHING`, messageID, actorID, string(reaction))
	} else {
		tag, err = tx.Exec(ctx, `DELETE FROM message_reactions WHERE message_id=$1::uuid AND user_id=$2::uuid AND reaction=$3`,
			messageID, actorID, string(reaction))
	}
	if err != nil {
		return nil, fmt.Errorf("store reaction: %w", err)
	}
	changed := tag.RowsAffected() == 1
	if !changed {
		version--
	}
	counts, err := reactionCounts(ctx, tx, messageID, actorID)
	if err != nil {
		return nil, err
	}
	result := &domain.MessageReactions{MessageID: messageID, Counts: counts, Version: version}
	if !changed {
		return result, nil
	}
	var events []domain.Event
	if r.notifier != nil {
		users, err := members(ctx, tx, roomID)
		if err != nil {
			return nil, err
		}
		shared := make([]domain.ReactionCount, len(counts))
		for i, count := range counts {
			shared[i] = domain.ReactionCount{Reaction: count.Reaction, Count: count.Count}
		}
		events = []domain.Event{{Kind: domain.ReactionUpdated, RoomID: roomID, UserID: actorID, Recipients: users,
			Reaction: &domain.ReactionChange{Reaction: reaction, Reacted: reacted,
				MessageReactions: domain.MessageReactions{MessageID: messageID, Counts: shared, Version: version}}}}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit reaction: %w", err)
	}
	r.notify(ctx, events...)
	return result, nil
}

// MessageReactions reads the reaction aggregates of the given messages of a
// room for the actor; messages without reaction state are absent. Callers pass
// messages of a page the actor was already authorized to read.
func (r *RoomRepository) MessageReactions(ctx context.Context, roomID, actorID string, messageIDs []string) (map[string]*domain.MessageReactions, error) {
	rows, err := r.pool.Query(ctx, `SELECT s.message_id::text, s.version, x.reaction, count(x.user_id), coalesce(bool_or(x.user_id=$3::uuid), false)
 FROM message_reaction_state s
 JOIN messages m ON m.id=s.message_id AND m.room_id=$1::uuid
 LEFT JOIN message_reactions x ON x.message_id=s.message_id
 WHERE s.message_id=ANY($2::uuid[])
 GROUP BY s.message_id, s.version, x.reaction`, roomID, messageIDs, actorID)
	if err != nil {
		return nil, fmt.Errorf("query reactions: %w", err)
	}
	defer rows.Close()
	aggregates := map[string]*domain.MessageReactions{}
	for rows.Next() {
		var id string
		var version, count int64
		var reaction *string
		var me bool
		if err := rows.Scan(&id, &version, &reaction, &count, &me); err != nil {
			return nil, fmt.Errorf("scan reactions: %w", err)
		}
		aggregate := aggregates[id]
		if aggregate == nil {
			aggregate = &domain.MessageReactions{MessageID: id, Version: version}
			aggregates[id] = aggregate
		}
		// A message whose reactions were all removed keeps its version.
		if reaction != nil {
			aggregate.Counts = append(aggregate.Counts, domain.ReactionCount{Reaction: domain.Reaction(*reaction), Count: count, Me: me})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read reactions: %w", err)
	}
	for _, aggregate := range aggregates {
		sortReactions(aggregate.Counts)
	}
	return aggregates, nil
}

// reactionCounts aggregates one message's reactions as seen by tx.
func reactionCounts(ctx context.Context, tx pgx.Tx, messageID, actorID string) ([]domain.ReactionCount, error) {
	rows, err := tx.Query(ctx, `SELECT reaction, count(*), bool_or(user_id=$2::uuid) FROM message_reactions
 WHERE message_id=$1::uuid GROUP BY reaction`, messageID, actorID)
	if err != nil {
		return nil, fmt.Errorf("query reaction counts: %w", err)
	}
	counts, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.ReactionCount, error) {
		var count domain.ReactionCount
		err := row.Scan(&count.Reaction, &count.Count, &count.Me)
		return count, err
	})
	if err != nil {
		return nil, fmt.Errorf("read reaction counts: %w", err)
	}
	sortReactions(counts)
	return counts, nil
}

// sortReactions puts counts in the display order of the reaction set.
func sortReactions(counts []domain.ReactionCount) {
	slices.SortFunc(counts, func(a, b domain.ReactionCount) int {
		return slices.Index(domain.Reactions, a.Reaction) - slices.Index(domain.Reactions, b.Reaction)
	})
}
