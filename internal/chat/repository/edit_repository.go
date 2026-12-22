package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

// EditMessage replaces the text of the actor's own message of the room from
// revision (ADR 0016). Text equal to the current text changes and announces
// nothing whatever the revision, so a retry of an applied edit succeeds.
func (r *RoomRepository) EditMessage(ctx context.Context, roomID, actorID, messageID, text string, revision int64) (*domain.Message, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin edit: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	room, message, open, err := lockMessage(ctx, tx, roomID, actorID, messageID)
	if err != nil {
		return nil, err
	}
	switch {
	case !sameID(message.SenderID, actorID):
		return nil, domain.ErrForbidden
	case message.Deleted():
		return nil, domain.ErrMessageDeleted
	case message.Text == text:
		return message, nil
	case message.Revision != revision:
		return nil, domain.ErrRevisionConflict
	case !open:
		return nil, domain.ErrEditWindowClosed
	case text == "" && len(message.AttachmentIDs) == 0,
		// Reserved for E2EE rooms; the encryption trigger would refuse it.
		text == domain.EncryptedMessagePlaceholder:
		return nil, validator.ErrInvalidText
	}
	edited, err := scanMessage(tx.QueryRow(ctx, `UPDATE messages SET text=$2, revision=revision+1, edited_at=clock_timestamp()
 WHERE id=$1::uuid RETURNING `+messageColumns, message.ID, text))
	if err != nil {
		return nil, fmt.Errorf("store edit: %w", err)
	}
	return edited, r.commitUpdate(ctx, tx, room.ID, actorID, edited)
}

// DeleteMessage leaves a tombstone of a message of the room (ADR 0016): the
// sender may delete it, and in a channel its owner too. The text, attachment
// references and reactions go; a repeat returns the tombstone and announces
// nothing.
func (r *RoomRepository) DeleteMessage(ctx context.Context, roomID, actorID, messageID string) (*domain.Message, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin delete: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	room, message, _, err := lockMessage(ctx, tx, roomID, actorID, messageID)
	if err != nil {
		return nil, err
	}
	owner := room.Kind == domain.Channel && sameID(room.OwnerID, actorID)
	if !sameID(message.SenderID, actorID) && !owner {
		return nil, domain.ErrForbidden
	}
	if message.Deleted() {
		return message, nil
	}
	// Reactions wait for the message lock held here (SetReaction takes it FOR
	// SHARE), so none lands between the erase and the commit. The bumped
	// version makes a client reading the empty aggregate replace its own.
	erased, err := tx.Exec(ctx, `DELETE FROM message_reactions WHERE message_id=$1::uuid`, message.ID)
	if err != nil {
		return nil, fmt.Errorf("erase reactions: %w", err)
	}
	if erased.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, `UPDATE message_reaction_state SET version=version+1 WHERE message_id=$1::uuid`, message.ID); err != nil {
			return nil, fmt.Errorf("advance reaction version: %w", err)
		}
	}
	deleted, err := scanMessage(tx.QueryRow(ctx, `UPDATE messages SET text='', attachment_ids='{}', revision=revision+1,
 deleted_at=clock_timestamp(), deleted_by=$2::uuid WHERE id=$1::uuid RETURNING `+messageColumns, message.ID, actorID))
	if err != nil {
		return nil, fmt.Errorf("store deletion: %w", err)
	}
	return deleted, r.commitUpdate(ctx, tx, room.ID, actorID, deleted)
}

// lockMessage authorizes a change of a message and locks it FOR UPDATE. The
// room is locked FOR UPDATE first, like every write of a room, which queues the
// change with sends, reactions and membership changes in arrival order, so
// membership is read after them and the recipients at the commit are exactly
// the members. Absent rooms,
// nonmembers and messages of another room are not found; encrypted rooms are
// refused once membership is known. open reports whether the edit window of
// the message is open by the database clock.
func lockMessage(ctx context.Context, tx pgx.Tx, roomID, actorID, messageID string) (room *domain.Room, message *domain.Message, open bool, err error) {
	room, err = scanRoom(tx.QueryRow(ctx, `SELECT `+roomColumns+` FROM rooms WHERE id=$1::uuid FOR UPDATE`, roomID))
	if err != nil {
		return nil, nil, false, fmt.Errorf("lock message room: %w", err)
	}
	// A separate statement takes a fresh snapshot after the lock wait.
	var member bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid)`,
		roomID, actorID).Scan(&member); err != nil {
		return nil, nil, false, fmt.Errorf("authorize message change: %w", err)
	}
	if !member {
		return nil, nil, false, domain.ErrNotFound
	}
	message, err = scanMessage(tx.QueryRow(ctx, `SELECT `+messageColumns+`, clock_timestamp()-created_at <= $3::bigint*interval '1 second'
 FROM messages WHERE id=$1::uuid AND room_id=$2::uuid FOR UPDATE`, messageID, roomID, int64(domain.EditWindow.Seconds())), &open)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, false, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("lock message: %w", err)
	}
	if room.EncryptionMode != domain.Plain {
		return nil, nil, false, domain.ErrEncryptedEditsUnsupported
	}
	return room, message, open, nil
}

// commitUpdate commits a change of a message and announces it to the members
// at the commit. Reactions are not part of the announced message.
func (r *RoomRepository) commitUpdate(ctx context.Context, tx pgx.Tx, roomID, actorID string, message *domain.Message) error {
	var events []domain.Event
	if r.notifier != nil {
		users, err := members(ctx, tx, roomID)
		if err != nil {
			return err
		}
		// A copy, so reactions the caller attaches to its answer stay out.
		announced := *message
		events = []domain.Event{{Kind: domain.MessageUpdated, RoomID: roomID, UserID: actorID, Message: &announced, Recipients: users}}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit message change: %w", err)
	}
	r.notify(ctx, events...)
	return nil
}
