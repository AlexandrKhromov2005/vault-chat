package integration

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

// TestChatMigrations_PreserveSeededPlainData rolls a clean test database back
// to schema 0003, seeds a plain channel, membership and attachment message, and
// applies 0004 through current. Existing rows must stay byte-for-byte in place
// as plain history: no encryption_mode change, E2EE copy or re-encryption.
func TestChatMigrations_PreserveSeededPlainData(t *testing.T) {
	pool := newChatPool(t)
	ctx := context.Background()

	for _, name := range []string{"0012_e2ee_direct_pair_fence", "0011_room_member_roles", "0010_key_package_take_reservations", "0009_message_threads", "0008_message_edits", "0007_message_reactions", "0006_message_search", "0005_encrypted_messages", "0004_room_encryption"} {
		down, err := migrations.ChatFS.ReadFile("chat/" + name + ".down.sql")
		require.NoError(t, err)
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, string(down))
		if err == nil {
			_, err = tx.Exec(ctx, "DELETE FROM schema_migrations WHERE version=$1", name+".up.sql")
		}
		if err == nil {
			err = tx.Commit(ctx)
		} else {
			_ = tx.Rollback(ctx)
		}
		require.NoError(t, err)
	}
	var applied []string
	rows, err := pool.Query(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	require.NoError(t, err)
	for rows.Next() {
		var version string
		require.NoError(t, rows.Scan(&version))
		applied = append(applied, version)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.Equal(t, []string{
		"0001_create_rooms.up.sql",
		"0002_create_messages.up.sql",
		"0003_attachments.up.sql",
	}, applied)

	const roomID = "33333333-3333-4333-8333-333333333333"
	const ownerID = "11111111-1111-4111-8111-111111111111"
	const memberID = "22222222-2222-4222-8222-222222222222"
	const messageID = "44444444-4444-4444-8444-444444444444"
	const clientID = "55555555-5555-4555-8555-555555555555"
	const attachmentA = "66666666-6666-4666-8666-666666666666"
	const attachmentB = "77777777-7777-4777-8777-777777777777"
	const messageText = "seeded plaintext before E2EE migrations"
	const sequence int64 = 7
	createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	joinedAt := createdAt.Add(-5 * time.Minute)

	_, err = pool.Exec(ctx, `INSERT INTO rooms
 (id, kind, name, owner_id, private, created_at, message_sequence)
 VALUES ($1::uuid, 'channel', 'seeded-plain', $2::uuid, true, $3, $4)`,
		roomID, ownerID, createdAt, sequence)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO room_members (room_id, user_id, joined_at)
 VALUES ($1::uuid, $2::uuid, $4), ($1::uuid, $3::uuid, $4)`,
		roomID, ownerID, memberID, joinedAt)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO messages
 (id, room_id, sender_id, client_id, text, sequence, created_at, attachment_ids)
 VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, ARRAY[$8::uuid, $9::uuid])`,
		messageID, roomID, ownerID, clientID, messageText, sequence, createdAt, attachmentA, attachmentB)
	require.NoError(t, err)

	require.NoError(t, migration.Apply(ctx, pool, migrations.ChatFS, "chat"))

	var gotRoomID, gotKind, gotMode, gotName, gotOwnerID string
	var gotPrivate bool
	var gotCreatedAt time.Time
	var gotMessageSequence int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT id::text, kind, encryption_mode, name, owner_id::text,
 private, created_at, message_sequence FROM rooms WHERE id=$1::uuid`, roomID).Scan(
		&gotRoomID, &gotKind, &gotMode, &gotName, &gotOwnerID, &gotPrivate, &gotCreatedAt, &gotMessageSequence))
	require.Equal(t, roomID, gotRoomID)
	require.Equal(t, "channel", gotKind)
	require.Equal(t, "plain", gotMode)
	require.Equal(t, "seeded-plain", gotName)
	require.Equal(t, ownerID, gotOwnerID)
	require.True(t, gotPrivate)
	require.True(t, createdAt.Equal(gotCreatedAt))
	require.Equal(t, sequence, gotMessageSequence)

	var memberCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM room_members
 WHERE room_id=$1::uuid AND joined_at=$2`, roomID, joinedAt).Scan(&memberCount))
	require.Equal(t, 2, memberCount)
	var ordinaryCount int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM room_members WHERE room_id=$1::uuid AND role='member'", roomID).Scan(&ordinaryCount))
	require.Equal(t, 2, ordinaryCount, "migration grants no moderator roles")

	var gotMessageID, gotMessageRoomID, gotSenderID, gotClientID, gotText string
	var gotSequence int64
	var gotMessageCreatedAt time.Time
	var gotAttachmentIDs []string
	var gotEncryptedEnvelope []byte
	require.NoError(t, pool.QueryRow(ctx, `SELECT id::text, room_id::text, sender_id::text, client_id::text,
 text, sequence, created_at, attachment_ids::text[], encrypted_envelope
 FROM messages WHERE id=$1::uuid`, messageID).Scan(
		&gotMessageID, &gotMessageRoomID, &gotSenderID, &gotClientID,
		&gotText, &gotSequence, &gotMessageCreatedAt, &gotAttachmentIDs, &gotEncryptedEnvelope))
	require.Equal(t, messageID, gotMessageID)
	require.Equal(t, roomID, gotMessageRoomID)
	require.Equal(t, ownerID, gotSenderID)
	require.Equal(t, clientID, gotClientID)
	require.Equal(t, messageText, gotText)
	require.Equal(t, sequence, gotSequence)
	require.True(t, createdAt.Equal(gotMessageCreatedAt))
	require.Equal(t, []string{attachmentA, attachmentB}, gotAttachmentIDs)
	require.Nil(t, gotEncryptedEnvelope, "plain history must not be re-encrypted")

	var rooms, messages, e2eeRooms, encryptedMessages int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM rooms").Scan(&rooms))
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM messages").Scan(&messages))
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM rooms WHERE encryption_mode <> 'plain'").Scan(&e2eeRooms))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM messages
 WHERE encrypted_envelope IS NOT NULL OR text=$1`, domain.EncryptedMessagePlaceholder).Scan(&encryptedMessages))
	require.Equal(t, 1, rooms, "migration must not create an E2EE room copy")
	require.Equal(t, 1, messages, "migration must not create an E2EE history copy")
	require.Zero(t, e2eeRooms)
	require.Zero(t, encryptedMessages)

	// The repository sees the same plain room and message, and a repeated
	// migration run leaves the stored row unchanged.
	repo := repository.NewRoomRepository(pool)
	storedRoom, err := repo.GetForMember(ctx, roomID, memberID)
	require.NoError(t, err)
	require.Equal(t, domain.Plain, storedRoom.EncryptionMode)
	page, err := repo.ListMessages(ctx, roomID, memberID, 0, 10)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, messageID, page[0].ID)
	require.Equal(t, messageText, page[0].Text)
	require.Equal(t, []string{attachmentA, attachmentB}, page[0].AttachmentIDs)
	require.Equal(t, sequence, page[0].Sequence)
	require.Nil(t, page[0].EncryptedEnvelope)
	require.Empty(t, page[0].ThreadRootID, "an existing message stays in the main flow")
	require.Zero(t, page[0].ReplyCount)
	require.NoError(t, migration.Apply(ctx, pool, migrations.ChatFS, "chat"))
	require.NoError(t, pool.QueryRow(ctx,
		"SELECT text, sequence, attachment_ids::text[], encrypted_envelope FROM messages WHERE id=$1::uuid",
		messageID).Scan(&gotText, &gotSequence, &gotAttachmentIDs, &gotEncryptedEnvelope))
	require.Equal(t, messageText, gotText)
	require.Equal(t, sequence, gotSequence)
	require.Equal(t, []string{attachmentA, attachmentB}, gotAttachmentIDs)
	require.Nil(t, gotEncryptedEnvelope)

	// An existing message can start a thread, and the reply continues the
	// room's numbering without changing the stored row's content.
	reply, err := repo.SendReply(ctx, roomID, memberID, "88888888-8888-4888-8888-888888888888", messageID, "reply to history", nil)
	require.NoError(t, err)
	require.Equal(t, sequence+1, reply.Sequence)
	page, err = repo.ListMessages(ctx, roomID, memberID, 0, 10)
	require.NoError(t, err)
	require.Len(t, page, 2)
	require.Equal(t, messageText, page[1].Text)
	require.Equal(t, int64(1), page[1].ReplyCount)
	require.Equal(t, reply.Sequence, page[1].LastReplySequence)

	// The existing 0004 down-migration data guard still refuses to discard
	// the E2EE mode boundary while an E2EE room exists.
	_, err = repo.GetOrCreateEncryptedDirect(ctx, ownerID, memberID)
	require.NoError(t, err)
	down, err := migrations.ChatFS.ReadFile("chat/0004_room_encryption.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	require.ErrorContains(t, err, "cannot remove encryption modes while E2EE rooms exist")
	var modes []string
	rows, err = pool.Query(ctx, "SELECT encryption_mode FROM rooms ORDER BY encryption_mode")
	require.NoError(t, err)
	for rows.Next() {
		var mode string
		require.NoError(t, rows.Scan(&mode))
		modes = append(modes, mode)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.Equal(t, []string{"e2ee_v1", "plain"}, modes)
}
