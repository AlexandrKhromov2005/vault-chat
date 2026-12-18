package integration

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

func TestChatEdits_RevisionsRepeatsAndEvents(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	ctx := context.Background()
	owner, author, gone := uuid.NewString(), uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "edits", true)
	require.NoError(t, err)
	for _, user := range []string{author, gone} {
		require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, user))
	}
	sent, err := repo.SendMessage(ctx, channel.ID, author, uuid.NewString(), "helo")
	require.NoError(t, err)
	require.Zero(t, sent.Revision)
	require.True(t, sent.EditedAt.IsZero())
	require.False(t, sent.Deleted())
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, owner, gone))
	notifier.take()

	edited, err := repo.EditMessage(ctx, channel.ID, author, sent.ID, "hello", 0)
	require.NoError(t, err)
	require.Equal(t, "hello", edited.Text)
	require.Equal(t, int64(1), edited.Revision)
	require.Equal(t, sent.Sequence, edited.Sequence)
	require.Equal(t, sent.ClientID, edited.ClientID)
	require.True(t, edited.CreatedAt.Equal(sent.CreatedAt))
	require.False(t, edited.EditedAt.Before(sent.CreatedAt))
	events := notifier.take()
	require.Len(t, events, 1)
	// Only current members hear of it, the actor included.
	requireEvent(t, events[0], domain.MessageUpdated, channel.ID, author, owner, author)
	require.Equal(t, edited, events[0].Message)

	// The same text changes nothing, from any revision: a lost answer's retry.
	for _, revision := range []int64{1, 0} {
		again, err := repo.EditMessage(ctx, channel.ID, author, sent.ID, "hello", revision)
		require.NoError(t, err)
		require.Equal(t, edited, again)
	}
	require.Empty(t, notifier.take())
	// Another text from a revision that is no longer current is a conflict.
	for _, revision := range []int64{0, 2, 9} {
		_, err = repo.EditMessage(ctx, channel.ID, author, sent.ID, "hello!", revision)
		require.ErrorIs(t, err, domain.ErrRevisionConflict, "revision %d", revision)
	}
	require.Empty(t, notifier.take())

	deleted, err := repo.DeleteMessage(ctx, channel.ID, author, sent.ID)
	require.NoError(t, err)
	require.True(t, deleted.Deleted())
	require.Empty(t, deleted.Text)
	require.Empty(t, deleted.AttachmentIDs)
	require.Equal(t, int64(2), deleted.Revision)
	require.Equal(t, sent.Sequence, deleted.Sequence)
	require.Equal(t, author, deleted.SenderID)
	events = notifier.take()
	require.Len(t, events, 1)
	requireEvent(t, events[0], domain.MessageUpdated, channel.ID, author, owner, author)
	require.Equal(t, deleted, events[0].Message)

	repeat, err := repo.DeleteMessage(ctx, channel.ID, author, sent.ID)
	require.NoError(t, err)
	require.Equal(t, deleted, repeat)
	for _, text := range []string{"hello", "again", ""} {
		_, err = repo.EditMessage(ctx, channel.ID, author, sent.ID, text, 2)
		require.ErrorIs(t, err, domain.ErrMessageDeleted, "%q", text)
	}
	require.Empty(t, notifier.take())
}

func TestChatEdits_AuthorizationAndEncryptedRooms(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	ctx := context.Background()
	owner, member, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "guarded", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, member))
	mine, err := repo.SendMessage(ctx, channel.ID, member, uuid.NewString(), "member's")
	require.NoError(t, err)
	owners, err := repo.SendMessage(ctx, channel.ID, owner, uuid.NewString(), "owner's")
	require.NoError(t, err)
	direct, err := repo.GetOrCreateDirect(ctx, owner, outsider)
	require.NoError(t, err)
	foreign, err := repo.SendMessage(ctx, direct.ID, outsider, uuid.NewString(), "elsewhere")
	require.NoError(t, err)

	for name, target := range map[string][3]string{
		"outsider":              {channel.ID, outsider, mine.ID},
		"absent room":           {uuid.NewString(), member, mine.ID},
		"absent message":        {channel.ID, member, uuid.NewString()},
		"message of other room": {channel.ID, owner, foreign.ID},
	} {
		_, err := repo.EditMessage(ctx, target[0], target[1], target[2], "x", 0)
		require.ErrorIs(t, err, domain.ErrNotFound, name)
		_, err = repo.DeleteMessage(ctx, target[0], target[1], target[2])
		require.ErrorIs(t, err, domain.ErrNotFound, name)
	}

	// Nobody edits another sender's message; the owner of a channel deletes it.
	_, err = repo.EditMessage(ctx, channel.ID, owner, mine.ID, "x", 0)
	require.ErrorIs(t, err, domain.ErrForbidden)
	_, err = repo.EditMessage(ctx, channel.ID, member, owners.ID, "x", 0)
	require.ErrorIs(t, err, domain.ErrForbidden)
	_, err = repo.DeleteMessage(ctx, channel.ID, member, owners.ID)
	require.ErrorIs(t, err, domain.ErrForbidden)
	removed, err := repo.DeleteMessage(ctx, channel.ID, owner, mine.ID)
	require.NoError(t, err)
	require.True(t, removed.Deleted())
	require.Equal(t, member, removed.SenderID, "the tombstone keeps its sender")
	// In a dialog nobody deletes the peer's message.
	_, err = repo.DeleteMessage(ctx, direct.ID, owner, foreign.ID)
	require.ErrorIs(t, err, domain.ErrForbidden)

	// A former member changes nothing, own messages included.
	kept, err := repo.SendMessage(ctx, channel.ID, member, uuid.NewString(), "before leaving")
	require.NoError(t, err)
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, owner, member))
	_, err = repo.EditMessage(ctx, channel.ID, member, kept.ID, "after", 0)
	require.ErrorIs(t, err, domain.ErrNotFound)
	_, err = repo.DeleteMessage(ctx, channel.ID, member, kept.ID)
	require.ErrorIs(t, err, domain.ErrNotFound)

	encrypted, err := repo.GetOrCreateEncryptedDirect(ctx, owner, member)
	require.NoError(t, err)
	sealed, err := repo.SendEncryptedMessage(ctx, encrypted.ID, owner, uuid.NewString(), []byte{1})
	require.NoError(t, err)
	_, err = repo.EditMessage(ctx, encrypted.ID, owner, sealed.ID, "x", 0)
	require.ErrorIs(t, err, domain.ErrEncryptedEditsUnsupported)
	_, err = repo.DeleteMessage(ctx, encrypted.ID, owner, sealed.ID)
	require.ErrorIs(t, err, domain.ErrEncryptedEditsUnsupported)
	_, err = repo.DeleteMessage(ctx, encrypted.ID, outsider, sealed.ID)
	require.ErrorIs(t, err, domain.ErrNotFound, "membership is checked before the room mode")
}

func TestChatEdits_WindowTextAndAttachments(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	old, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "old")
	require.NoError(t, err)
	recent, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "recent")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE messages SET created_at=now()-interval '48 hours 1 minute' WHERE id=$1`, old.ID)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE messages SET created_at=now()-interval '47 hours 59 minutes' WHERE id=$1`, recent.ID)
	require.NoError(t, err)

	_, err = repo.EditMessage(ctx, room.ID, a, old.ID, "late", 0)
	require.ErrorIs(t, err, domain.ErrEditWindowClosed)
	_, err = repo.EditMessage(ctx, room.ID, a, recent.ID, "in time", 0)
	require.NoError(t, err)
	gone, err := repo.DeleteMessage(ctx, room.ID, a, old.ID)
	require.NoError(t, err, "deletion has no window")
	require.True(t, gone.Deleted())

	// Without attachments the text must stay visible.
	_, err = repo.EditMessage(ctx, room.ID, a, recent.ID, "", 1)
	require.ErrorIs(t, err, validator.ErrInvalidText)

	files := []string{uuid.NewString(), uuid.NewString()}
	album, err := repo.SendMessageWithAttachments(ctx, room.ID, a, uuid.NewString(), "caption", files)
	require.NoError(t, err)
	bare, err := repo.EditMessage(ctx, room.ID, a, album.ID, "", 0)
	require.NoError(t, err)
	require.Empty(t, bare.Text)
	require.Equal(t, files, bare.AttachmentIDs, "an edit keeps the attachments")
	tomb, err := repo.DeleteMessage(ctx, room.ID, a, album.ID)
	require.NoError(t, err)
	require.Empty(t, tomb.AttachmentIDs)
	// The room stays readable to its members: Media binds file access to it.
	member, err := repo.GetForMember(ctx, room.ID, b)
	require.NoError(t, err)
	require.Equal(t, room.ID, member.ID)
}

func TestChatEdits_ConcurrentChanges(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	target, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "draft")
	require.NoError(t, err)
	notifier.take()

	// Edits from one revision: exactly one applies.
	const editors = 8
	var wg sync.WaitGroup
	results := make(chan error, editors)
	for i := range editors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := repo.EditMessage(ctx, room.ID, a, target.ID, "version "+string(rune('a'+i)), 0)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	applied := 0
	for err := range results {
		if err == nil {
			applied++
			continue
		}
		require.ErrorIs(t, err, domain.ErrRevisionConflict)
	}
	require.Equal(t, 1, applied)
	require.Len(t, notifier.take(), 1)

	// An edit racing the deletion either lands first or finds the tombstone.
	other, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "doomed")
	require.NoError(t, err)
	var editErr, deleteErr error
	wg.Add(2)
	go func() { defer wg.Done(); _, editErr = repo.EditMessage(ctx, room.ID, a, other.ID, "saved?", 0) }()
	go func() { defer wg.Done(); _, deleteErr = repo.DeleteMessage(ctx, room.ID, a, other.ID) }()
	wg.Wait()
	require.NoError(t, deleteErr)
	if editErr != nil {
		require.ErrorIs(t, editErr, domain.ErrMessageDeleted)
	}
	final, err := repo.DeleteMessage(ctx, room.ID, a, other.ID)
	require.NoError(t, err)
	require.True(t, final.Deleted())
	require.Empty(t, final.Text)

	// Sends and edits in one room keep the numbering dense. Each edit has
	// its own text, so an edit from the current revision really applies.
	var edits atomic.Int64
	errs := make(chan error, 32)
	for i := range 16 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := repo.SendMessage(ctx, room.ID, b, uuid.NewString(), "burst")
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := repo.EditMessage(ctx, room.ID, a, target.ID, "edit "+strconv.Itoa(i), int64(i+1))
			if err == nil {
				edits.Add(1)
			}
			if errors.Is(err, domain.ErrRevisionConflict) {
				err = nil
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	page, err := repo.ListMessagesAfter(ctx, room.ID, a, 0, 100)
	require.NoError(t, err)
	require.Len(t, page, 18)
	for i, message := range page {
		require.Equal(t, int64(i+1), message.Sequence)
	}
	require.Positive(t, edits.Load(), "the edit from revision 1 always applies")
	require.Equal(t, 1+edits.Load(), page[0].Revision, "every applied edit advanced the revision once")
}

// A reaction racing the deletion either lands before it and is erased with
// it, or finds the tombstone: none survives on a deleted message.
func TestChatEdits_ReactionsRacingDeletionNeverSurvive(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	for range 40 {
		message, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "contested")
		require.NoError(t, err)
		_, err = repo.SetReaction(ctx, room.ID, a, message.ID, domain.Heart, true)
		require.NoError(t, err)
		var wg sync.WaitGroup
		var reactErr, deleteErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, reactErr = repo.SetReaction(ctx, room.ID, b, message.ID, domain.Fire, true)
		}()
		go func() { defer wg.Done(); _, deleteErr = repo.DeleteMessage(ctx, room.ID, a, message.ID) }()
		wg.Wait()
		require.NoError(t, deleteErr)
		if reactErr != nil {
			require.ErrorIs(t, reactErr, domain.ErrMessageDeleted)
		}
		left, err := repo.MessageReactions(ctx, room.ID, b, []string{message.ID})
		require.NoError(t, err)
		if aggregate := left[message.ID]; aggregate != nil {
			require.Empty(t, aggregate.Counts, "a reaction survived on the tombstone")
		}
	}
}

func TestChatEdits_PlainRoomRefusesThePlaceholderText(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	message, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "plain")
	require.NoError(t, err)
	// The encryption trigger would refuse it as a database error (500).
	_, err = repo.EditMessage(ctx, room.ID, a, message.ID, domain.EncryptedMessagePlaceholder, 0)
	require.ErrorIs(t, err, validator.ErrInvalidText)
}

func TestChatEdits_ReadsReactionsSearchAndSendRetries(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	client := uuid.NewString()
	first, err := repo.SendMessage(ctx, room.ID, a, client, "original wording")
	require.NoError(t, err)
	_, err = svc.SetReaction(ctx, b, room.ID, first.ID, "heart", true)
	require.NoError(t, err)

	edited, err := svc.EditMessage(ctx, a, room.ID, first.ID, "revised wording", 0)
	require.NoError(t, err)
	history, err := svc.History(ctx, b, room.ID, "", "", 10)
	require.NoError(t, err)
	require.Len(t, history.Messages, 1)
	require.Equal(t, "revised wording", history.Messages[0].Text)
	require.Equal(t, int64(1), history.Messages[0].Revision)
	require.True(t, history.Messages[0].EditedAt.Equal(edited.EditedAt))
	require.Equal(t, counts(domain.Heart, 1, true), history.Messages[0].Reactions, "an edit keeps reactions")

	found, err := svc.SearchMessages(ctx, a, room.ID, "revised", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 10)
	require.NoError(t, err)
	require.Len(t, found.Messages, 1)
	require.Equal(t, int64(1), found.Messages[0].Revision)
	found, err = svc.SearchMessages(ctx, a, room.ID, "original", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 10)
	require.NoError(t, err)
	require.Empty(t, found.Messages, "search sees the current text only")

	// A send retry returns the current state whatever its content.
	notifier.take()
	for _, text := range []string{"original wording", "something else"} {
		retry, err := repo.SendMessage(ctx, room.ID, a, client, text)
		require.NoError(t, err)
		require.Equal(t, "revised wording", retry.Text)
		require.Equal(t, int64(1), retry.Revision)
	}
	require.Empty(t, notifier.take(), "a retry announces nothing")

	_, err = svc.DeleteMessage(ctx, a, room.ID, first.ID)
	require.NoError(t, err)
	catchUp, err := svc.History(ctx, b, room.ID, "", "0", 10)
	require.NoError(t, err)
	require.Len(t, catchUp.Messages, 1)
	tomb := catchUp.Messages[0]
	require.True(t, tomb.Deleted())
	require.Empty(t, tomb.Text)
	require.Equal(t, int64(2), tomb.Revision)
	require.Equal(t, first.Sequence, tomb.Sequence)
	require.Empty(t, tomb.Reactions, "deletion erases reactions")
	found, err = svc.SearchMessages(ctx, a, room.ID, "revised", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 10)
	require.NoError(t, err)
	require.Empty(t, found.Messages, "a deleted message is not found")
	_, err = svc.SetReaction(ctx, b, room.ID, first.ID, "fire", true)
	require.ErrorIs(t, err, domain.ErrMessageDeleted)

	retry, err := repo.SendMessage(ctx, room.ID, a, client, "original wording")
	require.NoError(t, err)
	require.True(t, retry.Deleted(), "a retry of a deleted message returns its tombstone")
	require.Empty(t, retry.Text)
}

func TestChatEdits_DownMigrationRefusesToDropTombstones(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	message, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "soon gone")
	require.NoError(t, err)
	_, err = repo.DeleteMessage(ctx, room.ID, a, message.ID)
	require.NoError(t, err)
	down, err := migrations.ChatFS.ReadFile("chat/0008_message_edits.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	require.ErrorContains(t, err, "cannot remove message deletion while deleted messages exist")
	var deleted bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT deleted_at IS NOT NULL FROM messages WHERE id=$1", message.ID).Scan(&deleted))
	require.True(t, deleted, "the tombstone stays")
}
