package integration

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

// readThread follows a thread page by page in one direction and checks that
// every page answers the same root.
func readThread(t *testing.T, svc *service.MessageService, actor, room, root string, after bool, limit int) []*domain.Message {
	t.Helper()
	var replies []*domain.Message
	cursor, position := "", "0"
	for range 1000 {
		var page *service.ThreadPage
		var err error
		if after {
			page, err = svc.ThreadReplies(context.Background(), actor, room, root, "", position, limit)
		} else {
			page, err = svc.ThreadReplies(context.Background(), actor, room, root, cursor, "", limit)
		}
		require.NoError(t, err)
		require.Equal(t, root, page.Root.ID)
		require.LessOrEqual(t, len(page.Messages), limit)
		replies = append(replies, page.Messages...)
		if page.NextCursor == "" {
			return replies
		}
		cursor, position = page.NextCursor, page.NextCursor
	}
	t.Fatal("the thread never ended")
	return nil
}

func TestChatThreads_ParallelRepliesKeepOrderPagesAndCount(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	owner, first, second := uuid.NewString(), uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "threads", true)
	require.NoError(t, err)
	for _, user := range []string{first, second} {
		require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, user))
	}
	root, err := svc.SendMessage(ctx, owner, channel.ID, uuid.NewString(), "plan for friday?")
	require.NoError(t, err)
	notifier.take()

	// Two participants reply at once while the owner keeps writing to the
	// main flow of the room.
	const each = 15
	var wg sync.WaitGroup
	errs := make(chan error, 3*each)
	start := make(chan struct{})
	for i := range each {
		for _, author := range []string{first, second} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := svc.SendReply(ctx, author, channel.ID, uuid.NewString(), root.ID, "reply "+strconv.Itoa(i), nil)
				errs <- err
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.SendMessage(ctx, owner, channel.ID, uuid.NewString(), "main "+strconv.Itoa(i))
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	// Replies share the room numbering, which stays dense.
	room, err := svc.History(ctx, owner, channel.ID, "", "0", 100)
	require.NoError(t, err)
	require.Len(t, room.Messages, 1+3*each)
	require.Empty(t, room.NextCursor)
	var replies []*domain.Message
	for i, message := range room.Messages {
		require.Equal(t, int64(i+1), message.Sequence)
		if message.ThreadRootID != "" {
			require.Equal(t, root.ID, message.ThreadRootID)
			replies = append(replies, message)
		}
	}
	require.Len(t, replies, 2*each)
	last := replies[len(replies)-1]

	// The root counts every reply exactly once, in the history and in its thread.
	stored := room.Messages[0]
	require.Equal(t, root.ID, stored.ID)
	require.Empty(t, stored.ThreadRootID)
	require.Equal(t, int64(2*each), stored.ReplyCount)
	require.Equal(t, last.Sequence, stored.LastReplySequence)
	require.True(t, last.CreatedAt.Equal(stored.LastReplyAt), "the latest reply's time")
	page, err := svc.ThreadReplies(ctx, second, channel.ID, root.ID, "", "", 1)
	require.NoError(t, err)
	require.Equal(t, stored.ReplyCount, page.Root.ReplyCount)
	require.Equal(t, last.ID, page.Messages[0].ID, "the first page starts at the newest reply")

	// Pages in either direction hold every reply once and in order.
	newest := readThread(t, svc, first, channel.ID, root.ID, false, 7)
	oldest := readThread(t, svc, second, channel.ID, root.ID, true, 4)
	require.Len(t, newest, 2*each)
	require.Len(t, oldest, 2*each)
	for i, reply := range oldest {
		require.Equal(t, replies[i].ID, reply.ID)
		require.Equal(t, replies[i].ID, newest[len(newest)-1-i].ID)
	}

	// Every reply is announced once, with its root, to the room's members.
	events := notifier.take()
	require.Len(t, events, 3*each)
	announced := 0
	for _, event := range events {
		requireEvent(t, event, domain.MessageCreated, channel.ID, "", owner, first, second)
		if event.Message.ThreadRootID != "" {
			require.Equal(t, root.ID, event.Message.ThreadRootID)
			announced++
		}
	}
	require.Equal(t, 2*each, announced)
}

func TestChatThreads_RetriesNeitherDuplicateNorRecount(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	root, err := svc.SendMessage(ctx, a, room.ID, uuid.NewString(), "root")
	require.NoError(t, err)
	other, err := svc.SendMessage(ctx, a, room.ID, uuid.NewString(), "another root")
	require.NoError(t, err)
	notifier.take()

	// Concurrent retries of one key store one reply and count it once.
	key := uuid.NewString()
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reply, err := svc.SendReply(ctx, b, room.ID, strings.ToUpper(key), root.ID, "only once", nil)
			errs <- err
			if err == nil {
				ids <- reply.ID
			}
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		require.NoError(t, err)
	}
	var reply string
	for id := range ids {
		if reply == "" {
			reply = id
		}
		require.Equal(t, reply, id)
	}
	require.Len(t, notifier.take(), 1, "one reply, one announcement")
	again, err := svc.SendReply(ctx, b, room.ID, key, root.ID, "only once", nil)
	require.NoError(t, err)
	require.Equal(t, reply, again.ID)
	require.Empty(t, notifier.take(), "a retry announces nothing")

	// A key names one message in one place: another root, or none, is a conflict.
	_, err = svc.SendReply(ctx, b, room.ID, key, other.ID, "only once", nil)
	require.ErrorIs(t, err, domain.ErrMessageConflict)
	_, err = svc.SendMessage(ctx, b, room.ID, key, "only once")
	require.ErrorIs(t, err, domain.ErrMessageConflict)
	main := uuid.NewString()
	_, err = svc.SendMessage(ctx, b, room.ID, main, "main flow")
	require.NoError(t, err)
	_, err = svc.SendReply(ctx, b, room.ID, main, root.ID, "main flow", nil)
	require.ErrorIs(t, err, domain.ErrMessageConflict)

	// After an edit a retry answers the current state, still only in its thread.
	_, err = svc.EditMessage(ctx, b, room.ID, reply, "edited once", 0)
	require.NoError(t, err)
	notifier.take()
	current, err := svc.SendReply(ctx, b, room.ID, key, root.ID, "only once", nil)
	require.NoError(t, err)
	require.Equal(t, "edited once", current.Text)
	require.Equal(t, root.ID, current.ThreadRootID)
	_, err = svc.SendReply(ctx, b, room.ID, key, other.ID, "only once", nil)
	require.ErrorIs(t, err, domain.ErrMessageConflict)
	require.Empty(t, notifier.take())

	page, err := svc.ThreadReplies(ctx, a, room.ID, root.ID, "", "", 10)
	require.NoError(t, err)
	require.Len(t, page.Messages, 1)
	require.Equal(t, int64(1), page.Root.ReplyCount)
	page, err = svc.ThreadReplies(ctx, a, room.ID, other.ID, "", "", 10)
	require.NoError(t, err)
	require.Empty(t, page.Messages)
	require.Zero(t, page.Root.ReplyCount, "a refused retry counts nowhere")
}

func TestChatThreads_OnlyCurrentMembersReplyAndRead(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	owner, member, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "members only", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, member))
	root, err := svc.SendMessage(ctx, owner, channel.ID, uuid.NewString(), "root")
	require.NoError(t, err)
	elsewhere, err := repo.GetOrCreateDirect(ctx, owner, outsider)
	require.NoError(t, err)
	foreign, err := svc.SendMessage(ctx, outsider, elsewhere.ID, uuid.NewString(), "elsewhere")
	require.NoError(t, err)

	// Absent rooms, nonmembers, absent roots and roots of another room look alike.
	for name, target := range map[string][3]string{
		"outsider":             {channel.ID, outsider, root.ID},
		"absent room":          {uuid.NewString(), member, root.ID},
		"absent root":          {channel.ID, member, uuid.NewString()},
		"root of another room": {channel.ID, owner, foreign.ID},
	} {
		_, err := svc.SendReply(ctx, target[1], target[0], uuid.NewString(), target[2], "x", nil)
		require.ErrorIs(t, err, domain.ErrNotFound, name)
		_, err = svc.ThreadReplies(ctx, target[1], target[0], target[2], "", "", 0)
		require.ErrorIs(t, err, domain.ErrNotFound, name)
	}

	// A member removed between pages loses the thread, own replies included.
	key := uuid.NewString()
	_, err = svc.SendReply(ctx, member, channel.ID, key, root.ID, "first", nil)
	require.NoError(t, err)
	_, err = svc.SendReply(ctx, owner, channel.ID, uuid.NewString(), root.ID, "second", nil)
	require.NoError(t, err)
	page, err := svc.ThreadReplies(ctx, member, channel.ID, root.ID, "", "", 1)
	require.NoError(t, err)
	require.NotEmpty(t, page.NextCursor)
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, owner, member))
	_, err = svc.ThreadReplies(ctx, member, channel.ID, root.ID, page.NextCursor, "", 1)
	require.ErrorIs(t, err, domain.ErrNotFound)
	_, err = svc.SendReply(ctx, member, channel.ID, uuid.NewString(), root.ID, "after", nil)
	require.ErrorIs(t, err, domain.ErrNotFound)
	_, err = svc.SendReply(ctx, member, channel.ID, key, root.ID, "first", nil)
	require.ErrorIs(t, err, domain.ErrNotFound, "a retry checks membership again")

	// Nothing reached the thread or the other room's message.
	page, err = svc.ThreadReplies(ctx, owner, channel.ID, root.ID, "", "", 0)
	require.NoError(t, err)
	require.Len(t, page.Messages, 2)
	require.Equal(t, int64(2), page.Root.ReplyCount)
	other, err := svc.History(ctx, outsider, elsewhere.ID, "", "", 0)
	require.NoError(t, err)
	require.Len(t, other.Messages, 1)
	require.Zero(t, other.Messages[0].ReplyCount)
}

func TestChatThreads_OneLevelDeepAndDeletedRoots(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	root, err := svc.SendMessage(ctx, a, room.ID, uuid.NewString(), "root")
	require.NoError(t, err)
	key := uuid.NewString()
	reply, err := svc.SendReply(ctx, b, room.ID, key, root.ID, "reply", nil)
	require.NoError(t, err)

	// Threads are one level deep.
	_, err = svc.SendReply(ctx, a, room.ID, uuid.NewString(), reply.ID, "deeper", nil)
	require.ErrorIs(t, err, domain.ErrThreadRootIsReply)
	_, err = svc.ThreadReplies(ctx, a, room.ID, reply.ID, "", "", 0)
	require.ErrorIs(t, err, domain.ErrThreadRootIsReply)

	// A deleted reply stays in its thread as a tombstone and keeps counting;
	// an edited one keeps its root.
	second, err := svc.SendReply(ctx, a, room.ID, uuid.NewString(), root.ID, "second", nil)
	require.NoError(t, err)
	gone, err := svc.DeleteMessage(ctx, a, room.ID, second.ID)
	require.NoError(t, err)
	require.Equal(t, root.ID, gone.ThreadRootID)
	edited, err := svc.EditMessage(ctx, b, room.ID, reply.ID, "reply!", 0)
	require.NoError(t, err)
	require.Equal(t, root.ID, edited.ThreadRootID)
	page, err := svc.ThreadReplies(ctx, b, room.ID, root.ID, "", "", 0)
	require.NoError(t, err)
	require.Len(t, page.Messages, 2)
	require.True(t, page.Messages[0].Deleted())
	require.Equal(t, "reply!", page.Messages[1].Text)
	require.Equal(t, int64(2), page.Root.ReplyCount)
	require.Equal(t, second.Sequence, page.Root.LastReplySequence)

	// A deleted root keeps its thread and aggregate but takes no new replies.
	tomb, err := svc.DeleteMessage(ctx, a, room.ID, root.ID)
	require.NoError(t, err)
	require.True(t, tomb.Deleted())
	require.Equal(t, int64(2), tomb.ReplyCount)
	require.Equal(t, second.Sequence, tomb.LastReplySequence)
	events := notifier.take()
	require.Equal(t, int64(2), events[len(events)-1].Message.ReplyCount, "the tombstone's event carries the aggregate")
	_, err = svc.SendReply(ctx, b, room.ID, uuid.NewString(), root.ID, "too late", nil)
	require.ErrorIs(t, err, domain.ErrThreadRootDeleted)
	retry, err := svc.SendReply(ctx, b, room.ID, key, root.ID, "reply", nil)
	require.NoError(t, err, "a retry of an earlier reply still answers it")
	require.Equal(t, reply.ID, retry.ID)
	require.Empty(t, notifier.take())
	page, err = svc.ThreadReplies(ctx, b, room.ID, root.ID, "", "", 0)
	require.NoError(t, err)
	require.True(t, page.Root.Deleted())
	require.Empty(t, page.Root.Text)
	require.Len(t, page.Messages, 2)
	require.Equal(t, int64(2), page.Root.ReplyCount)
}

// A reply racing the deletion of its root either commits first and is
// counted, or finds the tombstone: a deleted root never gains a reply.
func TestChatThreads_ReplyRacingRootDeletion(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	for range 30 {
		root, err := svc.SendMessage(ctx, a, room.ID, uuid.NewString(), "contested")
		require.NoError(t, err)
		var wg sync.WaitGroup
		var reply *domain.Message
		var replyErr, deleteErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			reply, replyErr = svc.SendReply(ctx, b, room.ID, uuid.NewString(), root.ID, "race", nil)
		}()
		go func() { defer wg.Done(); _, deleteErr = svc.DeleteMessage(ctx, a, room.ID, root.ID) }()
		wg.Wait()
		require.NoError(t, deleteErr)
		page, err := svc.ThreadReplies(ctx, a, room.ID, root.ID, "", "", 0)
		require.NoError(t, err)
		require.Equal(t, int64(len(page.Messages)), page.Root.ReplyCount)
		if replyErr != nil {
			require.ErrorIs(t, replyErr, domain.ErrThreadRootDeleted)
			require.Empty(t, page.Messages)
			continue
		}
		require.Len(t, page.Messages, 1)
		require.True(t, reply.CreatedAt.Before(page.Root.DeletedAt), "the reply committed before the deletion")
	}
}

func TestChatThreads_EncryptedRoomsRefuseThreads(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, a, b)
	require.NoError(t, err)
	sealed, err := repo.SendEncryptedMessage(ctx, room.ID, a, uuid.NewString(), []byte{1})
	require.NoError(t, err)
	_, err = svc.SendReply(ctx, b, room.ID, uuid.NewString(), sealed.ID, "plaintext reply", nil)
	require.ErrorIs(t, err, domain.ErrEncryptedThreadsUnsupported)
	_, err = svc.ThreadReplies(ctx, b, room.ID, sealed.ID, "", "", 0)
	require.ErrorIs(t, err, domain.ErrEncryptedThreadsUnsupported)
	_, err = svc.SendReply(ctx, outsider, room.ID, uuid.NewString(), sealed.ID, "x", nil)
	require.ErrorIs(t, err, domain.ErrNotFound, "membership is checked before the room mode")
	_, err = svc.ThreadReplies(ctx, outsider, room.ID, sealed.ID, "", "", 0)
	require.ErrorIs(t, err, domain.ErrNotFound, "membership is checked before the room mode")
	history, err := svc.History(ctx, a, room.ID, "", "0", 0)
	require.NoError(t, err)
	require.Len(t, history.Messages, 1, "nothing was stored")
	require.Zero(t, history.Messages[0].ReplyCount)
}

func TestChatThreads_RepliesInHistorySearchAndReactions(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	root, err := svc.SendMessage(ctx, a, room.ID, uuid.NewString(), "release checklist")
	require.NoError(t, err)
	// Storage takes files Media has verified; a caption may then be empty.
	files := []string{uuid.NewString(), uuid.NewString()}
	album, err := repo.SendReply(ctx, room.ID, b, uuid.NewString(), root.ID, "", files)
	require.NoError(t, err)
	require.Equal(t, files, album.AttachmentIDs)
	require.Equal(t, root.ID, album.ThreadRootID)
	text, err := svc.SendReply(ctx, a, room.ID, uuid.NewString(), root.ID, "checklist approved", nil)
	require.NoError(t, err)
	_, err = svc.SetReaction(ctx, b, room.ID, text.ID, "heart", true)
	require.NoError(t, err)

	history, err := svc.History(ctx, b, room.ID, "", "", 0)
	require.NoError(t, err)
	require.Len(t, history.Messages, 3, "replies stay in the room's history")
	require.Equal(t, text.ID, history.Messages[0].ID)
	require.Equal(t, root.ID, history.Messages[0].ThreadRootID)
	require.Equal(t, counts(domain.Heart, 1, true), history.Messages[0].Reactions)
	require.Equal(t, root.ID, history.Messages[2].ID)
	require.Equal(t, int64(2), history.Messages[2].ReplyCount)
	require.Equal(t, text.Sequence, history.Messages[2].LastReplySequence)

	found, err := svc.SearchMessages(ctx, a, room.ID, "checklist", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 0)
	require.NoError(t, err)
	require.Len(t, found.Messages, 2)
	require.Equal(t, root.ID, found.Messages[0].ThreadRootID, "a found reply names its thread")
	require.Equal(t, int64(2), found.Messages[1].ReplyCount)

	page, err := svc.ThreadReplies(ctx, a, room.ID, root.ID, "", "", 0)
	require.NoError(t, err)
	require.Len(t, page.Messages, 2)
	require.Equal(t, counts(domain.Heart, 1, false), page.Messages[0].Reactions, "a reply carries its reactions")
	require.Equal(t, files, page.Messages[1].AttachmentIDs)
}

// A plain message stored before migration 0005 may hold the text later
// reserved for the E2EE placeholder. Counting a reply into it changes no
// payload and must not trip the encryption trigger.
func TestChatThreads_LegacyPlaceholderTextCanBeARoot(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	root, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "soon legacy")
	require.NoError(t, err)
	// One transaction, so a failure cannot leave the trigger disabled.
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `ALTER TABLE messages DISABLE TRIGGER messages_encryption_validation`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `UPDATE messages SET text=$2 WHERE id=$1::uuid`, root.ID, domain.EncryptedMessagePlaceholder)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE messages ENABLE TRIGGER messages_encryption_validation`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	_, err = repo.SendReply(ctx, room.ID, b, uuid.NewString(), root.ID, "still a root", nil)
	require.NoError(t, err)
	stored, _, err := repo.ListReplies(ctx, room.ID, a, root.ID, 0, 1)
	require.NoError(t, err)
	require.Equal(t, int64(1), stored.ReplyCount)
	require.Equal(t, domain.EncryptedMessagePlaceholder, stored.Text, "the legacy text is kept")
}

func TestChatThreads_DownMigrationRefusesToDropReplies(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	root, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "root")
	require.NoError(t, err)
	reply, err := repo.SendReply(ctx, room.ID, b, uuid.NewString(), root.ID, "reply", nil)
	require.NoError(t, err)
	down, err := migrations.ChatFS.ReadFile("chat/0009_message_threads.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	require.ErrorContains(t, err, "cannot remove message threads while replies exist")
	var parent string
	require.NoError(t, pool.QueryRow(ctx, "SELECT thread_root_id::text FROM messages WHERE id=$1", reply.ID).Scan(&parent))
	require.Equal(t, root.ID, parent, "the reply keeps its thread")
}

// A reply racing the rollback of 0009 must not land after the rollback
// checked for replies: it would silently become a message of the main flow.
// A Chat instance still serving waits for the rollback and then fails.
func TestChatThreads_DownMigrationLocksOutLateReplies(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	t.Cleanup(func() {
		// Later tests need 0009, which this test may have rolled back.
		var present bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
 WHERE table_name='messages' AND column_name='thread_root_id')`).Scan(&present))
		if !present {
			_, err := pool.Exec(ctx, "DELETE FROM schema_migrations WHERE version='0009_message_threads.up.sql'")
			require.NoError(t, err)
			require.NoError(t, migration.Apply(ctx, pool, migrations.ChatFS, "chat"))
		}
	})
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	root, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "root")
	require.NoError(t, err)
	down, err := migrations.ChatFS.ReadFile("chat/0009_message_threads.down.sql")
	require.NoError(t, err)
	split := strings.Index(string(down), "\nDROP TRIGGER")
	require.Positive(t, split)
	guard, rest := string(down)[:split], string(down)[split:]
	require.Contains(t, guard, "cannot remove message threads while replies exist")

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, guard)
	require.NoError(t, err, "no replies yet")

	replyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := repo.SendReply(replyCtx, room.ID, b, uuid.NewString(), root.ID, "late reply", nil)
		done <- err
	}()
	var replyErr error
	replied := false
	select {
	case replyErr = <-done:
		replied = true
	case <-time.After(2 * time.Second):
	}
	_, err = tx.Exec(ctx, rest)
	require.NoError(t, err, "the rollback goes on")
	require.NoError(t, tx.Commit(ctx))
	if !replied {
		replyErr = <-done
	}
	var stray int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM messages WHERE room_id=$1::uuid AND text='late reply'", room.ID).Scan(&stray))
	require.Zero(t, stray, "a reply committed after the rollback checked for replies is now a message of the main flow")
	require.Error(t, replyErr, "a reply waiting for the rollback fails")
}
