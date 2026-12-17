package integration

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

func TestChatSearch_PrefixPhrasePaginationAndScope(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	first, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "Category quick brown fox")
	require.NoError(t, err)
	second, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "cat photo with brown quick order")
	require.NoError(t, err)
	third, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "a catnap for categories")
	require.NoError(t, err)
	attachmentID := uuid.NewString()
	_, err = repo.SendMessageWithAttachments(ctx, room.ID, a, uuid.NewString(), "", []string{attachmentID})
	require.NoError(t, err)

	prefix, err := svc.SearchMessages(ctx, a, room.ID, "cat brow", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 10)
	require.NoError(t, err)
	require.Len(t, prefix.Messages, 2)
	require.Equal(t, second.Sequence, prefix.Messages[0].Sequence)
	require.Equal(t, first.Sequence, prefix.Messages[1].Sequence)

	phrase, err := svc.SearchMessages(ctx, a, room.ID, "quick brown", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PHRASE, "", 10)
	require.NoError(t, err)
	require.Len(t, phrase.Messages, 1)
	require.Equal(t, first.Sequence, phrase.Messages[0].Sequence)

	noAttachment, err := svc.SearchMessages(ctx, a, room.ID, "report "+attachmentID, chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 10)
	require.NoError(t, err)
	require.Empty(t, noAttachment.Messages)

	page, err := svc.SearchMessages(ctx, a, room.ID, "cat", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 2)
	require.NoError(t, err)
	require.Len(t, page.Messages, 2)
	require.Equal(t, third.Sequence, page.Messages[0].Sequence)
	require.Equal(t, second.Sequence, page.Messages[1].Sequence)
	require.NotEmpty(t, page.NextCursor)
	final, err := svc.SearchMessages(ctx, a, room.ID, "cat", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, page.NextCursor, 2)
	require.NoError(t, err)
	require.Len(t, final.Messages, 1)
	require.Equal(t, first.Sequence, final.Messages[0].Sequence)
	require.Empty(t, final.NextCursor)
}

func TestChatSearch_MembershipRemovalAndEncryptedRejection(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	owner, member, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "search-team", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, member))
	_, err = repo.SendMessage(ctx, channel.ID, owner, uuid.NewString(), "searchable before removal")
	require.NoError(t, err)
	_, err = repo.SearchMessages(ctx, channel.ID, outsider, "searchable", domain.SearchPrefix, 0, 10)
	require.ErrorIs(t, err, domain.ErrNotFound)
	_, err = repo.SearchMessages(ctx, uuid.NewString(), member, "searchable", domain.SearchPrefix, 0, 10)
	require.ErrorIs(t, err, domain.ErrNotFound)
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, owner, member))
	_, err = repo.SearchMessages(ctx, channel.ID, member, "searchable", domain.SearchPrefix, 0, 10)
	require.ErrorIs(t, err, domain.ErrNotFound)

	encrypted, err := repo.GetOrCreateEncryptedDirect(ctx, owner, member)
	require.NoError(t, err)
	_, err = repo.SendEncryptedMessage(ctx, encrypted.ID, owner, uuid.NewString(), []byte{1})
	require.NoError(t, err)
	_, err = repo.SearchMessages(ctx, encrypted.ID, owner, "Encrypted message", domain.SearchPrefix, 0, 10)
	require.ErrorIs(t, err, domain.ErrEncryptedSearchUnsupported)
	_, err = repo.SearchMessages(ctx, encrypted.ID, outsider, "Encrypted message", domain.SearchPrefix, 0, 10)
	require.ErrorIs(t, err, domain.ErrNotFound)
}

func TestChatSearch_ConcurrentSendAndContextCancellation(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 10 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "concurrent searchable message")
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := repo.SearchMessages(ctx, room.ID, b, "concurrent", domain.SearchPrefix, 0, 50)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = repo.SearchMessages(canceled, room.ID, b, "concurrent", domain.SearchPrefix, 0, 10)
	require.True(t, errors.Is(err, context.Canceled))
	deadline, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	_, err = repo.SearchMessages(deadline, room.ID, b, "concurrent", domain.SearchPrefix, 0, 10)
	require.True(t, errors.Is(err, context.DeadlineExceeded))
}
