package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

func TestMessages_SearchValidationPagesAndErrors(t *testing.T) {
	ctx := context.Background()
	actor, room := uuid.NewString(), uuid.NewString()
	repo := mocks.NewMockMessageRepository(t)
	svc := service.NewMessageService(repo)
	rows := []*domain.Message{{Sequence: 9}, {Sequence: 5}, {Sequence: 2}}
	repo.EXPECT().SearchMessages(mock.Anything, room, actor, "cat", domain.SearchPrefix, int64(0), 3).Return(rows, nil).Once()
	page, err := svc.SearchMessages(ctx, "urn:uuid:"+actor, room, " cat ", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 2)
	require.NoError(t, err)
	require.Equal(t, rows[:2], page.Messages)
	require.Equal(t, "5", page.NextCursor)
	repo.EXPECT().SearchMessages(mock.Anything, room, actor, "quick brown", domain.SearchPhrase, int64(5), 3).Return(rows[2:], nil).Once()
	page, err = svc.SearchMessages(ctx, actor, room, "quick brown", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PHRASE, "5", 2)
	require.NoError(t, err)
	require.Len(t, page.Messages, 1)
	require.Empty(t, page.NextCursor)
	repo.EXPECT().SearchMessages(mock.Anything, room, actor, "cat", domain.SearchPrefix, int64(0), 21).Return(nil, domain.ErrEncryptedSearchUnsupported).Once()
	_, err = svc.SearchMessages(ctx, actor, room, "cat", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 0)
	require.ErrorIs(t, err, domain.ErrEncryptedSearchUnsupported)
	repo.EXPECT().SearchMessages(mock.Anything, room, actor, "cat", domain.SearchPrefix, int64(0), 2).Return(nil, context.Canceled).Once()
	_, err = svc.SearchMessages(ctx, actor, room, "cat", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 1)
	require.ErrorIs(t, err, context.Canceled)
	callsBefore := len(repo.Calls)

	for _, tc := range []struct {
		actor, room, query, cursor string
		mode                       chatv1.SearchMatchMode
		limit                      int
		err                        error
	}{
		{"bad", room, "cat", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidID},
		{actor, "bad", "cat", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidID},
		{actor, room, " ", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidSearchQuery},
		{actor, room, "!!!", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidSearchQuery},
		{actor, room, strings.Repeat("x", 129), "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidSearchQuery},
		{actor, room, "a b c d e f g h i", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidSearchQuery},
		{actor, room, "cat", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_UNSPECIFIED, 1, service.ErrInvalidSearchMode},
		{actor, room, "cat", "", chatv1.SearchMatchMode(99), 1, service.ErrInvalidSearchMode},
		{actor, room, "cat", "01", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 1, validator.ErrInvalidCursor},
		{actor, room, "cat", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, -1, service.ErrInvalidSearchLimit},
		{actor, room, "cat", "", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, 51, service.ErrInvalidSearchLimit},
	} {
		_, err := svc.SearchMessages(ctx, tc.actor, tc.room, tc.query, tc.mode, tc.cursor, tc.limit)
		require.ErrorIs(t, err, tc.err)
	}
	require.Len(t, repo.Calls, callsBefore)
}

type blockingSearchRepository struct {
	service.MessageRepository
	entered chan struct{}
	release chan struct{}
}

func (r *blockingSearchRepository) SearchMessages(context.Context, string, string, string, domain.SearchMatchMode, int64, int) ([]*domain.Message, error) {
	r.entered <- struct{}{}
	<-r.release
	return nil, nil
}

func TestMessages_SearchSlotsAreBoundedAndContextAware(t *testing.T) {
	repo := &blockingSearchRepository{entered: make(chan struct{}, 4), release: make(chan struct{})}
	svc := service.NewMessageService(repo)
	actor, room := uuid.NewString(), uuid.NewString()
	done := make(chan error, 4)
	for range 4 {
		go func() {
			_, err := svc.SearchMessages(context.Background(), actor, room, "cat", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 1)
			done <- err
		}()
	}
	for range 4 {
		<-repo.entered
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := svc.SearchMessages(ctx, actor, room, "cat", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 1)
	require.True(t, errors.Is(err, context.DeadlineExceeded))
	close(repo.release)
	for range 4 {
		require.NoError(t, <-done)
	}
}
