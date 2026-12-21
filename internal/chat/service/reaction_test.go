package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type setCall struct {
	room, actor, message string
	reaction             domain.Reaction
	reacted              bool
}

// reactionRepository adds reaction storage to the generated repository mock.
type reactionRepository struct {
	*mocks.MockMessageRepository
	sets      []setCall
	reads     [][]string
	aggregate map[string]*domain.MessageReactions
	err       error
}

func (r *reactionRepository) SetReaction(_ context.Context, room, actor, message string, reaction domain.Reaction, reacted bool) (*domain.MessageReactions, error) {
	r.sets = append(r.sets, setCall{room, actor, message, reaction, reacted})
	if r.err != nil {
		return nil, r.err
	}
	return &domain.MessageReactions{MessageID: message, Version: 1}, nil
}

func (r *reactionRepository) MessageReactions(_ context.Context, _, _ string, ids []string) (map[string]*domain.MessageReactions, error) {
	r.reads = append(r.reads, ids)
	return r.aggregate, r.err
}

func TestSetReaction_CanonicalizesAndValidatesBeforeStorage(t *testing.T) {
	repo := &reactionRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	svc := service.NewMessageService(repo)
	actor, room, message := uuid.New(), uuid.New(), uuid.New()
	got, err := svc.SetReaction(context.Background(), actor.String(), "{"+room.String()+"}", message.URN(), "heart", true)
	require.NoError(t, err)
	require.Equal(t, message.String(), got.MessageID)
	require.Equal(t, []setCall{{room.String(), actor.String(), message.String(), domain.Heart, true}}, repo.sets)

	for name, args := range map[string][3]string{
		"actor":   {"bad", room.String(), message.String()},
		"room":    {actor.String(), "bad", message.String()},
		"message": {actor.String(), room.String(), "00000000-0000-0000-0000-000000000000"},
	} {
		_, err := svc.SetReaction(context.Background(), args[0], args[1], args[2], "heart", true)
		require.ErrorIs(t, err, validator.ErrInvalidID, name)
	}
	_, err = svc.SetReaction(context.Background(), actor.String(), room.String(), message.String(), "Heart", false)
	require.ErrorIs(t, err, validator.ErrInvalidReaction)
	require.Len(t, repo.sets, 1, "invalid input never reaches storage")

	repo.err = domain.ErrEncryptedReactionsUnsupported
	_, err = svc.SetReaction(context.Background(), actor.String(), room.String(), message.String(), "fire", false)
	require.ErrorIs(t, err, domain.ErrEncryptedReactionsUnsupported)
}

func TestHistory_AttachesReactionsToThePage(t *testing.T) {
	repo := &reactionRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	svc := service.NewMessageService(repo)
	actor, room := uuid.NewString(), uuid.NewString()
	first := &domain.Message{ID: uuid.NewString(), Sequence: 2}
	second := &domain.Message{ID: uuid.NewString(), Sequence: 1}
	lookahead := &domain.Message{ID: uuid.NewString(), Sequence: 0}
	repo.EXPECT().ListMessages(mock.Anything, room, actor, int64(0), 3).Return([]*domain.Message{first, second, lookahead}, nil).Once()
	repo.aggregate = map[string]*domain.MessageReactions{second.ID: {MessageID: second.ID, Version: 2, Counts: []domain.ReactionCount{{Reaction: domain.Sad, Count: 1, Me: true}}}}

	page, err := svc.History(context.Background(), actor, room, "", "", 2)
	require.NoError(t, err)
	require.Equal(t, [][]string{{first.ID, second.ID}}, repo.reads, "the lookahead row is not part of the page")
	require.Empty(t, page.Messages[0].Reactions)
	require.Equal(t, []domain.ReactionCount{{Reaction: domain.Sad, Count: 1, Me: true}}, page.Messages[1].Reactions)
	require.Equal(t, int64(2), page.Messages[1].ReactionsVersion)

	repo.err = errors.New("storage down")
	repo.EXPECT().ListMessages(mock.Anything, room, actor, int64(0), 3).Return([]*domain.Message{first}, nil).Once()
	_, err = svc.History(context.Background(), actor, room, "", "", 2)
	require.ErrorIs(t, err, repo.err)

	empty := &reactionRepository{MockMessageRepository: mocks.NewMockMessageRepository(t)}
	empty.EXPECT().ListMessages(mock.Anything, room, actor, int64(0), 3).Return([]*domain.Message{}, nil).Once()
	_, err = service.NewMessageService(empty).History(context.Background(), actor, room, "", "", 2)
	require.NoError(t, err)
	require.Empty(t, empty.reads, "an empty page reads no reactions")
}

func TestSetReaction_UnavailableWithoutReactionStorage(t *testing.T) {
	svc := service.NewMessageService(mocks.NewMockMessageRepository(t))
	_, err := svc.SetReaction(context.Background(), uuid.NewString(), uuid.NewString(), uuid.NewString(), "heart", true)
	require.ErrorIs(t, err, service.ErrReactionsUnavailable)
}
