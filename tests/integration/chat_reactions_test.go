package integration

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

func counts(pairs ...any) []domain.ReactionCount {
	var out []domain.ReactionCount
	for i := 0; i < len(pairs); i += 3 {
		out = append(out, domain.ReactionCount{Reaction: pairs[i].(domain.Reaction), Count: int64(pairs[i+1].(int)), Me: pairs[i+2].(bool)})
	}
	return out
}

func TestChatReactions_IdempotentToggleVersionAndEvents(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	ctx := context.Background()
	owner, member := uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "reactions", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, member))
	message, err := repo.SendMessage(ctx, channel.ID, owner, uuid.NewString(), "react to me")
	require.NoError(t, err)
	notifier.take()

	got, err := repo.SetReaction(ctx, channel.ID, member, message.ID, domain.Heart, true)
	require.NoError(t, err)
	require.Equal(t, message.ID, got.MessageID)
	require.Equal(t, int64(1), got.Version)
	require.Equal(t, counts(domain.Heart, 1, true), got.Counts)
	events := notifier.take()
	require.Len(t, events, 1)
	requireEvent(t, events[0], domain.ReactionUpdated, channel.ID, member, owner, member)
	require.Equal(t, &domain.ReactionChange{Reaction: domain.Heart, Reacted: true, MessageReactions: domain.MessageReactions{
		MessageID: message.ID, Version: 1, Counts: counts(domain.Heart, 1, false)}}, events[0].Reaction)

	// A repeat changes nothing and announces nothing.
	again, err := repo.SetReaction(ctx, channel.ID, member, message.ID, domain.Heart, true)
	require.NoError(t, err)
	require.Equal(t, got, again)
	require.Empty(t, notifier.take())

	// Other reactions and users add up in display order; me is per reader.
	_, err = repo.SetReaction(ctx, channel.ID, owner, message.ID, domain.Heart, true)
	require.NoError(t, err)
	both, err := repo.SetReaction(ctx, channel.ID, owner, message.ID, domain.ThumbsUp, true)
	require.NoError(t, err)
	require.Equal(t, int64(3), both.Version)
	require.Equal(t, counts(domain.ThumbsUp, 1, true, domain.Heart, 2, true), both.Counts)
	require.Len(t, notifier.take(), 2)

	removed, err := repo.SetReaction(ctx, channel.ID, member, message.ID, domain.Heart, false)
	require.NoError(t, err)
	require.Equal(t, int64(4), removed.Version)
	require.Equal(t, counts(domain.ThumbsUp, 1, false, domain.Heart, 1, false), removed.Counts)
	events = notifier.take()
	require.Len(t, events, 1)
	require.False(t, events[0].Reaction.Reacted)
	require.Equal(t, domain.Heart, events[0].Reaction.Reaction)

	// Removing an absent reaction is a repeat as well.
	none, err := repo.SetReaction(ctx, channel.ID, member, message.ID, domain.Heart, false)
	require.NoError(t, err)
	require.Equal(t, removed, none)
	require.Empty(t, notifier.take())
}

func TestChatReactions_AuthorizationAndEncryptedRooms(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	ctx := context.Background()
	owner, member, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "guarded", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, member))
	message, err := repo.SendMessage(ctx, channel.ID, owner, uuid.NewString(), "guarded")
	require.NoError(t, err)
	other, err := repo.GetOrCreateDirect(ctx, owner, outsider)
	require.NoError(t, err)
	foreign, err := repo.SendMessage(ctx, other.ID, outsider, uuid.NewString(), "elsewhere")
	require.NoError(t, err)

	for name, target := range map[string][3]string{
		"outsider":              {channel.ID, outsider, message.ID},
		"absent room":           {uuid.NewString(), member, message.ID},
		"absent message":        {channel.ID, member, uuid.NewString()},
		"message of other room": {channel.ID, owner, foreign.ID},
	} {
		_, err := repo.SetReaction(ctx, target[0], target[1], target[2], domain.Fire, true)
		require.ErrorIs(t, err, domain.ErrNotFound, name)
	}

	_, err = repo.SetReaction(ctx, channel.ID, member, message.ID, domain.Fire, true)
	require.NoError(t, err)
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, owner, member))
	_, err = repo.SetReaction(ctx, channel.ID, member, message.ID, domain.Fire, false)
	require.ErrorIs(t, err, domain.ErrNotFound)
	// A former member's reaction stays, like their messages.
	kept, err := repo.SetReaction(ctx, channel.ID, owner, message.ID, domain.Fire, true)
	require.NoError(t, err)
	require.Equal(t, counts(domain.Fire, 2, true), kept.Counts)

	encrypted, err := repo.GetOrCreateEncryptedDirect(ctx, owner, member)
	require.NoError(t, err)
	sealed, err := repo.SendEncryptedMessage(ctx, encrypted.ID, owner, uuid.NewString(), []byte{1})
	require.NoError(t, err)
	_, err = repo.SetReaction(ctx, encrypted.ID, member, sealed.ID, domain.Heart, true)
	require.ErrorIs(t, err, domain.ErrEncryptedReactionsUnsupported)
	_, err = repo.SetReaction(ctx, encrypted.ID, outsider, sealed.ID, domain.Heart, true)
	require.ErrorIs(t, err, domain.ErrNotFound, "membership is checked before the room mode")
}

func TestChatReactions_ConcurrentChangesAreSerializedPerMessage(t *testing.T) {
	notifier := &recordingNotifier{}
	repo := repository.NewRoomRepository(newChatPool(t), repository.WithNotifier(notifier))
	ctx := context.Background()
	owner := uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "crowd", true)
	require.NoError(t, err)
	users := make([]string, 16)
	for i := range users {
		users[i] = uuid.NewString()
		require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, users[i]))
	}
	message, err := repo.SendMessage(ctx, channel.ID, owner, uuid.NewString(), "popular")
	require.NoError(t, err)
	notifier.take()

	var wg sync.WaitGroup
	errs := make(chan error, 2*len(users))
	for _, user := range users {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := repo.SetReaction(ctx, channel.ID, user, message.ID, domain.Party, true)
			errs <- err
		}()
		// Sends to the same room interleave with the reactions.
		go func() {
			defer wg.Done()
			_, err := repo.SendMessage(ctx, channel.ID, user, uuid.NewString(), "me too")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	final, err := repo.SetReaction(ctx, channel.ID, owner, message.ID, domain.Party, false)
	require.NoError(t, err)
	require.Equal(t, int64(len(users)), final.Version, "the owner had no reaction to remove")
	require.Equal(t, counts(domain.Party, len(users), false), final.Counts)

	versions := map[int64]int64{}
	for _, event := range notifier.take() {
		if event.Kind != domain.ReactionUpdated {
			continue
		}
		// Every change carries its own version and the count after it.
		_, seen := versions[event.Reaction.Version]
		require.False(t, seen, "version %d announced twice", event.Reaction.Version)
		versions[event.Reaction.Version] = event.Reaction.Counts[0].Count
	}
	require.Len(t, versions, len(users))
	for version, count := range versions {
		require.Equal(t, version, count)
	}
}

func TestChatReactions_HistoryCatchUpAndSearchCarryAggregates(t *testing.T) {
	repo := repository.NewRoomRepository(newChatPool(t))
	svc := service.NewMessageService(repo)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	first, err := repo.SendMessage(ctx, room.ID, a, uuid.NewString(), "reacted message")
	require.NoError(t, err)
	_, err = repo.SendMessage(ctx, room.ID, b, uuid.NewString(), "quiet message")
	require.NoError(t, err)
	_, err = svc.SetReaction(ctx, b, room.ID, first.ID, "laugh", true)
	require.NoError(t, err)
	_, err = svc.SetReaction(ctx, a, room.ID, first.ID, "laugh", true)
	require.NoError(t, err)
	_, err = svc.SetReaction(ctx, b, room.ID, first.ID, "sad", true)
	require.NoError(t, err)

	history, err := svc.History(ctx, a, room.ID, "", "", 10)
	require.NoError(t, err)
	require.Len(t, history.Messages, 2)
	require.Empty(t, history.Messages[0].Reactions)
	require.Zero(t, history.Messages[0].ReactionsVersion)
	require.Equal(t, counts(domain.Laugh, 2, true, domain.Sad, 1, false), history.Messages[1].Reactions)
	require.Equal(t, int64(3), history.Messages[1].ReactionsVersion)

	catchUp, err := svc.History(ctx, b, room.ID, "", "0", 10)
	require.NoError(t, err)
	require.Equal(t, first.ID, catchUp.Messages[0].ID)
	require.Equal(t, counts(domain.Laugh, 2, true, domain.Sad, 1, true), catchUp.Messages[0].Reactions)

	found, err := svc.SearchMessages(ctx, a, room.ID, "reacted", chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, "", 10)
	require.NoError(t, err)
	require.Len(t, found.Messages, 1)
	require.Equal(t, counts(domain.Laugh, 2, true, domain.Sad, 1, false), found.Messages[0].Reactions)

	_, err = svc.SetReaction(ctx, a, room.ID, first.ID, "rocket", true)
	require.ErrorIs(t, err, validator.ErrInvalidReaction)
	_, err = svc.SetReaction(ctx, a, room.ID, "not-a-uuid", "heart", true)
	require.Error(t, err)
}
