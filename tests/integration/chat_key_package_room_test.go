package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

func TestChatKeyPackageRoom_OnlyEncryptedDirectPair(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	ctx := context.Background()
	actor, peer, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, actor, peer)
	require.NoError(t, err)
	got, err := svc.AuthorizeTakeKeyPackageForRoom(ctx, actor, room.ID, peer)
	require.NoError(t, err)
	require.Equal(t, room.ID, got.ID)
	_, err = svc.AuthorizeTakeKeyPackageForRoom(ctx, peer, room.ID, actor)
	require.NoError(t, err)
	for _, pair := range [][2]string{{actor, outsider}, {outsider, peer}, {actor, actor}} {
		_, err = svc.AuthorizeTakeKeyPackageForRoom(ctx, pair[0], room.ID, pair[1])
		require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	}
	plain, err := repo.GetOrCreateDirect(ctx, actor, peer)
	require.NoError(t, err)
	_, err = svc.AuthorizeTakeKeyPackageForRoom(ctx, actor, plain.ID, peer)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	channel, err := repo.CreateChannel(ctx, actor, "test", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, actor, peer))
	_, err = svc.AuthorizeTakeKeyPackageForRoom(ctx, actor, channel.ID, peer)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
}
