package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
)

func TestChatMembers_PlainChannelModeratorRolesAndRevocation(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	owner, moderator, added, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.CreateChannel(ctx, owner, "delegated", false)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, room.ID, owner, moderator))
	roles := func() map[string]domain.RoomRole {
		members, err := repo.ListMembers(ctx, room.ID, owner, "", 10)
		require.NoError(t, err)
		result := make(map[string]domain.RoomRole, len(members))
		for _, member := range members {
			result[member.UserID] = member.Role
		}
		return result
	}

	changed, err := repo.SetChannelMemberRole(ctx, room.ID, owner, moderator, domain.RoleModerator)
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = repo.SetChannelMemberRole(ctx, room.ID, owner, moderator, domain.RoleModerator)
	require.NoError(t, err)
	require.False(t, changed)
	_, err = repo.SetChannelMemberRole(ctx, room.ID, owner, moderator, domain.RoleOwner)
	require.ErrorIs(t, err, domain.ErrInvalidMemberRole)
	_, err = repo.SetChannelMemberRole(ctx, room.ID, owner, owner, domain.RoleModerator)
	require.ErrorIs(t, err, domain.ErrOwnerMembership)
	_, err = repo.SetChannelMemberRole(ctx, room.ID, owner, outsider, domain.RoleModerator)
	require.ErrorIs(t, err, domain.ErrNotFound)

	// A moderator is still a nonowner: granting roles and removing members stay denied.
	_, err = repo.SetChannelMemberRole(ctx, room.ID, moderator, added, domain.RoleModerator)
	require.ErrorIs(t, err, domain.ErrForbidden)
	require.ErrorIs(t, repo.RemoveChannelMember(ctx, room.ID, moderator, owner), domain.ErrForbidden)
	require.NoError(t, repo.AddChannelMember(ctx, room.ID, moderator, added))
	require.Equal(t, map[string]domain.RoomRole{
		owner:     domain.RoleOwner,
		moderator: domain.RoleModerator,
		added:     domain.RoleMember,
	}, roles())

	_, err = repo.SetChannelMemberRole(ctx, room.ID, added, moderator, domain.RoleMember)
	require.ErrorIs(t, err, domain.ErrForbidden)
	require.ErrorIs(t, repo.RemoveChannelMember(ctx, room.ID, added, moderator), domain.ErrForbidden)

	changed, err = repo.SetChannelMemberRole(ctx, room.ID, owner, moderator, domain.RoleMember)
	require.NoError(t, err)
	require.True(t, changed)
	require.ErrorIs(t, repo.AddChannelMember(ctx, room.ID, moderator, outsider), domain.ErrForbidden)

	// Removing a moderator and inviting them again restores an ordinary member.
	changed, err = repo.SetChannelMemberRole(ctx, room.ID, owner, moderator, domain.RoleModerator)
	require.NoError(t, err)
	require.True(t, changed)
	require.NoError(t, repo.RemoveChannelMember(ctx, room.ID, owner, moderator))
	require.NoError(t, repo.AddChannelMember(ctx, room.ID, owner, moderator))
	require.Equal(t, domain.RoleMember, roles()[moderator])
	require.ErrorIs(t, repo.AddChannelMember(ctx, room.ID, moderator, outsider), domain.ErrForbidden)

	direct, err := repo.GetOrCreateDirect(ctx, owner, moderator)
	require.NoError(t, err)
	_, err = repo.SetChannelMemberRole(ctx, direct.ID, owner, moderator, domain.RoleModerator)
	require.ErrorIs(t, err, domain.ErrForbidden)
	encrypted, err := repo.CreateEncryptedChannel(ctx, owner, "secret", true)
	require.NoError(t, err)
	_, err = repo.SetChannelMemberRole(ctx, encrypted.ID, owner, moderator, domain.RoleModerator)
	require.ErrorIs(t, err, domain.ErrForbidden)
	require.NoError(t, repo.AddChannelMember(ctx, encrypted.ID, owner, moderator))
	_, err = pool.Exec(ctx, `UPDATE room_members SET role='moderator'
  WHERE room_id=$1::uuid AND user_id=$2::uuid`, encrypted.ID, moderator)
	require.NoError(t, err)
	require.ErrorIs(t, repo.AddChannelMember(ctx, encrypted.ID, moderator, outsider), domain.ErrForbidden)
	encryptedMembers, err := repo.ListMembers(ctx, encrypted.ID, owner, "", 10)
	require.NoError(t, err)
	for _, m := range encryptedMembers {
		if m.UserID == moderator {
			require.Equal(t, domain.RoleMember, m.Role, "encrypted role never elevates visible permissions")
		}
	}

}

func TestChatMembers_RoleRevocationCommitsBeforeWaitingAdd(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	owner, moderator, target := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.CreateChannel(ctx, owner, "role lock", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, room.ID, owner, moderator))
	changed, err := repo.SetChannelMemberRole(ctx, room.ID, owner, moderator, domain.RoleModerator)
	require.NoError(t, err)
	require.True(t, changed)
	other, err := repo.CreateChannel(ctx, owner, "other room", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, other.ID, owner, moderator))
	require.ErrorIs(t, repo.AddChannelMember(ctx, other.ID, moderator, target), domain.ErrForbidden)
	require.ErrorIs(t, repo.AddChannelMember(ctx, room.ID, target, target), domain.ErrNotFound)
	err = behindRoomLock(t, pool, room.ID,
		"UPDATE room_members SET role='member' WHERE room_id=$1::uuid AND user_id=$2::uuid",
		[]any{room.ID, moderator}, func() error { return repo.AddChannelMember(ctx, room.ID, moderator, target) })
	require.ErrorIs(t, err, domain.ErrForbidden)
	_, err = repo.GetForMember(ctx, room.ID, target)
	require.ErrorIs(t, err, domain.ErrNotFound)
}
