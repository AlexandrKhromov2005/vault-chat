package integration

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

func TestChatPairBoundaryAuthoritativeDirectParticipants(t *testing.T) {
	pool := newChatPool(t)
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	ctx := context.Background()
	actor, peer, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, actor, peer)
	require.NoError(t, err)
	out, err := svc.AuthorizePairRoom(ctx, actor, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.NoError(t, err)
	require.Equal(t, actor, out.OwnerUserID)
	require.Equal(t, peer, out.RecipientUserID)
	out, err = svc.AuthorizePairRoom(ctx, peer, room.ID, service.PairRoomAck, service.PairRoomRecipient)
	require.NoError(t, err)
	require.Equal(t, actor, out.OwnerUserID)
	require.Equal(t, peer, out.RecipientUserID)
	out, err = svc.AuthorizePairRoom(ctx, outsider, room.ID, service.PairRoomRead, service.PairRoomRecipient)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	require.Equal(t, service.PairRoomAuthorization{}, out)
	plain, err := repo.GetOrCreateDirect(ctx, actor, peer)
	require.NoError(t, err)
	channel, err := repo.CreateEncryptedChannel(ctx, actor, "synthetic", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, actor, peer))
	for _, id := range []string{plain.ID, channel.ID, uuid.NewString()} {
		out, err = svc.AuthorizePairRoom(ctx, actor, id, service.PairRoomRead, service.PairRoomRecipient)
		require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
		require.Equal(t, service.PairRoomAuthorization{}, out)
	}
	// Synthetic privileged DB inconsistencies: current membership must contain
	// both authoritative pair users and no extras, not just the actor.
	_, err = pool.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, room.ID, peer)
	require.NoError(t, err)
	_, err = svc.AuthorizePairRoom(ctx, actor, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	_, err = pool.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, room.ID, outsider)
	require.NoError(t, err)
	_, err = svc.AuthorizePairRoom(ctx, actor, room.ID, service.PairRoomPublish, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible, "wrong second member cannot become peer")
	_, err = pool.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, room.ID, peer)
	require.NoError(t, err)
	_, err = svc.AuthorizePairRoom(ctx, actor, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible, "extra member also denied")
	_, err = pool.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, room.ID, outsider)
	require.NoError(t, err)
	out, err = svc.AuthorizePairRoom(ctx, actor, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.NoError(t, err)
	require.Equal(t, peer, out.PeerUserID)
}

func TestChatPairBoundarySharedReservationAndNoChargeForChallenge(t *testing.T) {
	pool := newKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	ctx := context.Background()
	actor, peer, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, actor, peer)
	require.NoError(t, err)
	_, err = svc.AuthorizePairRoom(ctx, actor, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.NoError(t, err)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations`).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, peer))
	for range repository.MaxKeyPackageTakeAttemptsPerActorPeer - 1 {
		out, err := svc.ReservePairRoomTake(ctx, actor, room.ID)
		require.NoError(t, err)
		require.Equal(t, actor, out.OwnerUserID)
		require.Equal(t, peer, out.RecipientUserID)
	}
	out, err := svc.ReservePairRoomTake(ctx, actor, room.ID)
	require.ErrorIs(t, err, domain.ErrKeyPackageTakeBudget)
	require.Equal(t, service.PairRoomAuthorization{}, out)
	require.ErrorIs(t, repo.ReserveKeyPackageTake(ctx, actor, peer), domain.ErrKeyPackageTakeBudget)
	_, err = svc.ReservePairRoomTake(ctx, outsider, room.ID)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	plain, err := repo.GetOrCreateDirect(ctx, actor, peer)
	require.NoError(t, err)
	_, err = svc.ReservePairRoomTake(ctx, actor, plain.ID)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations WHERE actor_id=$1::uuid AND peer_id=$2::uuid`, actor, peer).Scan(&count))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, count)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations`).Scan(&count))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, count)
	out, err = svc.ReservePairRoomTake(ctx, peer, room.ID)
	require.NoError(t, err)
	require.Equal(t, peer, out.OwnerUserID)
	require.Equal(t, actor, out.RecipientUserID)
}
func TestChatPairBoundaryConcurrentLegacyAndBoundBudget(t *testing.T) {
	pool := newWideKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	actor, peer := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, actor, peer)
	require.NoError(t, err)
	const attempts = 10
	results := make(chan error, attempts)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Go(func() {
			<-start
			if i%2 == 0 {
				results <- repo.ReserveKeyPackageTake(ctx, actor, peer)
			} else {
				_, err := svc.ReservePairRoomTake(ctx, actor, room.ID)
				results <- err
			}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	admitted, denied := 0, 0
	for err := range results {
		switch {
		case err == nil:
			admitted++
		case errors.Is(err, domain.ErrKeyPackageTakeBudget):
			denied++
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, admitted)
	require.Equal(t, attempts-admitted, denied)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations WHERE actor_id=$1::uuid AND peer_id=$2::uuid`, actor, peer).Scan(&count))
	require.Equal(t, admitted, count)
}
func TestChatPairBoundaryRechecksMembershipAfterBudgetLock(t *testing.T) {
	pool := newWideKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	actor, peer := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, actor, peer)
	require.NoError(t, err)
	blocker, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback(ctx) }()
	_, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('chat.key_package_take:' || ($1::uuid)::text,0))`, actor)
	require.NoError(t, err)
	var pid int32
	require.NoError(t, blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	type result struct {
		out service.PairRoomAuthorization
		err error
	}
	done := make(chan result, 1)
	go func() { out, err := svc.ReservePairRoomTake(ctx, actor, room.ID); done <- result{out, err} }()
	// Observe an actual wait on our actor lock, not a sleep. Before releasing,
	// simulate privileged synthetic membership inconsistency in the same DB.
	require.Eventually(t, func() bool {
		var waiting bool
		return pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND wait_event_type='Lock')`, pid).Scan(&waiting) == nil && waiting
	}, 5*time.Second, 50*time.Millisecond)
	_, err = blocker.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, room.ID, peer)
	require.NoError(t, err)
	require.NoError(t, blocker.Commit(ctx))
	select {
	case r := <-done:
		require.ErrorIs(t, r.err, service.ErrRoomKeyPackageIneligible)
		require.Equal(t, service.PairRoomAuthorization{}, r.out)
	case <-ctx.Done():
		t.Fatal("reservation did not finish")
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations WHERE actor_id=$1::uuid`, actor).Scan(&count))
	require.Zero(t, count)
}
