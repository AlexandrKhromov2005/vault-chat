package integration

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

func truncateKeyPackageTakeReservations(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(context.Background(), "TRUNCATE key_package_take_reservations")
	require.NoError(t, err)
}

func newKeyPackageTakeBudgetPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := newChatPool(t)
	truncateKeyPackageTakeReservations(t, pool)
	t.Cleanup(func() { truncateKeyPackageTakeReservations(t, pool) })
	return pool
}

func newWideKeyPackageTakeBudgetPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := widePool(t, 16)
	truncateKeyPackageTakeReservations(t, pool)
	t.Cleanup(func() { truncateKeyPackageTakeReservations(t, pool) })
	return pool
}

func TestKeyPackageTakeBudget_PairLimitCanonicalIDsAndOtherPeer(t *testing.T) {
	pool := newKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	actor, peer, otherPeer := uuid.NewString(), uuid.NewString(), uuid.NewString()

	require.NoError(t, repo.ReserveKeyPackageTake(ctx, strings.ToUpper(actor), strings.ToUpper(peer)))
	var storedActor, storedPeer string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT actor_id::text, peer_id::text FROM key_package_take_reservations`).Scan(&storedActor, &storedPeer))
	require.Equal(t, actor, storedActor)
	require.Equal(t, peer, storedPeer)

	for i := 0; i < repository.MaxKeyPackageTakeAttemptsPerActorPeer-1; i++ {
		require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, peer))
	}
	require.ErrorIs(t, repo.ReserveKeyPackageTake(ctx, actor, peer), repository.ErrKeyPackageTakeBudget)
	require.ErrorIs(t, repo.ReserveKeyPackageTake(ctx, actor, peer), repository.ErrKeyPackageTakeBudget,
		"a denied retry is not admitted or stored")

	var pairRows, totalRows int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
	count(*) FILTER (WHERE actor_id=$1::uuid AND peer_id=$2::uuid), count(*)
	FROM key_package_take_reservations`, actor, peer).Scan(&pairRows, &totalRows))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, pairRows)
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, totalRows)

	require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, otherPeer))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations
	WHERE actor_id=$1::uuid AND peer_id=$2::uuid`, actor, otherPeer).Scan(&pairRows))
	require.Equal(t, 1, pairRows, "another peer has its own pair budget")
}

func TestKeyPackageTakeBudget_ActorOverallLimitAndActorSeparation(t *testing.T) {
	require.Equal(t, 32, repository.MaxKeyPackageTakeAttemptsPerActor)
	require.Equal(t, 4, repository.MaxKeyPackageTakeAttemptsPerActorPeer)
	pool := newKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	actor := uuid.NewString()
	firstPeer := uuid.NewString()

	require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, firstPeer))
	for i := 1; i < repository.MaxKeyPackageTakeAttemptsPerActor; i++ {
		require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, uuid.NewString()))
	}
	require.ErrorIs(t, repo.ReserveKeyPackageTake(ctx, actor, uuid.NewString()),
		repository.ErrKeyPackageTakeBudget)

	var actorRows, totalRows int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
	count(*) FILTER (WHERE actor_id=$1::uuid), count(*)
	FROM key_package_take_reservations`, actor).Scan(&actorRows, &totalRows))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActor, actorRows)
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActor, totalRows)

	otherActor := uuid.NewString()
	for i := 0; i < repository.MaxKeyPackageTakeAttemptsPerActorPeer; i++ {
		require.NoError(t, repo.ReserveKeyPackageTake(ctx, otherActor, firstPeer),
			"another actor has an independent budget for the same peer")
	}
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations
	WHERE actor_id=$1::uuid`, otherActor).Scan(&actorRows))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, actorRows)
}

func TestKeyPackageTakeBudget_ConcurrentAttemptsAdmitOnlyPairLimit(t *testing.T) {
	pool := newWideKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	actor, peer := uuid.NewString(), uuid.NewString()

	const attempts = 8
	errs := make([]error, attempts)
	var ready, wg sync.WaitGroup
	ready.Add(attempts)
	start := make(chan struct{})
	for i := range attempts {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			ready.Done()
			<-start
			errs[index] = repo.ReserveKeyPackageTake(ctx, actor, peer)
		}(i)
	}
	ready.Wait()
	close(start)
	wg.Wait()

	admitted, denied := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			admitted++
		case errors.Is(err, repository.ErrKeyPackageTakeBudget):
			denied++
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, admitted)
	require.Equal(t, attempts-repository.MaxKeyPackageTakeAttemptsPerActorPeer, denied)

	var stored int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations
	WHERE actor_id=$1::uuid AND peer_id=$2::uuid`, actor, peer).Scan(&stored))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, stored)
}

func TestKeyPackageTakeBudget_RollingCutoffPrunesExpiredActorRows(t *testing.T) {
	pool := newKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	actor, peer, otherActor := uuid.NewString(), uuid.NewString(), uuid.NewString()

	for i := 0; i < repository.MaxKeyPackageTakeAttemptsPerActorPeer; i++ {
		require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, peer))
	}
	require.ErrorIs(t, repo.ReserveKeyPackageTake(ctx, actor, peer), repository.ErrKeyPackageTakeBudget)

	_, err := pool.Exec(ctx, `UPDATE key_package_take_reservations
	SET reserved_at=clock_timestamp()-interval '25 hours' WHERE actor_id=$1::uuid`, actor)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO key_package_take_reservations (actor_id, peer_id, reserved_at)
	VALUES ($1::uuid, $2::uuid, clock_timestamp()-interval '25 hours')`, otherActor, peer)
	require.NoError(t, err)

	for i := 0; i < repository.MaxKeyPackageTakeAttemptsPerActorPeer; i++ {
		require.NoError(t, repo.ReserveKeyPackageTake(ctx, actor, peer),
			"rows older than the rolling cutoff must not consume the pair budget")
	}
	var actorRows, otherRows int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations
	WHERE actor_id=$1::uuid`, actor).Scan(&actorRows))
	require.Equal(t, repository.MaxKeyPackageTakeAttemptsPerActorPeer, actorRows,
		"expired rows of the actor are pruned when the actor reserves")
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations
	WHERE actor_id=$1::uuid`, otherActor).Scan(&otherRows))
	require.Equal(t, 1, otherRows, "pruning is scoped to the requesting actor")

	require.NoError(t, repo.ReserveKeyPackageTake(ctx, otherActor, uuid.NewString()))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations
	WHERE actor_id=$1::uuid`, otherActor).Scan(&otherRows))
	require.Equal(t, 1, otherRows)
}

func TestKeyPackageTakeBudget_InvalidIDsAndSelfNeverStored(t *testing.T) {
	pool := newKeyPackageTakeBudgetPool(t)
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	validActor, validPeer := uuid.NewString(), uuid.NewString()

	cases := []struct {
		name  string
		actor string
		peer  string
	}{
		{"empty actor", "", validPeer},
		{"invalid actor", "not-a-uuid", validPeer},
		{"nil actor", uuid.Nil.String(), validPeer},
		{"empty peer", validActor, ""},
		{"invalid peer", validActor, "not-a-uuid"},
		{"nil peer", validActor, uuid.Nil.String()},
		{"self", validActor, validActor},
		{"self upper-case peer", validActor, strings.ToUpper(validActor)},
		{"self urn peer", validActor, "urn:uuid:" + validActor},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, repo.ReserveKeyPackageTake(ctx, tc.actor, tc.peer), validator.ErrInvalidID)
		})
	}

	var stored int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM key_package_take_reservations`).Scan(&stored))
	require.Zero(t, stored)
}
