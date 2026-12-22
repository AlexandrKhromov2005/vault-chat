package integration

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

// roomLockWait bounds how long one write of a room may queue behind a stream
// of others. A fair queue lets it in after the writes already waiting, which
// takes milliseconds; the bound leaves room for a loaded CI machine.
const roomLockWait = 2 * time.Second

// widePool has a connection for every writer of the storm, so the writes wait
// for row locks in PostgreSQL rather than for a pool connection.
func widePool(t *testing.T, conns int32) *pgxpool.Pool {
	t.Helper()
	newChatPool(t)
	config, err := pgxpool.ParseConfig(os.Getenv("VAULT_CHAT_TEST_CHAT_DATABASE_URL"))
	require.NoError(t, err)
	config.MaxConns = conns
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

// A shared room lock would let reaction after reaction join the current
// holders ahead of a waiting send, edit or deletion, delaying it without
// bound while members keep reacting. Every write of a room queues for the same
// exclusive lock instead, so each one waits only for the writes ahead of it.
func TestChatRoomLocks_ReactionsDoNotStarveOtherWrites(t *testing.T) {
	pool := widePool(t, 16)
	svc := service.NewMessageService(repository.NewRoomRepository(pool))
	repo := repository.NewRoomRepository(pool)
	ctx := context.Background()
	owner := uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "busy", false)
	require.NoError(t, err)
	members := make([]string, 8)
	for i := range members {
		members[i] = uuid.NewString()
		require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, members[i]))
	}
	popular, err := svc.SendMessage(ctx, owner, channel.ID, uuid.NewString(), "popular")
	require.NoError(t, err)
	doomed, err := svc.SendMessage(ctx, owner, channel.ID, uuid.NewString(), "doomed")
	require.NoError(t, err)

	storm, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, member := range members {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; storm.Err() == nil; i++ {
				_, _ = svc.SetReaction(storm, member, channel.ID, popular.ID, "heart", i%2 == 0)
			}
		}()
	}
	defer func() {
		stop()
		wg.Wait()
	}()
	time.Sleep(200 * time.Millisecond)

	writes := []struct {
		name  string
		write func(context.Context) error
	}{
		{"send", func(ctx context.Context) error {
			_, err := svc.SendMessage(ctx, owner, channel.ID, uuid.NewString(), "can I speak?")
			return err
		}},
		{"edit of the message being reacted to", func(ctx context.Context) error {
			_, err := svc.EditMessage(ctx, owner, channel.ID, popular.ID, "popular, edited", 0)
			return err
		}},
		{"deletion", func(ctx context.Context) error {
			_, err := svc.DeleteMessage(ctx, owner, channel.ID, doomed.ID)
			return err
		}},
	}
	for _, w := range writes {
		bounded, cancel := context.WithTimeout(ctx, roomLockWait)
		began := time.Now()
		err := w.write(bounded)
		waited := time.Since(began)
		cancel()
		require.NoError(t, err, "%s waited %s behind %d reacting members", w.name, waited, len(members))
	}
}
