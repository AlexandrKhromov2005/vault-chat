package integration

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func deviceTrust(userID string, version uint64, list, link []byte) *domain.DeviceTrust {
	return &domain.DeviceTrust{
		UserID: userID, Version: version, ListWire: list, LinkWire: link,
	}
}

func TestDeviceTrust_BootstrapRetryUpdateAndIsolation(t *testing.T) {
	pool, repo, user, _ := newDeviceFixture(t)
	ctx := context.Background()
	list1 := []byte("opaque-list-v1")
	initial := deviceTrust(user.ID, 1, list1, nil)

	published, err := repo.PublishDeviceTrust(ctx, initial)
	require.NoError(t, err)
	require.Equal(t, user.ID, published.UserID)
	require.Equal(t, uint64(1), published.Version)
	require.Equal(t, list1, published.ListWire)
	require.Nil(t, published.LinkWire)
	require.False(t, published.UpdatedAt.IsZero())

	retried, err := repo.PublishDeviceTrust(ctx, initial)
	require.NoError(t, err)
	require.Equal(t, published.UpdatedAt, retried.UpdatedAt)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM device_trust_states WHERE user_id=$1::uuid`, user.ID).Scan(&count))
	require.Equal(t, 1, count)

	for _, conflicting := range []*domain.DeviceTrust{
		deviceTrust(user.ID, 1, []byte("different-v1"), nil),
		deviceTrust(user.ID, 3, []byte("skipped-version"), nil),
	} {
		_, err = repo.PublishDeviceTrust(ctx, conflicting)
		require.ErrorIs(t, err, repository.ErrDeviceTrustConflict)
	}
	unchanged, err := repo.GetDeviceTrust(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, retried, unchanged)

	list2 := []byte("opaque-list-v2")
	link2 := []byte("opaque-link-v2")
	updated, err := repo.PublishDeviceTrust(ctx, deviceTrust(user.ID, 2, list2, link2))
	require.NoError(t, err)
	require.Equal(t, uint64(2), updated.Version)
	require.Equal(t, list2, updated.ListWire)
	require.Equal(t, link2, updated.LinkWire)
	require.False(t, updated.UpdatedAt.Before(published.UpdatedAt))

	other := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, other))
	_, err = repo.GetDeviceTrust(ctx, other.ID)
	require.ErrorIs(t, err, repository.ErrDeviceTrustNotFound)
	otherList := []byte("other-user-list")
	_, err = repo.PublishDeviceTrust(ctx, deviceTrust(other.ID, 1, otherList, nil))
	require.NoError(t, err)
	gotOther, err := repo.GetDeviceTrust(ctx, other.ID)
	require.NoError(t, err)
	require.Equal(t, otherList, gotOther.ListWire)
	gotUser, err := repo.GetDeviceTrust(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, list2, gotUser.ListWire)

	_, err = pool.Exec(ctx, `UPDATE device_trust_states SET version=1,list_wire=$2 WHERE user_id=$1::uuid`, user.ID, list1)
	require.Error(t, err, "direct SQL must not bypass monotonic versions")
	gotUser, err = repo.GetDeviceTrust(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, uint64(2), gotUser.Version)
	require.Equal(t, list2, gotUser.ListWire)

	direct := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, direct))
	_, err = pool.Exec(ctx, `INSERT INTO device_trust_states (user_id,version,list_wire)
	VALUES ($1::uuid,2,$2)`, direct.ID, []byte("direct-skip"))
	require.Error(t, err, "direct SQL must not bootstrap above version one")
	_, err = repo.GetDeviceTrust(ctx, direct.ID)
	require.ErrorIs(t, err, repository.ErrDeviceTrustNotFound)
}

func TestDeviceTrust_InputBudgetsAndMissingState(t *testing.T) {
	_, repo, user, _ := newDeviceFixture(t)
	ctx := context.Background()
	valid := bytes.Repeat([]byte{1}, 32)

	for name, state := range map[string]*domain.DeviceTrust{
		"nil":             nil,
		"zero version":    deviceTrust(user.ID, 0, valid, nil),
		"empty list":      deviceTrust(user.ID, 1, nil, nil),
		"oversized list":  deviceTrust(user.ID, 1, make([]byte, validator.MaxDeviceTrustWireBytes+1), nil),
		"empty link":      deviceTrust(user.ID, 2, valid, []byte{}),
		"oversized link":  deviceTrust(user.ID, 2, valid, make([]byte, validator.MaxDeviceTrustWireBytes+1)),
		"bootstrap link":  deviceTrust(user.ID, 1, valid, []byte("unexpected-link")),
		"invalid user ID": deviceTrust("not-a-uuid", 1, valid, nil),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := repo.PublishDeviceTrust(ctx, state)
			require.Error(t, err)
			require.NotErrorIs(t, err, repository.ErrDeviceTrustConflict)
		})
	}
	_, err := repo.GetDeviceTrust(ctx, user.ID)
	require.ErrorIs(t, err, repository.ErrDeviceTrustNotFound)
	_, err = repo.GetDeviceTrust(ctx, "not-a-uuid")
	require.Error(t, err)
}

func TestDeviceTrust_ConcurrentIdenticalAndConflictingPublications(t *testing.T) {
	pool, repo, user, _ := newDeviceFixture(t)
	ctx := context.Background()
	initial := deviceTrust(user.ID, 1, []byte("concurrent-v1"), nil)

	const publishers = 8
	var wg sync.WaitGroup
	errs := make(chan error, publishers)
	for range publishers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := repo.PublishDeviceTrust(ctx, initial)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM device_trust_states WHERE user_id=$1::uuid`, user.ID).Scan(&count))
	require.Equal(t, 1, count)

	first := deviceTrust(user.ID, 2, []byte("concurrent-v2-a"), []byte("link-a"))
	second := deviceTrust(user.ID, 2, []byte("concurrent-v2-b"), []byte("link-b"))
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, state := range []*domain.DeviceTrust{first, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := repo.PublishDeviceTrust(ctx, state)
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var succeeded, conflicted int
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, repository.ErrDeviceTrustConflict):
			conflicted++
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, 1, succeeded)
	require.Equal(t, 1, conflicted)
	got, err := repo.GetDeviceTrust(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, uint64(2), got.Version)
	require.True(t, bytes.Equal(got.ListWire, first.ListWire) || bytes.Equal(got.ListWire, second.ListWire))
}

func TestDeviceTrust_RuntimeRoleAndOutage(t *testing.T) {
	pool, _, user, _ := newDeviceFixture(t)
	ctx := context.Background()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	runtimeRepo := repository.NewSessionRepository(runtime)

	initial := deviceTrust(user.ID, 1, []byte("runtime-v1"), nil)
	_, err = runtimeRepo.PublishDeviceTrust(ctx, initial)
	require.NoError(t, err)
	_, err = runtimeRepo.PublishDeviceTrust(ctx, deviceTrust(user.ID, 2, []byte("runtime-v2"), nil))
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, `DELETE FROM device_trust_states WHERE user_id=$1::uuid`, user.ID)
	require.Error(t, err, "runtime role must not erase monotonic trust state")
	got, err := runtimeRepo.GetDeviceTrust(ctx, user.ID)
	require.NoError(t, err)
	require.Equal(t, uint64(2), got.Version)

	closedPool, closedRepo, closedUser, _ := newDeviceFixture(t)
	closedPool.Close()
	_, err = closedRepo.PublishDeviceTrust(ctx, deviceTrust(closedUser.ID, 1, []byte("outage"), nil))
	require.Error(t, err)
	require.NotErrorIs(t, err, repository.ErrDeviceTrustConflict)
	_, err = closedRepo.GetDeviceTrust(ctx, closedUser.ID)
	require.Error(t, err)
	require.NotErrorIs(t, err, repository.ErrDeviceTrustNotFound)
}
