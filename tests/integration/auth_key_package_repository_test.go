package integration

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

func publishTrustVersion(t *testing.T, repo *repository.SessionRepository, userID string, version uint64) {
	t.Helper()
	_, err := repo.PublishDeviceTrust(context.Background(), deviceTrust(userID, version,
		[]byte("opaque-list-"+uuid.NewString()), nil))
	require.NoError(t, err)
}

func newKeyPackageFixture(t *testing.T) (*pgxpool.Pool, *repository.SessionRepository, *domain.User, string) {
	t.Helper()
	pool, repo, user, login := newDeviceFixture(t)
	deviceID := uuid.NewString()
	enrollDevice(t, repo, user.ID, login.ID, deviceID, newDeviceBytes(t))
	publishTrustVersion(t, repo, user.ID, 1)
	return pool, repo, user, deviceID
}

func newKeyPackageFor(t *testing.T, userID, deviceID string, trustVersion uint64) *domain.KeyPackage {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return &domain.KeyPackage{
		UserID:       userID,
		DeviceID:     deviceID,
		Reference:    sha256Sum([]byte("ref-" + uuid.NewString())),
		Wire:         []byte("opaque-key-package-wire-" + uuid.NewString()),
		TrustVersion: trustVersion,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(48 * time.Hour),
	}
}

func mustPublishKeyPackage(t *testing.T, repo *repository.SessionRepository, keyPackage *domain.KeyPackage) *domain.KeyPackage {
	t.Helper()
	published, err := repo.PublishKeyPackage(context.Background(), keyPackage)
	require.NoError(t, err)
	return published
}

func TestKeyPackages_PublishRetryConflictConsumeAndEmptyInventory(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	base := newKeyPackageFor(t, user.ID, deviceID, 1)
	base.WireDigest = bytes.Repeat([]byte{0xaa}, 32)

	published, err := repo.PublishKeyPackage(ctx, base)
	require.NoError(t, err)
	require.Equal(t, user.ID, published.UserID)
	require.Equal(t, deviceID, published.DeviceID)
	require.Equal(t, base.Reference, published.Reference)
	require.Equal(t, base.Wire, published.Wire)
	require.Equal(t, sha256Sum(base.Wire), published.WireDigest, "server computes the wire digest")
	require.Equal(t, uint64(1), published.TrustVersion)
	require.True(t, base.NotBefore.Equal(published.NotBefore))
	require.True(t, base.NotAfter.Equal(published.NotAfter))
	require.False(t, published.PublishedAt.IsZero())
	require.Nil(t, published.ConsumedAt)

	retried, err := repo.PublishKeyPackage(ctx, base)
	require.NoError(t, err)
	require.Equal(t, published.PublishedAt, retried.PublishedAt)
	require.Equal(t, published.WireDigest, retried.WireDigest)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages WHERE user_id=$1::uuid`, user.ID).Scan(&count))
	require.Equal(t, 1, count)

	differentWire := *base
	differentWire.Wire = []byte("another-wire-" + uuid.NewString())
	_, err = repo.PublishKeyPackage(ctx, &differentWire)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict)

	relabeled := *base
	relabeled.Reference = sha256Sum([]byte("relabel-" + uuid.NewString()))
	_, err = repo.PublishKeyPackage(ctx, &relabeled)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict)

	changedLifetime := *base
	changedLifetime.NotAfter = base.NotAfter.Add(time.Hour)
	_, err = repo.PublishKeyPackage(ctx, &changedLifetime)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict)

	taken, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	require.Equal(t, published.Wire, taken.Wire)
	require.Equal(t, published.Reference, taken.Reference)
	require.Equal(t, published.WireDigest, taken.WireDigest)
	require.NotNil(t, taken.ConsumedAt)

	var (
		storedWire       []byte
		storedReference  []byte
		storedDigest     []byte
		storedTrust      int64
		storedConsumedAt *time.Time
	)
	require.NoError(t, pool.QueryRow(ctx, `SELECT wire, reference, wire_digest, trust_version, consumed_at
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		user.ID, deviceID, published.Reference).Scan(
		&storedWire, &storedReference, &storedDigest, &storedTrust, &storedConsumedAt))
	require.Nil(t, storedWire, "consumption clears wire")
	require.Equal(t, published.Reference, storedReference)
	require.Equal(t, published.WireDigest, storedDigest)
	require.Equal(t, int64(1), storedTrust)
	require.NotNil(t, storedConsumedAt)

	_, err = repo.PublishKeyPackage(ctx, base)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict, "consumed tombstones are not reset")
	_, err = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.ErrorIs(t, err, repository.ErrKeyPackageNotFound, "second take is rejected")

	_, err = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.ErrorIs(t, err, repository.ErrKeyPackageNotFound, "empty inventory fails closed")
}

func TestKeyPackages_DigestRelabelRejected(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	base := newKeyPackageFor(t, user.ID, deviceID, 1)
	published := mustPublishKeyPackage(t, repo, base)

	relabeled := *base
	relabeled.Reference = sha256Sum([]byte("relabel-" + uuid.NewString()))
	_, err := repo.PublishKeyPackage(ctx, &relabeled)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict)

	count := 0
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID).Scan(&count))
	require.Equal(t, 1, count)
	got, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	require.Equal(t, published.Wire, got.Wire)
}

func TestKeyPackages_InvalidBoundsAndTime(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()

	_, err := repo.PublishKeyPackage(ctx, nil)
	require.ErrorIs(t, err, validator.ErrInvalidKeyPackage)

	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]func(*domain.KeyPackage){
		"non-canonical user": func(kp *domain.KeyPackage) {
			kp.UserID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
		},
		"invalid user": func(kp *domain.KeyPackage) { kp.UserID = "not-a-uuid" },
		"non-canonical device": func(kp *domain.KeyPackage) {
			kp.DeviceID = "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"
		},
		"invalid device": func(kp *domain.KeyPackage) { kp.DeviceID = "not-a-uuid" },
		"short reference": func(kp *domain.KeyPackage) {
			kp.Reference = append([]byte(nil), kp.Reference[:31]...)
		},
		"long reference": func(kp *domain.KeyPackage) {
			kp.Reference = append(append([]byte(nil), kp.Reference...), 0)
		},
		"empty wire":         func(kp *domain.KeyPackage) { kp.Wire = nil },
		"oversized wire":     func(kp *domain.KeyPackage) { kp.Wire = bytes.Repeat([]byte{1}, validator.MaxKeyPackageWireBytes+1) },
		"zero trust version": func(kp *domain.KeyPackage) { kp.TrustVersion = 0 },
		"trust version over bigint": func(kp *domain.KeyPackage) {
			kp.TrustVersion = validator.MaxDeviceTrustVersion + 1
		},
		"future not_before": func(kp *domain.KeyPackage) {
			kp.NotBefore = now.Add(2 * time.Minute)
			kp.NotAfter = kp.NotBefore.Add(48 * time.Hour)
		},
		"less than 24h remaining": func(kp *domain.KeyPackage) {
			kp.NotBefore = now.Add(-time.Hour)
			kp.NotAfter = now.Add(23 * time.Hour)
		},
		"already expired": func(kp *domain.KeyPackage) {
			kp.NotBefore = now.Add(-48 * time.Hour)
			kp.NotAfter = now.Add(-24 * time.Hour)
		},
		"inverted lifetime": func(kp *domain.KeyPackage) {
			kp.NotBefore = now
			kp.NotAfter = now.Add(-time.Minute)
		},
		"lifetime over 28 days": func(kp *domain.KeyPackage) {
			kp.NotBefore = now.Add(-time.Hour)
			kp.NotAfter = kp.NotBefore.Add(validator.MaxKeyPackageLifetime + time.Second)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			keyPackage := newKeyPackageFor(t, user.ID, deviceID, 1)
			mutate(keyPackage)
			_, err := repo.PublishKeyPackage(ctx, keyPackage)
			require.ErrorIs(t, err, validator.ErrInvalidKeyPackage)
		})
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages WHERE user_id=$1::uuid`, user.ID).Scan(&count))
	require.Zero(t, count, "invalid packages must not be stored")

	boundary := newKeyPackageFor(t, user.ID, deviceID, 1)
	boundary.Reference = bytes.Repeat([]byte{0x5a}, validator.KeyPackageReferenceSize)
	boundary.Wire = bytes.Repeat([]byte{0xa5}, validator.MaxKeyPackageWireBytes)
	published := mustPublishKeyPackage(t, repo, boundary)
	require.Len(t, published.Wire, validator.MaxKeyPackageWireBytes)
}

func TestKeyPackages_Max16EligibleAndObsoleteTrustExcluded(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()

	for range repository.MaxKeyPackagesPerDevice {
		mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
	}
	_, err := repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 1))
	require.ErrorIs(t, err, repository.ErrKeyPackageLimit)

	_, err = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 1))
	require.ErrorIs(t, err, repository.ErrKeyPackageLimit)

	publishTrustVersion(t, repo, user.ID, 2)
	for range repository.MaxKeyPackagesPerDevice {
		mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 2))
	}
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 2))
	require.ErrorIs(t, err, repository.ErrKeyPackageLimit)

	var obsolete int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND trust_version=1 AND consumed_at IS NULL`,
		user.ID, deviceID).Scan(&obsolete))
	require.Equal(t, repository.MaxKeyPackagesPerDevice, obsolete,
		"obsolete trust-version entries stay stored but do not count toward the current quota")
}

func TestKeyPackages_WrongDeviceUserMissingAndStaleTrust(t *testing.T) {
	t.Run("nothing is visible across users or devices", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))

		other := newTestUser()
		require.NoError(t, repository.NewUserRepository(pool).Create(ctx, other))
		otherLogin := newLogin(t, repo, other.ID)
		otherDevice := uuid.NewString()
		enrollDevice(t, repo, other.ID, otherLogin.ID, otherDevice, newDeviceBytes(t))
		publishTrustVersion(t, repo, other.ID, 1)

		_, err := repo.TakeKeyPackage(ctx, user.ID, uuid.NewString(), 1)
		require.ErrorIs(t, err, repository.ErrDeviceNotFound)
		_, err = repo.TakeKeyPackage(ctx, user.ID, otherDevice, 1)
		require.ErrorIs(t, err, repository.ErrDeviceNotFound)
		_, err = repo.TakeKeyPackage(ctx, other.ID, deviceID, 1)
		require.ErrorIs(t, err, repository.ErrDeviceNotFound)
		_, err = repo.TakeKeyPackage(ctx, other.ID, otherDevice, 1)
		require.ErrorIs(t, err, repository.ErrKeyPackageNotFound)

		_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, otherDevice, 1))
		require.ErrorIs(t, err, repository.ErrDeviceNotFound)
		_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, other.ID, deviceID, 1))
		require.ErrorIs(t, err, repository.ErrDeviceNotFound)
	})

	t.Run("missing trust state fails closed", func(t *testing.T) {
		_, repo, user, login := newDeviceFixture(t)
		ctx := context.Background()
		deviceID := uuid.NewString()
		enrollDevice(t, repo, user.ID, login.ID, deviceID, newDeviceBytes(t))

		_, err := repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 1))
		require.ErrorIs(t, err, repository.ErrDeviceTrustNotFound)
		_, err = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
		require.ErrorIs(t, err, repository.ErrDeviceTrustNotFound)
	})

	t.Run("stale trust version rejects retries and take", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		old := newKeyPackageFor(t, user.ID, deviceID, 1)
		mustPublishKeyPackage(t, repo, old)

		_, err := repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 2))
		require.ErrorIs(t, err, repository.ErrKeyPackageStale)

		publishTrustVersion(t, repo, user.ID, 2)
		_, err = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
		require.ErrorIs(t, err, repository.ErrKeyPackageStale)
		_, err = repo.TakeKeyPackage(ctx, user.ID, deviceID, 2)
		require.ErrorIs(t, err, repository.ErrKeyPackageNotFound)
		_, err = repo.PublishKeyPackage(ctx, old)
		require.ErrorIs(t, err, repository.ErrKeyPackageStale)
		_, err = repo.PublishKeyPackage(ctx, &domain.KeyPackage{
			UserID: user.ID, DeviceID: deviceID, Reference: old.Reference, Wire: old.Wire,
			TrustVersion: 2, NotBefore: old.NotBefore, NotAfter: old.NotAfter,
		})
		require.ErrorIs(t, err, repository.ErrKeyPackageConflict)

		var wire []byte
		var consumedAt *time.Time
		require.NoError(t, pool.QueryRow(ctx, `SELECT wire, consumed_at FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
			user.ID, deviceID, old.Reference).Scan(&wire, &consumedAt))
		require.Equal(t, old.Wire, wire, "obsolete entries remain stored but unusable")
		require.Nil(t, consumedAt)

		fresh := newKeyPackageFor(t, user.ID, deviceID, 2)
		mustPublishKeyPackage(t, repo, fresh)
		taken, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 2)
		require.NoError(t, err)
		require.Equal(t, fresh.Wire, taken.Wire)
	})
}

func TestKeyPackages_RevokedDeviceFailsClosed(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	base := newKeyPackageFor(t, user.ID, deviceID, 1)
	mustPublishKeyPackage(t, repo, base)
	require.NoError(t, repo.RevokeDevice(ctx, user.ID, deviceID))

	_, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.ErrorIs(t, err, repository.ErrDeviceRevoked)
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 1))
	require.ErrorIs(t, err, repository.ErrDeviceRevoked)
	_, err = repo.PublishKeyPackage(ctx, base)
	require.ErrorIs(t, err, repository.ErrDeviceRevoked)

	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND consumed_at IS NULL AND wire IS NOT NULL`,
		user.ID, deviceID).Scan(&count))
	require.Equal(t, 1, count)
}

func TestKeyPackages_AtomicConcurrentTake(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base := newKeyPackageFor(t, user.ID, deviceID, 1)
	published := mustPublishKeyPackage(t, repo, base)

	const attempts = 8
	results := make([]error, attempts)
	wires := make([][]byte, attempts)
	var ready, wg sync.WaitGroup
	ready.Add(attempts)
	start := make(chan struct{})
	for i := range attempts {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			ready.Done()
			<-start
			var taken *domain.KeyPackage
			taken, results[index] = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
			if taken != nil {
				wires[index] = taken.Wire
			}
		}(i)
	}
	ready.Wait()
	close(start)
	wg.Wait()

	var successes, notFound int
	for i, err := range results {
		switch {
		case err == nil:
			successes++
			require.Equal(t, published.Wire, wires[i])
		case errors.Is(err, repository.ErrKeyPackageNotFound):
			notFound++
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, 1, successes, "only one concurrent take may receive the package")
	require.Equal(t, attempts-1, notFound)

	var wire []byte
	var consumedAt *time.Time
	require.NoError(t, pool.QueryRow(ctx, `SELECT wire, consumed_at FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		user.ID, deviceID, published.Reference).Scan(&wire, &consumedAt))
	require.Nil(t, wire)
	require.NotNil(t, consumedAt)
}

func TestKeyPackages_DirectDMLEnforcesImmutabilityAndLifetime(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	consumed := newKeyPackageFor(t, user.ID, deviceID, 1)
	publishedConsumed := mustPublishKeyPackage(t, repo, consumed)
	_, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	live := newKeyPackageFor(t, user.ID, deviceID, 1)
	publishedLive := mustPublishKeyPackage(t, repo, live)

	for name, query := range map[string]string{
		"reset consumed tombstone": `UPDATE mls_key_packages
SET consumed_at=NULL, wire=$4 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		"change consumed timestamp": `UPDATE mls_key_packages
SET consumed_at=consumed_at+interval '1 second'
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		"change consumed wire": `UPDATE mls_key_packages
SET wire=$4 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		"change reference": `UPDATE mls_key_packages
SET reference=$4 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		"change digest": `UPDATE mls_key_packages
SET wire_digest=$4 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		"change trust version": `UPDATE mls_key_packages
SET trust_version=trust_version+1 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		"change lifetime": `UPDATE mls_key_packages
SET not_after=not_after+interval '1 hour'
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
	} {
		t.Run(name, func(t *testing.T) {
			ref := publishedConsumed.Reference
			args := []any{user.ID, deviceID, ref}
			switch name {
			case "change reference":
				args = append(args, sha256Sum([]byte("new-ref-"+uuid.NewString())))
			case "change digest":
				args = append(args, bytes.Repeat([]byte{0xbb}, 32))
			case "reset consumed tombstone", "change consumed wire":
				args = append(args, publishedConsumed.Wire)
			}
			_, err := pool.Exec(ctx, query, args...)
			require.Error(t, err)
		})
	}

	_, err = pool.Exec(ctx, `UPDATE mls_key_packages SET wire=$4
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		user.ID, deviceID, publishedLive.Reference, []byte("mutated-wire"))
	require.Error(t, err, "unconsumed wire is immutable")
	_, err = pool.Exec(ctx, `UPDATE mls_key_packages SET not_before=not_before-interval '1 hour'
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		user.ID, deviceID, publishedLive.Reference)
	require.Error(t, err, "unconsumed metadata is immutable")

	now := time.Now().UTC().Truncate(time.Second)
	insertQuery := `INSERT INTO mls_key_packages
(user_id, device_id, reference, wire_digest, wire, trust_version, not_before, not_after, published_at)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, 1, $6, $7, clock_timestamp())`
	directInsert := func(notBefore, notAfter time.Time, digest, wire []byte) error {
		ref := sha256Sum([]byte("direct-ref-" + uuid.NewString()))
		if wire == nil {
			wire = []byte("direct-wire-" + uuid.NewString())
		}
		if digest == nil {
			digest = sha256Sum(wire)
		}
		_, err := pool.Exec(ctx, insertQuery, user.ID, deviceID, ref, digest, wire, notBefore, notAfter)
		return err
	}
	require.Error(t, directInsert(now.Add(-time.Minute), now.Add(48*time.Hour), bytes.Repeat([]byte{0}, 32), nil),
		"direct insert with wrong digest must fail")
	require.Error(t, directInsert(now.Add(2*time.Minute), now.Add(48*time.Hour), nil, nil),
		"direct insert with future not_before must fail")
	require.Error(t, directInsert(now.Add(-time.Hour), now.Add(23*time.Hour), nil, nil),
		"direct insert with less than 24h remaining must fail")
	tooLongStart := now.Add(-time.Hour)
	require.Error(t, directInsert(tooLongStart, tooLongStart.Add(validator.MaxKeyPackageLifetime+time.Second), nil, nil),
		"direct insert over 28 days must fail")
}

func TestKeyPackages_RuntimeRoleCannotDeleteTombstones(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	tombstone := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
	_, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	runtimeRepo := repository.NewSessionRepository(runtime)

	runtimePackage := newKeyPackageFor(t, user.ID, deviceID, 1)
	mustPublishKeyPackage(t, runtimeRepo, runtimePackage)
	taken, err := runtimeRepo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	require.Equal(t, runtimePackage.Wire, taken.Wire)

	_, err = runtime.Exec(ctx, `DELETE FROM mls_key_packages WHERE user_id=$1::uuid`, user.ID)
	require.Error(t, err, "runtime role must not erase consumed tombstones")

	var count, wireCount int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*), count(wire) FROM mls_key_packages
WHERE user_id=$1::uuid`, user.ID).Scan(&count, &wireCount))
	require.Equal(t, 2, count)
	require.Zero(t, wireCount)
	var storedReference []byte
	require.NoError(t, runtime.QueryRow(ctx, `SELECT reference FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		user.ID, deviceID, tombstone.Reference).Scan(&storedReference))
	require.Equal(t, tombstone.Reference, storedReference)
}

func seedKeyPackages(t *testing.T, pool *pgxpool.Pool, userID, deviceID string, trustVersion uint64, count int, publishedOffset string) {
	t.Helper()
	label := uuid.NewString()
	_, err := pool.Exec(context.Background(), `INSERT INTO mls_key_packages
(user_id, device_id, reference, wire_digest, wire, trust_version, not_before, not_after, published_at)
SELECT $1::uuid, $2::uuid,
       sha256(convert_to($3::text || '-ref-' || g::text, 'UTF8')),
       sha256(convert_to($3::text || '-wire-' || g::text, 'UTF8')),
       convert_to($3::text || '-wire-' || g::text, 'UTF8'),
       $4, clock_timestamp() - interval '1 hour',
       clock_timestamp() + interval '48 hours',
       clock_timestamp() + $5::text::interval
FROM generate_series(1, $6::int) g`,
		userID, deviceID, label, int64(trustVersion), publishedOffset, count)
	require.NoError(t, err)
}

func TestKeyPackages_PublicationBudgetPerDeviceConsumedObsoleteAndRetry(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	version := uint64(1)
	var last, lastPublished *domain.KeyPackage
	for i := range repository.MaxKeyPackagePublicationsPerDevice {
		if i == repository.MaxKeyPackagePublicationsPerDevice/2 {
			publishTrustVersion(t, repo, user.ID, 2)
			version = 2
		}
		keyPackage := newKeyPackageFor(t, user.ID, deviceID, version)
		published := mustPublishKeyPackage(t, repo, keyPackage)
		if i == repository.MaxKeyPackagePublicationsPerDevice-1 {
			last, lastPublished = keyPackage, published
			continue
		}
		_, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, version)
		require.NoError(t, err)
	}

	retried, err := repo.PublishKeyPackage(ctx, last)
	require.NoError(t, err, "exact eligible retry succeeds at the budget")
	require.Equal(t, lastPublished.PublishedAt, retried.PublishedAt)
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, version))
	require.ErrorIs(t, err, repository.ErrKeyPackagePublicationBudget, "65th publication is rejected")

	conflicting := *last
	conflicting.Wire = []byte("conflicting-wire-" + uuid.NewString())
	_, err = repo.PublishKeyPackage(ctx, &conflicting)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict, "conflicts still win over budget")

	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID).Scan(&count))
	require.Equal(t, repository.MaxKeyPackagePublicationsPerDevice, count, "rejected or retried rows are not stored")
}

func TestKeyPackages_PublicationBudgetPerUserAcrossDevicesAndIdentityStates(t *testing.T) {
	pool, repo, user, publisher := newKeyPackageFixture(t)
	ctx := context.Background()
	login := newLogin(t, repo, user.ID)
	seeds := make([]string, 8)
	for i := range seeds {
		seeds[i] = uuid.NewString()
		enrollDevice(t, repo, user.ID, login.ID, seeds[i], newDeviceBytes(t))
	}
	publishTrustVersion(t, repo, user.ID, 2)
	for i, deviceID := range seeds {
		version := uint64(2)
		if i%2 == 0 {
			version = 1
		}
		count := repository.MaxKeyPackagePublicationsPerDevice
		if i == len(seeds)-1 {
			count -= 2 // leave exactly two user-level slots
		}
		seedKeyPackages(t, pool, user.ID, deviceID, version, count, "-1 minute")
	}
	require.NoError(t, repo.RevokeDevice(ctx, user.ID, seeds[6]))
	require.NoError(t, repo.RevokeDevice(ctx, user.ID, seeds[7]))

	first := newKeyPackageFor(t, user.ID, publisher, 2)
	firstPublished := mustPublishKeyPackage(t, repo, first)
	second := uuid.NewString()
	enrollDevice(t, repo, user.ID, login.ID, second, newDeviceBytes(t))
	// The last user-level slot is shared even when different devices race.
	attempts := []*domain.KeyPackage{
		newKeyPackageFor(t, user.ID, publisher, 2),
		newKeyPackageFor(t, user.ID, second, 2),
	}
	var ready, wg sync.WaitGroup
	ready.Add(len(attempts))
	start := make(chan struct{})
	errs := make([]error, len(attempts))
	for i := range attempts {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			ready.Done()
			<-start
			_, errs[index] = repo.PublishKeyPackage(ctx, attempts[index])
		}(i)
	}
	ready.Wait()
	close(start)
	wg.Wait()
	admitted := 0
	for _, err := range errs {
		if err == nil {
			admitted++
		} else {
			require.ErrorIs(t, err, repository.ErrKeyPackagePublicationBudget)
		}
	}
	require.Equal(t, 1, admitted, "the final user slot is shared across devices")
	var total int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages WHERE user_id=$1::uuid`, user.ID).Scan(&total))
	require.Equal(t, repository.MaxKeyPackagePublicationsPerUser, total)

	retried, err := repo.PublishKeyPackage(ctx, first)
	require.NoError(t, err, "an eligible exact retry is allowed at the user-level cap")
	require.Equal(t, firstPublished.PublishedAt, retried.PublishedAt)
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, publisher, 2))
	require.ErrorIs(t, err, repository.ErrKeyPackagePublicationBudget,
		"512 recent rows across devices, trust versions and revoked devices exhaust the user budget")

	other := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, other))
	otherLogin := newLogin(t, repo, other.ID)
	otherDevice := uuid.NewString()
	enrollDevice(t, repo, other.ID, otherLogin.ID, otherDevice, newDeviceBytes(t))
	publishTrustVersion(t, repo, other.ID, 1)
	mustPublishKeyPackage(t, repo, newKeyPackageFor(t, other.ID, otherDevice, 1))
}

func TestKeyPackages_PublicationBudgetIgnoresRowsOlderThan24Hours(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	seedKeyPackages(t, pool, user.ID, deviceID, 1, repository.MaxKeyPackagePublicationsPerUser, "-25 hours")
	publishTrustVersion(t, repo, user.ID, 2)

	published := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 2))
	require.Equal(t, uint64(2), published.TrustVersion)
	var total int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID).Scan(&total))
	require.Equal(t, repository.MaxKeyPackagePublicationsPerUser+1, total)
}

func TestKeyPackages_PublicationBudgetConcurrentFinalSlot(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seedKeyPackages(t, pool, user.ID, deviceID, 1, repository.MaxKeyPackagePublicationsPerDevice-1, "-1 minute")
	publishTrustVersion(t, repo, user.ID, 2)

	const attempts = 8
	packages := make([]*domain.KeyPackage, attempts)
	errs := make([]error, attempts)
	for i := range attempts {
		packages[i] = newKeyPackageFor(t, user.ID, deviceID, 2)
	}
	var ready, wg sync.WaitGroup
	ready.Add(attempts)
	start := make(chan struct{})
	for i := range attempts {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			ready.Done()
			<-start
			_, errs[index] = repo.PublishKeyPackage(ctx, packages[index])
		}(i)
	}
	ready.Wait()
	close(start)
	wg.Wait()

	admitted := 0
	for _, err := range errs {
		switch {
		case err == nil:
			admitted++
		case errors.Is(err, repository.ErrKeyPackagePublicationBudget):
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, 1, admitted, "the per-user lock admits only the final slot")
	var recent, total int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
	count(*) FILTER (WHERE published_at >= clock_timestamp() - interval '24 hours'), count(*)
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid`,
		user.ID, deviceID).Scan(&recent, &total))
	require.Equal(t, repository.MaxKeyPackagePublicationsPerDevice, recent)
	require.Equal(t, repository.MaxKeyPackagePublicationsPerDevice, total)
}
