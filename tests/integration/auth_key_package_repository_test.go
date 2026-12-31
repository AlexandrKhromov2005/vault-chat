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
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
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

func keyPackageTombstoneState(
	t *testing.T, pool *pgxpool.Pool, userID, deviceID string, reference []byte,
) (wire []byte, consumedAt, retiredAt *time.Time) {
	t.Helper()
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT wire, consumed_at, retired_at
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
		userID, deviceID, reference).Scan(&wire, &consumedAt, &retiredAt))
	return wire, consumedAt, retiredAt
}

// seedHistoricalKeyPackage disables the single key-package guard trigger only
// inside this test transaction, inserts one deterministic historical fixture,
// and re-enables the trigger before commit. Production code never bypasses it.
func seedHistoricalKeyPackage(
	t *testing.T, pool *pgxpool.Pool, userID, deviceID string, trustVersion uint64,
	notBefore, notAfter, publishedAt time.Time, originalWire []byte, retiredAt *time.Time,
) *domain.KeyPackage {
	t.Helper()
	ctx := context.Background()
	keyPackage := &domain.KeyPackage{
		UserID: userID, DeviceID: deviceID,
		Reference:    sha256Sum([]byte("historical-ref-" + uuid.NewString())),
		WireDigest:   sha256Sum(originalWire),
		TrustVersion: trustVersion,
		NotBefore:    notBefore.UTC().Truncate(time.Microsecond),
		NotAfter:     notAfter.UTC().Truncate(time.Microsecond),
		PublishedAt:  publishedAt.UTC().Truncate(time.Microsecond),
		RetiredAt:    retiredAt,
	}
	var storedWire any = originalWire
	var storedRetiredAt any
	if retiredAt != nil {
		storedWire = nil
		storedRetiredAt = retiredAt.UTC().Truncate(time.Microsecond)
	} else {
		keyPackage.Wire = append([]byte(nil), originalWire...)
	}

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	// Historical fixtures are unbound: validate the reverse ledger foreign key
	// immediately in this transaction rather than queuing an event on this table.
	// PostgreSQL cannot re-enable the historical fixture's guard with deferred
	// trigger events pending. This only changes constraint timing, not validation.
	_, err = tx.Exec(ctx, `SET CONSTRAINTS mls_kp_pair_delivery_fk IMMEDIATE`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE mls_key_packages DISABLE TRIGGER mls_key_packages_guard`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO mls_key_packages
(user_id, device_id, reference, wire_digest, wire, trust_version,
 not_before, not_after, published_at, retired_at)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10)`,
		keyPackage.UserID, keyPackage.DeviceID, keyPackage.Reference, keyPackage.WireDigest,
		storedWire, int64(trustVersion), keyPackage.NotBefore, keyPackage.NotAfter,
		keyPackage.PublishedAt, storedRetiredAt)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE mls_key_packages ENABLE TRIGGER mls_key_packages_guard`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	return keyPackage
}

func seedExpiredKeyPackage(
	t *testing.T, pool *pgxpool.Pool, userID, deviceID string, trustVersion uint64,
) *domain.KeyPackage {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return seedHistoricalKeyPackage(t, pool, userID, deviceID, trustVersion,
		now.Add(-49*time.Hour), now.Add(-25*time.Hour), now.Add(-50*time.Hour),
		[]byte("expired-wire-"+uuid.NewString()), nil)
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

func TestKeyPackages_RetireKeepsCurrentAndConsumedUntouched(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()

	consumedBase := newKeyPackageFor(t, user.ID, deviceID, 1)
	consumed := mustPublishKeyPackage(t, repo, consumedBase)
	taken, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	require.Equal(t, consumed.Wire, taken.Wire)
	_, consumedAt, _ := keyPackageTombstoneState(t, pool, user.ID, deviceID, consumed.Reference)
	require.NotNil(t, consumedAt)

	live := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
	retired, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Zero(t, retired, "current live and consumed rows are not retired")

	wire, liveConsumedAt, liveRetiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, live.Reference)
	require.Equal(t, live.Wire, wire)
	require.Nil(t, liveConsumedAt)
	require.Nil(t, liveRetiredAt)
	wire, storedConsumedAt, storedRetiredAt := keyPackageTombstoneState(
		t, pool, user.ID, deviceID, consumed.Reference)
	require.Nil(t, wire)
	require.NotNil(t, storedConsumedAt)
	require.Nil(t, storedRetiredAt)

	require.NoError(t, repo.RevokeDevice(ctx, user.ID, deviceID))
	retired, err = repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, 1, retired, "revoked device's live package retires")
	wire, liveConsumedAt, liveRetiredAt = keyPackageTombstoneState(t, pool, user.ID, deviceID, live.Reference)
	require.Nil(t, wire)
	require.Nil(t, liveConsumedAt)
	require.NotNil(t, liveRetiredAt)
	wire, storedConsumedAt, storedRetiredAt = keyPackageTombstoneState(
		t, pool, user.ID, deviceID, consumed.Reference)
	require.Nil(t, wire)
	require.NotNil(t, storedConsumedAt)
	require.Nil(t, storedRetiredAt)

	retired, err = repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Zero(t, retired, "repeated retirement is a no-op")
}

func TestKeyPackages_RetireStaleAndExpiredRows(t *testing.T) {
	t.Run("strictly obsolete trust version", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		published := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
		publishTrustVersion(t, repo, user.ID, 2)

		retired, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Equal(t, 1, retired)

		var (
			storedReference []byte
			storedDigest    []byte
			storedTrust     int64
			storedNotBefore time.Time
			storedNotAfter  time.Time
			storedPublished time.Time
			storedWire      []byte
			storedConsumed  *time.Time
			storedRetiredAt *time.Time
		)
		require.NoError(t, pool.QueryRow(ctx, `SELECT reference, wire_digest, trust_version,
 not_before, not_after, published_at, wire, consumed_at, retired_at
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
			user.ID, deviceID, published.Reference).Scan(
			&storedReference, &storedDigest, &storedTrust, &storedNotBefore,
			&storedNotAfter, &storedPublished, &storedWire, &storedConsumed, &storedRetiredAt))
		require.Equal(t, published.Reference, storedReference)
		require.Equal(t, published.WireDigest, storedDigest)
		require.Equal(t, int64(1), storedTrust)
		require.True(t, published.NotBefore.Equal(storedNotBefore))
		require.True(t, published.NotAfter.Equal(storedNotAfter))
		require.True(t, published.PublishedAt.Equal(storedPublished))
		require.Nil(t, storedWire)
		require.Nil(t, storedConsumed)
		require.NotNil(t, storedRetiredAt)

		again, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Zero(t, again)
		_, _, afterRetiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, published.Reference)
		require.True(t, storedRetiredAt.Equal(*afterRetiredAt), "retired tombstone is immutable")
	})

	t.Run("actual expiry without touching live row", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		expired := seedExpiredKeyPackage(t, pool, user.ID, deviceID, 1)
		live := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))

		retired, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Equal(t, 1, retired)

		wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, expired.Reference)
		require.Nil(t, wire)
		require.Nil(t, consumedAt)
		require.NotNil(t, retiredAt)
		wire, consumedAt, retiredAt = keyPackageTombstoneState(t, pool, user.ID, deviceID, live.Reference)
		require.Equal(t, live.Wire, wire)
		require.Nil(t, consumedAt)
		require.Nil(t, retiredAt)

		again, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Zero(t, again)
	})
}

func TestKeyPackages_RetireBoundedBatchAndRepeatNoop(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	const seeded = repository.MaxKeyPackageRetirementBatch + 6
	seedKeyPackages(t, pool, user.ID, deviceID, 1, seeded, "-1 minute")
	publishTrustVersion(t, repo, user.ID, 2)

	retired, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, repository.MaxKeyPackageRetirementBatch, retired)

	var total, retiredCount, consumedCount, wireCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE retired_at IS NOT NULL),
 count(*) FILTER (WHERE consumed_at IS NOT NULL),
 count(wire)
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid`,
		user.ID, deviceID).Scan(&total, &retiredCount, &consumedCount, &wireCount))
	require.Equal(t, seeded, total)
	require.Equal(t, repository.MaxKeyPackageRetirementBatch, retiredCount)
	require.Zero(t, consumedCount)
	require.Equal(t, seeded-repository.MaxKeyPackageRetirementBatch, wireCount)

	retired, err = repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, seeded-repository.MaxKeyPackageRetirementBatch, retired)
	retired, err = repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Zero(t, retired)

	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE retired_at IS NOT NULL),
 count(*) FILTER (WHERE consumed_at IS NOT NULL),
 count(wire)
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid`,
		user.ID, deviceID).Scan(&total, &retiredCount, &consumedCount, &wireCount))
	require.Equal(t, seeded, total)
	require.Equal(t, seeded, retiredCount)
	require.Zero(t, consumedCount)
	require.Zero(t, wireCount)
}

func TestKeyPackages_RetiredReferenceAndDigestNotReusable(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	base := newKeyPackageFor(t, user.ID, deviceID, 1)
	published := mustPublishKeyPackage(t, repo, base)
	publishTrustVersion(t, repo, user.ID, 2)

	retired, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, 1, retired)

	sameReference := newKeyPackageFor(t, user.ID, deviceID, 2)
	sameReference.Reference = published.Reference
	_, err = repo.PublishKeyPackage(ctx, sameReference)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict,
		"retired reference cannot be reused under the current trust version")

	sameDigest := newKeyPackageFor(t, user.ID, deviceID, 2)
	sameDigest.Wire = published.Wire
	_, err = repo.PublishKeyPackage(ctx, sameDigest)
	require.ErrorIs(t, err, repository.ErrKeyPackageConflict,
		"retired wire digest uniqueness is unchanged")

	var total int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID).Scan(&total))
	require.Equal(t, 1, total)
	wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, published.Reference)
	require.Nil(t, wire)
	require.Nil(t, consumedAt)
	require.NotNil(t, retiredAt)
}

func TestKeyPackages_RetireDirectDMLGuards(t *testing.T) {
	t.Run("live row cannot be retired", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		live := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
		_, err := pool.Exec(ctx, `UPDATE mls_key_packages
SET retired_at=clock_timestamp(), wire=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
			user.ID, deviceID, live.Reference)
		require.Error(t, err)
		wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, live.Reference)
		require.Equal(t, live.Wire, wire)
		require.Nil(t, consumedAt)
		require.Nil(t, retiredAt)
	})

	t.Run("retirement timestamp cannot precede publication", func(t *testing.T) {
		pool, _, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		expired := seedExpiredKeyPackage(t, pool, user.ID, deviceID, 1)
		_, err := pool.Exec(ctx, `UPDATE mls_key_packages
SET retired_at=published_at - interval '1 second', wire=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
			user.ID, deviceID, expired.Reference)
		require.Error(t, err)
		wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, expired.Reference)
		require.Equal(t, expired.Wire, wire)
		require.Nil(t, consumedAt)
		require.Nil(t, retiredAt)
	})

	t.Run("terminal tombstones are immutable", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		consumedBase := newKeyPackageFor(t, user.ID, deviceID, 1)
		consumed := mustPublishKeyPackage(t, repo, consumedBase)
		_, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
		require.NoError(t, err)
		retiredBase := newKeyPackageFor(t, user.ID, deviceID, 1)
		retired := mustPublishKeyPackage(t, repo, retiredBase)
		publishTrustVersion(t, repo, user.ID, 2)
		count, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Equal(t, 1, count)

		_, consumedAt, _ := keyPackageTombstoneState(t, pool, user.ID, deviceID, consumed.Reference)
		_, _, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, retired.Reference)
		require.NotNil(t, consumedAt)
		require.NotNil(t, retiredAt)

		cases := []struct {
			name      string
			reference []byte
			query     string
			args      []any
		}{
			{"consumed switches to retired", consumed.Reference, `UPDATE mls_key_packages
SET consumed_at=NULL, retired_at=clock_timestamp(), wire=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, nil},
			{"consumed gains retired timestamp", consumed.Reference, `UPDATE mls_key_packages
SET retired_at=clock_timestamp()
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, nil},
			{"retired revives wire", retired.Reference, `UPDATE mls_key_packages
SET retired_at=NULL, wire=$4
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, []any{retiredBase.Wire}},
			{"retired switches to consumed", retired.Reference, `UPDATE mls_key_packages
SET consumed_at=clock_timestamp(), retired_at=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, nil},
			{"retired timestamp changes", retired.Reference, `UPDATE mls_key_packages
SET retired_at=retired_at+interval '1 second'
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, nil},
			{"retired restores wire", retired.Reference, `UPDATE mls_key_packages
SET wire=$4
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, []any{retiredBase.Wire}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				args := []any{user.ID, deviceID, tc.reference}
				args = append(args, tc.args...)
				_, err := pool.Exec(ctx, tc.query, args...)
				require.Error(t, err)
			})
		}

		wire, afterConsumedAt, afterRetiredAt := keyPackageTombstoneState(
			t, pool, user.ID, deviceID, consumed.Reference)
		require.Nil(t, wire)
		require.NotNil(t, afterConsumedAt)
		require.True(t, consumedAt.Equal(*afterConsumedAt))
		require.Nil(t, afterRetiredAt)
		wire, afterConsumedAt, afterRetiredAt = keyPackageTombstoneState(
			t, pool, user.ID, deviceID, retired.Reference)
		require.Nil(t, wire)
		require.Nil(t, afterConsumedAt)
		require.NotNil(t, afterRetiredAt)
		require.True(t, retiredAt.Equal(*afterRetiredAt))
	})
}

func TestKeyPackages_RetireValidationMissingTrustAndNewerVersion(t *testing.T) {
	t.Run("canonical identifiers and known device", func(t *testing.T) {
		_, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		cases := []struct {
			name     string
			userID   string
			deviceID string
		}{
			{"invalid user", "not-a-uuid", deviceID},
			{"noncanonical user", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", deviceID},
			{"invalid device", user.ID, "not-a-uuid"},
			{"noncanonical device", user.ID, "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				count, err := repo.RetireKeyPackages(ctx, tc.userID, tc.deviceID)
				require.Zero(t, count)
				require.ErrorIs(t, err, validator.ErrInvalidKeyPackage)
			})
		}
		count, err := repo.RetireKeyPackages(ctx, user.ID, uuid.NewString())
		require.Zero(t, count)
		require.ErrorIs(t, err, repository.ErrDeviceNotFound)
	})

	t.Run("missing trust is not inferred stale", func(t *testing.T) {
		pool, repo, user, login := newDeviceFixture(t)
		ctx := context.Background()
		deviceID := uuid.NewString()
		enrollDevice(t, repo, user.ID, login.ID, deviceID, newDeviceBytes(t))
		seedKeyPackages(t, pool, user.ID, deviceID, 1, 1, "-1 minute")
		var reference []byte
		require.NoError(t, pool.QueryRow(ctx, `SELECT reference FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID).Scan(&reference))

		count, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Zero(t, count)
		wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, reference)
		require.NotNil(t, wire)
		require.Nil(t, consumedAt)
		require.Nil(t, retiredAt)

		_, err = pool.Exec(ctx, `UPDATE mls_key_packages
SET retired_at=clock_timestamp(), wire=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
			user.ID, deviceID, reference)
		require.Error(t, err, "missing trust alone cannot qualify a live row for retirement")

		expired := seedExpiredKeyPackage(t, pool, user.ID, deviceID, 1)
		count, err = repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Equal(t, 1, count)
		wire, consumedAt, retiredAt = keyPackageTombstoneState(t, pool, user.ID, deviceID, expired.Reference)
		require.Nil(t, wire)
		require.Nil(t, consumedAt)
		require.NotNil(t, retiredAt)
	})

	t.Run("newer trust version is not stale", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		seedKeyPackages(t, pool, user.ID, deviceID, 2, 1, "-1 minute")
		var reference []byte
		require.NoError(t, pool.QueryRow(ctx, `SELECT reference FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID).Scan(&reference))

		count, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Zero(t, count)
		_, err = pool.Exec(ctx, `UPDATE mls_key_packages
SET retired_at=clock_timestamp(), wire=NULL
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`,
			user.ID, deviceID, reference)
		require.Error(t, err, "trust_version greater than current trust is not eligible")
		wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, reference)
		require.NotNil(t, wire)
		require.Nil(t, consumedAt)
		require.Nil(t, retiredAt)
	})
}

func TestKeyPackages_RetiredTombstoneStaysIneligible(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	retiredAt := now.Add(-2 * time.Hour)
	originalWire := []byte("historical-retired-wire-" + uuid.NewString())
	retired := seedHistoricalKeyPackage(t, pool, user.ID, deviceID, 1,
		now.Add(-time.Hour), now.Add(48*time.Hour), now.Add(-3*time.Hour),
		originalWire, &retiredAt)

	_, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.ErrorIs(t, err, repository.ErrKeyPackageNotFound,
		"retired row is never eligible even though its timestamps look current")

	for range repository.MaxKeyPackagesPerDevice {
		mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
	}
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 1))
	require.ErrorIs(t, err, repository.ErrKeyPackageLimit,
		"retired row does not count toward eligible cap")
	taken, err := repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	require.NoError(t, err)
	require.NotEqual(t, originalWire, taken.Wire)
	wire, consumedAt, storedRetiredAt := keyPackageTombstoneState(
		t, pool, user.ID, deviceID, retired.Reference)
	require.Nil(t, wire)
	require.Nil(t, consumedAt)
	require.NotNil(t, storedRetiredAt)
}

func TestKeyPackages_PublicationBudgetCountsRetiredRows(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	const recent = repository.MaxKeyPackagePublicationsPerDevice - 1
	seedKeyPackages(t, pool, user.ID, deviceID, 1, recent, "-1 minute")
	publishTrustVersion(t, repo, user.ID, 2)

	retired, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, recent, retired)

	current := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 2))
	require.Equal(t, uint64(2), current.TrustVersion)
	_, err = repo.PublishKeyPackage(ctx, newKeyPackageFor(t, user.ID, deviceID, 2))
	require.ErrorIs(t, err, repository.ErrKeyPackagePublicationBudget,
		"retired rows remain part of the rolling publication budget")

	var total, retiredCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE retired_at IS NOT NULL)
FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid`,
		user.ID, deviceID).Scan(&total, &retiredCount))
	require.Equal(t, repository.MaxKeyPackagePublicationsPerDevice, total)
	require.Equal(t, recent, retiredCount)
}

func TestKeyPackages_ConcurrentTakeAndRetireNeverReturnsRetiredWire(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base := newKeyPackageFor(t, user.ID, deviceID, 1)
	published := mustPublishKeyPackage(t, repo, base)

	var (
		ready, wg   sync.WaitGroup
		taken       *domain.KeyPackage
		takeErr     error
		revokeErr   error
		retireCount int
		retireErr   error
	)
	ready.Add(2)
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		ready.Done()
		<-start
		taken, takeErr = repo.TakeKeyPackage(ctx, user.ID, deviceID, 1)
	}()
	go func() {
		defer wg.Done()
		ready.Done()
		<-start
		revokeErr = repo.RevokeDevice(ctx, user.ID, deviceID)
		if revokeErr == nil {
			retireCount, retireErr = repo.RetireKeyPackages(ctx, user.ID, deviceID)
		}
	}()
	ready.Wait()
	close(start)
	wg.Wait()

	require.NoError(t, revokeErr)
	require.NoError(t, retireErr)
	wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, published.Reference)
	if takeErr == nil {
		require.NotNil(t, taken)
		require.Equal(t, published.Wire, taken.Wire)
		require.NotNil(t, consumedAt)
		require.Nil(t, retiredAt)
		require.Zero(t, retireCount)
	} else {
		require.ErrorIs(t, takeErr, repository.ErrDeviceRevoked)
		require.Equal(t, 1, retireCount)
		require.Nil(t, consumedAt)
		require.NotNil(t, retiredAt)
	}
	require.Nil(t, wire, "either terminal state clears the stored wire")
}

func TestKeyPackages_DownMigrationRetirementGuard(t *testing.T) {
	down, err := migrations.AuthFS.ReadFile("auth/0013_mls_key_package_retirement.down.sql")
	require.NoError(t, err)

	t.Run("refuses when retired rows exist", func(t *testing.T) {
		pool, repo, user, deviceID := newKeyPackageFixture(t)
		ctx := context.Background()
		published := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
		publishTrustVersion(t, repo, user.ID, 2)
		count, err := repo.RetireKeyPackages(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Equal(t, 1, count)

		_, err = pool.Exec(ctx, string(down))
		require.ErrorContains(t, err, "cannot roll back retired key package tombstones")
		wire, consumedAt, retiredAt := keyPackageTombstoneState(
			t, pool, user.ID, deviceID, published.Reference)
		require.Nil(t, wire)
		require.Nil(t, consumedAt)
		require.NotNil(t, retiredAt)
	})

	t.Run("restores 0011 definitions when no retired rows exist", func(t *testing.T) {
		pool, _, _, _ := newDeviceFixture(t)
		ctx := context.Background()
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, string(down))
		require.NoError(t, err)

		var hasRetired bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
WHERE table_schema='public' AND table_name='mls_key_packages' AND column_name='retired_at')`).Scan(&hasRetired))
		require.False(t, hasRetired)
		var indexDef string
		require.NoError(t, tx.QueryRow(ctx, `SELECT indexdef FROM pg_indexes
WHERE schemaname='public' AND indexname='mls_key_packages_eligible'`).Scan(&indexDef))
		require.NotContains(t, indexDef, "retired_at")
		var source string
		require.NoError(t, tx.QueryRow(ctx, `SELECT prosrc FROM pg_proc
WHERE proname='mls_key_packages_guard'`).Scan(&source))
		require.NotContains(t, source, "retired")
	})
}

func TestKeyPackages_RuntimeRetirementScopedToDevice(t *testing.T) {
	pool, repo, user, deviceID := newKeyPackageFixture(t)
	ctx := context.Background()
	otherDevice := uuid.NewString()
	login := newTestSession(user.ID, time.Hour)
	require.NoError(t, repo.Create(ctx, login))
	enrollDevice(t, repo, user.ID, login.ID, otherDevice, newDeviceBytes(t))
	target := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, deviceID, 1))
	other := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, user.ID, otherDevice, 1))
	publishTrustVersion(t, repo, user.ID, 2)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	runtimeRepo := repository.NewSessionRepository(runtime)
	count, err := runtimeRepo.RetireKeyPackages(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	wire, consumedAt, retiredAt := keyPackageTombstoneState(t, pool, user.ID, deviceID, target.Reference)
	require.Nil(t, wire)
	require.Nil(t, consumedAt)
	require.NotNil(t, retiredAt)
	wire, consumedAt, retiredAt = keyPackageTombstoneState(t, pool, user.ID, otherDevice, other.Reference)
	require.Equal(t, other.Wire, wire)
	require.Nil(t, consumedAt)
	require.Nil(t, retiredAt)
	_, err = runtime.Exec(ctx, `DELETE FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID)
	require.Error(t, err)
}
