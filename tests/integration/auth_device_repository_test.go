package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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

func newDeviceBytes(t *testing.T, size int) []byte {
	t.Helper()
	raw := make([]byte, size)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return raw
}

func deviceChallenge(userID, sessionID, deviceID, audience string, publicKey, challenge []byte) *domain.DeviceChallenge {
	digest := sha256.Sum256(challenge)
	return &domain.DeviceChallenge{
		UserID: userID, SessionID: sessionID, DeviceID: deviceID,
		PublicKey: append([]byte(nil), publicKey...), ChallengeHash: digest[:], Audience: audience,
	}
}

func deviceEnrollment(userID, sessionID, deviceID, audience string, publicKey, challenge []byte) *domain.DeviceEnrollment {
	digest := sha256.Sum256(challenge)
	return &domain.DeviceEnrollment{
		UserID: userID, SessionID: sessionID, DeviceID: deviceID,
		PublicKey: append([]byte(nil), publicKey...), ChallengeHash: digest[:], Audience: audience,
	}
}

func newDeviceFixture(t *testing.T) (*pgxpool.Pool, *repository.SessionRepository, *domain.User, *domain.Session) {
	t.Helper()
	pool, repo, user := newSessionFixture(t)
	login := newLogin(t, repo, user.ID)
	return pool, repo, user, login
}

func enrollDevice(t *testing.T, repo *repository.SessionRepository, userID, sessionID, deviceID string, publicKey []byte) *domain.Device {
	t.Helper()
	ctx := context.Background()
	challenge := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
		userID, sessionID, deviceID, validator.DeviceEnrollmentAudience, publicKey, challenge,
	))
	require.NoError(t, err)
	device, err := repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		userID, sessionID, deviceID, validator.DeviceEnrollmentAudience, publicKey, challenge,
	))
	require.NoError(t, err)
	return device
}

func TestDeviceEnrollment_EnrollLookupRevokeAndPermanentRevocation(t *testing.T) {
	pool, repo, user, login := newDeviceFixture(t)
	ctx := context.Background()
	publicKey := newDeviceBytes(t, validator.DevicePublicKeySize)
	challenge := newDeviceBytes(t, validator.DeviceChallengeSize)
	deviceID := uuid.NewString()

	expiresAt, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, publicKey, challenge,
	))
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(5*time.Minute), expiresAt, 5*time.Second)

	// The raw challenge is never stored, only its SHA-256 hash.
	var byRaw, byHash int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM device_enrollment_challenges WHERE challenge_hash=$1`, challenge).Scan(&byRaw))
	require.Zero(t, byRaw)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM device_enrollment_challenges WHERE challenge_hash=$1`, sha256Sum(challenge)).Scan(&byHash))
	require.Equal(t, 1, byHash)

	req := deviceEnrollment(user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, publicKey, challenge)
	device, err := repo.CompleteDeviceEnrollment(ctx, req)
	require.NoError(t, err)
	require.Equal(t, user.ID, device.UserID)
	require.Equal(t, deviceID, device.DeviceID)
	require.Equal(t, publicKey, device.PublicKey)
	require.Equal(t, validator.DeviceAlgorithmEd25519, device.Algorithm)
	require.Nil(t, device.RevokedAt)
	require.False(t, device.EnrolledAt.IsZero())

	// Repeating the same completion is idempotent and creates no duplicate.
	retried, err := repo.CompleteDeviceEnrollment(ctx, req)
	require.NoError(t, err)
	require.Equal(t, device.DeviceID, retried.DeviceID)
	require.Equal(t, device.EnrolledAt, retried.EnrolledAt)
	require.Equal(t, device.PublicKey, retried.PublicKey)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM devices WHERE user_id=$1::uuid`, user.ID).Scan(&count))
	require.Equal(t, 1, count)

	got, err := repo.GetDevice(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, publicKey, got.PublicKey)

	other := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, other))
	_, err = repo.GetDevice(ctx, other.ID, deviceID)
	require.ErrorIs(t, err, repository.ErrDeviceNotFound)
	require.ErrorIs(t, repo.RevokeDevice(ctx, other.ID, deviceID), repository.ErrDeviceNotFound)

	// A device ID cannot change its key.
	newKey := newDeviceBytes(t, validator.DevicePublicKeySize)
	keyChallenge := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, newKey, keyChallenge,
	))
	require.NoError(t, err)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, newKey, keyChallenge,
	))
	require.ErrorIs(t, err, repository.ErrDeviceKeyConflict)
	got, err = repo.GetDevice(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, publicKey, got.PublicKey)

	duplicateID := uuid.NewString()
	duplicateChallenge := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, duplicateID, validator.DeviceEnrollmentAudience, publicKey, duplicateChallenge,
	))
	require.NoError(t, err)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, login.ID, duplicateID, validator.DeviceEnrollmentAudience, publicKey, duplicateChallenge,
	))
	require.ErrorIs(t, err, repository.ErrDeviceKeyConflict)
	_, err = repo.GetDevice(ctx, user.ID, duplicateID)
	require.ErrorIs(t, err, repository.ErrDeviceNotFound)

	require.NoError(t, repo.RevokeDevice(ctx, user.ID, deviceID))
	revoked, err := repo.GetDevice(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.NotNil(t, revoked.RevokedAt)
	require.WithinDuration(t, time.Now(), *revoked.RevokedAt, 5*time.Second)
	require.NoError(t, repo.RevokeDevice(ctx, user.ID, deviceID), "revocation is idempotent")
	again, err := repo.GetDevice(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.Equal(t, revoked.RevokedAt, again.RevokedAt)

	// Neither a new challenge nor a retry can bypass permanent revocation.
	retryChallenge := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, publicKey, retryChallenge,
	))
	require.NoError(t, err)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, publicKey, retryChallenge,
	))
	require.ErrorIs(t, err, repository.ErrDeviceRevoked)
	_, err = repo.CompleteDeviceEnrollment(ctx, req)
	require.ErrorIs(t, err, repository.ErrDeviceRevoked)

	// The database rejects key changes and un-revocation even outside the API.
	_, err = pool.Exec(ctx, `UPDATE devices SET public_key=$2 WHERE user_id=$1::uuid AND device_id=$3::uuid`,
		user.ID, newKey, deviceID)
	require.Error(t, err)
	_, err = pool.Exec(ctx, `UPDATE devices SET created_at=clock_timestamp() WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID)
	require.Error(t, err)
	_, err = pool.Exec(ctx, `UPDATE devices SET revoked_at=NULL WHERE user_id=$1::uuid AND device_id=$2::uuid`, user.ID, deviceID)
	require.Error(t, err)
}

func TestDeviceEnrollment_ChallengeBindingsExpiryAndReplay(t *testing.T) {
	pool, repo, user, login := newDeviceFixture(t)
	ctx := context.Background()
	other := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, other))
	otherLogin := newLogin(t, repo, other.ID)
	secondLogin := newLogin(t, repo, user.ID)
	deviceID := uuid.NewString()
	publicKey := newDeviceBytes(t, validator.DevicePublicKeySize)
	challenge := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, publicKey, challenge,
	))
	require.NoError(t, err)

	base := deviceEnrollment(user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, publicKey, challenge)
	cases := map[string]func(*domain.DeviceEnrollment){
		"other user":       func(e *domain.DeviceEnrollment) { e.UserID, e.SessionID = other.ID, otherLogin.ID },
		"other session":    func(e *domain.DeviceEnrollment) { e.SessionID = secondLogin.ID },
		"other device":     func(e *domain.DeviceEnrollment) { e.DeviceID = uuid.NewString() },
		"other public key": func(e *domain.DeviceEnrollment) { e.PublicKey = newDeviceBytes(t, validator.DevicePublicKeySize) },
		"other audience":   func(e *domain.DeviceEnrollment) { e.Audience = "other-audience" },
		"other challenge": func(e *domain.DeviceEnrollment) {
			e.ChallengeHash = sha256Sum(newDeviceBytes(t, validator.DeviceChallengeSize))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req := *base
			req.PublicKey = append([]byte(nil), base.PublicKey...)
			req.ChallengeHash = append([]byte(nil), base.ChallengeHash...)
			mutate(&req)
			_, err := repo.CompleteDeviceEnrollment(ctx, &req)
			require.ErrorIs(t, err, repository.ErrDeviceChallengeInvalid)
		})
	}
	var devices int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&devices))
	require.Zero(t, devices, "failed bindings must not enroll a device")

	device, err := repo.CompleteDeviceEnrollment(ctx, base)
	require.NoError(t, err)
	require.Equal(t, deviceID, device.DeviceID)
	// A second completion with the old proof is an idempotent retry, not a new enrollment.
	again, err := repo.CompleteDeviceEnrollment(ctx, base)
	require.NoError(t, err)
	require.Equal(t, deviceID, again.DeviceID)
	// Replaying the consumed challenge for a different device fails.
	replayed := *base
	replayed.DeviceID = uuid.NewString()
	replayed.ChallengeHash = append([]byte(nil), base.ChallengeHash...)
	_, err = repo.CompleteDeviceEnrollment(ctx, &replayed)
	require.ErrorIs(t, err, repository.ErrDeviceChallengeInvalid)

	// Only one outstanding challenge per session/device: issuing a new one invalidates the old.
	device2 := uuid.NewString()
	key2 := newDeviceBytes(t, validator.DevicePublicKeySize)
	challengeA := newDeviceBytes(t, validator.DeviceChallengeSize)
	challengeB := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, device2, validator.DeviceEnrollmentAudience, key2, challengeA,
	))
	require.NoError(t, err)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, device2, validator.DeviceEnrollmentAudience, key2, challengeB,
	))
	require.NoError(t, err)
	var rows int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM device_enrollment_challenges WHERE session_id=$1::uuid AND device_id=$2::uuid`,
		login.ID, device2).Scan(&rows))
	require.Equal(t, 1, rows)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, login.ID, device2, validator.DeviceEnrollmentAudience, key2, challengeA,
	))
	require.ErrorIs(t, err, repository.ErrDeviceChallengeInvalid)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, login.ID, device2, validator.DeviceEnrollmentAudience, key2, challengeB,
	))
	require.NoError(t, err)

	// Expired challenges are refused and pruned on the next issuance for the user.
	device3 := uuid.NewString()
	key3 := newDeviceBytes(t, validator.DevicePublicKeySize)
	challengeC := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, device3, validator.DeviceEnrollmentAudience, key3, challengeC,
	))
	require.NoError(t, err)
	digestC := sha256.Sum256(challengeC)
	_, err = pool.Exec(ctx, `UPDATE device_enrollment_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE challenge_hash=$1`, digestC[:])
	require.NoError(t, err)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, login.ID, device3, validator.DeviceEnrollmentAudience, key3, challengeC,
	))
	require.ErrorIs(t, err, repository.ErrDeviceChallengeInvalid)
	device4 := uuid.NewString()
	challengeD := newDeviceBytes(t, validator.DeviceChallengeSize)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, login.ID, device4, validator.DeviceEnrollmentAudience, key3, challengeD,
	))
	require.NoError(t, err)
	var expiredLeft int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM device_enrollment_challenges WHERE challenge_hash=$1`, digestC[:]).Scan(&expiredLeft))
	require.Zero(t, expiredLeft, "expired challenges are pruned")

	// Revoked sessions cannot obtain or consume a challenge.
	revokedLogin := newLogin(t, repo, user.ID)
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, revokedLogin.ID, uuid.NewString(), validator.DeviceEnrollmentAudience, key3, newDeviceBytes(t, validator.DeviceChallengeSize),
	))
	require.NoError(t, err)
	require.NoError(t, repo.RevokeFamily(ctx, user.ID, revokedLogin.ID))
	_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
		user.ID, revokedLogin.ID, uuid.NewString(), validator.DeviceEnrollmentAudience, key3, newDeviceBytes(t, validator.DeviceChallengeSize),
	))
	require.ErrorIs(t, err, repository.ErrSessionRevoked)
	_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
		user.ID, revokedLogin.ID, uuid.NewString(), validator.DeviceEnrollmentAudience, key3, newDeviceBytes(t, validator.DeviceChallengeSize),
	))
	require.ErrorIs(t, err, repository.ErrSessionRevoked)
}

func sha256Sum(data []byte) []byte {
	digest := sha256.Sum256(data)
	return digest[:]
}

func TestDeviceEnrollment_LimitAndConcurrentWrites(t *testing.T) {
	t.Run("maximum 16 active devices", func(t *testing.T) {
		pool, repo, user, login := newDeviceFixture(t)
		ctx := context.Background()
		for range repository.MaxDevicesPerUser {
			enrollDevice(t, repo, user.ID, login.ID, uuid.NewString(), newDeviceBytes(t, validator.DevicePublicKeySize))
		}
		extraID := uuid.NewString()
		extraKey := newDeviceBytes(t, validator.DevicePublicKeySize)
		extraChallenge := newDeviceBytes(t, validator.DeviceChallengeSize)
		_, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
			user.ID, login.ID, extraID, validator.DeviceEnrollmentAudience, extraKey, extraChallenge,
		))
		require.NoError(t, err)
		_, err = repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
			user.ID, login.ID, extraID, validator.DeviceEnrollmentAudience, extraKey, extraChallenge,
		))
		require.ErrorIs(t, err, repository.ErrDeviceLimit)

		var devices []string
		rows, err := pool.Query(ctx, `SELECT device_id::text FROM devices WHERE user_id=$1::uuid ORDER BY device_id`, user.ID)
		require.NoError(t, err)
		for rows.Next() {
			var id string
			require.NoError(t, rows.Scan(&id))
			devices = append(devices, id)
		}
		require.NoError(t, rows.Err())
		require.Len(t, devices, repository.MaxDevicesPerUser)
		require.NotContains(t, devices, extraID)

		require.NoError(t, repo.RevokeDevice(ctx, user.ID, devices[0]))
		device, err := repo.CompleteDeviceEnrollment(ctx, deviceEnrollment(
			user.ID, login.ID, extraID, validator.DeviceEnrollmentAudience, extraKey, extraChallenge,
		))
		require.NoError(t, err)
		require.Equal(t, extraID, device.DeviceID)
	})

	t.Run("concurrent same request is idempotent", func(t *testing.T) {
		pool, repo, user, login := newDeviceFixture(t)
		ctx := context.Background()
		deviceID := uuid.NewString()
		key := newDeviceBytes(t, validator.DevicePublicKeySize)
		challenge := newDeviceBytes(t, validator.DeviceChallengeSize)
		_, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
			user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, key, challenge,
		))
		require.NoError(t, err)
		req := deviceEnrollment(user.ID, login.ID, deviceID, validator.DeviceEnrollmentAudience, key, challenge)
		const attempts = 8
		errs := make([]error, attempts)
		var wg sync.WaitGroup
		for i := range attempts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = repo.CompleteDeviceEnrollment(ctx, req)
			}()
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		var count int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM devices WHERE user_id=$1::uuid`, user.ID).Scan(&count))
		require.Equal(t, 1, count)
	})

	t.Run("concurrent conflicting keys have one winner", func(t *testing.T) {
		_, repo, user, loginA := newDeviceFixture(t)
		ctx := context.Background()
		loginB := newLogin(t, repo, user.ID)
		deviceID := uuid.NewString()
		keyA := newDeviceBytes(t, validator.DevicePublicKeySize)
		keyB := newDeviceBytes(t, validator.DevicePublicKeySize)
		challengeA := newDeviceBytes(t, validator.DeviceChallengeSize)
		challengeB := newDeviceBytes(t, validator.DeviceChallengeSize)
		_, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
			user.ID, loginA.ID, deviceID, validator.DeviceEnrollmentAudience, keyA, challengeA,
		))
		require.NoError(t, err)
		_, err = repo.CreateDeviceChallenge(ctx, deviceChallenge(
			user.ID, loginB.ID, deviceID, validator.DeviceEnrollmentAudience, keyB, challengeB,
		))
		require.NoError(t, err)

		type result struct {
			device *domain.Device
			err    error
		}
		results := make([]result, 2)
		var wg sync.WaitGroup
		for i, req := range []*domain.DeviceEnrollment{
			deviceEnrollment(user.ID, loginA.ID, deviceID, validator.DeviceEnrollmentAudience, keyA, challengeA),
			deviceEnrollment(user.ID, loginB.ID, deviceID, validator.DeviceEnrollmentAudience, keyB, challengeB),
		} {
			wg.Add(1)
			go func(index int, request *domain.DeviceEnrollment) {
				defer wg.Done()
				results[index].device, results[index].err = repo.CompleteDeviceEnrollment(ctx, request)
			}(i, req)
		}
		wg.Wait()
		var successKey []byte
		var successes, conflicts int
		for _, result := range results {
			switch {
			case result.err == nil:
				successes++
				successKey = result.device.PublicKey
			case errors.Is(result.err, repository.ErrDeviceKeyConflict):
				conflicts++
			default:
				require.NoError(t, result.err)
			}
		}
		require.Equal(t, 1, successes)
		require.Equal(t, 1, conflicts)
		got, err := repo.GetDevice(ctx, user.ID, deviceID)
		require.NoError(t, err)
		require.Equal(t, successKey, got.PublicKey)
	})

	t.Run("concurrent revocations are idempotent", func(t *testing.T) {
		pool, repo, user, login := newDeviceFixture(t)
		ctx := context.Background()
		deviceID := uuid.NewString()
		enrollDevice(t, repo, user.ID, login.ID, deviceID, newDeviceBytes(t, validator.DevicePublicKeySize))
		const attempts = 8
		errs := make([]error, attempts)
		var wg sync.WaitGroup
		for i := range attempts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = repo.RevokeDevice(ctx, user.ID, deviceID)
			}()
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		var revokedAt *time.Time
		require.NoError(t, pool.QueryRow(ctx, `SELECT revoked_at FROM devices WHERE user_id=$1::uuid AND device_id=$2::uuid`,
			user.ID, deviceID).Scan(&revokedAt))
		require.NotNil(t, revokedAt)
	})

	t.Run("database outage returns dependency errors rather than domain errors", func(t *testing.T) {
		pool, repo, user, login := newDeviceFixture(t)
		ctx := context.Background()
		pool.Close()
		_, err := repo.CreateDeviceChallenge(ctx, deviceChallenge(
			user.ID, login.ID, uuid.NewString(), validator.DeviceEnrollmentAudience,
			newDeviceBytes(t, validator.DevicePublicKeySize), newDeviceBytes(t, validator.DeviceChallengeSize),
		))
		require.Error(t, err)
		require.NotErrorIs(t, err, repository.ErrDeviceChallengeInvalid)
		require.NotErrorIs(t, err, repository.ErrSessionRevoked)
		_, err = repo.GetDevice(ctx, user.ID, uuid.NewString())
		require.Error(t, err)
		require.NotErrorIs(t, err, repository.ErrDeviceNotFound)
		err = repo.RevokeDevice(ctx, user.ID, uuid.NewString())
		require.Error(t, err)
		require.NotErrorIs(t, err, repository.ErrDeviceNotFound)
	})
}

func TestDeviceEnrollment_RuntimeRole(t *testing.T) {
	pool, _, user, _ := newDeviceFixture(t)
	ctx := context.Background()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	cfg := pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	repo := repository.NewSessionRepository(runtime)
	login := newLogin(t, repo, user.ID)
	deviceID := uuid.NewString()
	key := newDeviceBytes(t, validator.DevicePublicKeySize)
	device := enrollDevice(t, repo, user.ID, login.ID, deviceID, key)
	require.Equal(t, deviceID, device.DeviceID)
	require.NoError(t, repo.RevokeDevice(ctx, user.ID, deviceID))
	got, err := repo.GetDevice(ctx, user.ID, deviceID)
	require.NoError(t, err)
	require.NotNil(t, got.RevokedAt)
	require.True(t, bytes.Equal(key, got.PublicKey))
}
