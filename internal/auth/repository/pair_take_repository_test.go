package repository

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

// Synthetic inventory only: no valid MLS wire, server ACK, or production data.
func takeFixturePackage(t *testing.T, f pairProofFixture, ref [32]byte, lifetime time.Duration) *domain.KeyPackage {
	t.Helper()
	now := time.Now()
	kp, err := f.repo.PublishKeyPackage(context.Background(), &domain.KeyPackage{UserID: f.scope.intent.RecipientUser.String(), DeviceID: f.scope.intent.RecipientDevice.String(), Reference: ref[:], Wire: []byte("synthetic KP " + uuid.NewString()), TrustVersion: f.scope.intent.RecipientTrust, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime)})
	require.NoError(t, err)
	return kp
}
func takeFixtureReference() [32]byte { return sha256.Sum256([]byte(uuid.NewString())) }

func assertTakeFixturePending(t *testing.T, f pairProofFixture, kp *domain.KeyPackage) {
	t.Helper()
	var wire, marker []byte
	var consumed, retired *time.Time
	require.NoError(t, f.repo.pool.QueryRow(context.Background(), `SELECT wire,consumed_at,retired_at,pair_delivery_binding_id FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, kp.UserID, kp.DeviceID, kp.Reference).Scan(&wire, &consumed, &retired, &marker))
	require.Equal(t, kp.Wire, wire)
	require.Nil(t, consumed)
	require.Nil(t, retired)
	require.Nil(t, marker)
}
func assertTakeFixtureNonce(t *testing.T, f pairProofFixture, nonce [32]byte, used bool) {
	t.Helper()
	hash := sha256.Sum256(nonce[:])
	var at *time.Time
	require.NoError(t, f.repo.pool.QueryRow(context.Background(), `SELECT used_at FROM mls_pair_proof_challenges WHERE challenge_hash=$1`, hash[:]).Scan(&at))
	require.Equal(t, used, at != nil)
}

func TestBoundPairTakeAtomicSelectionAndReplay(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	i := f.scope.intent
	// A zero ref is allowed by historical ordinary inventory but cannot enter
	// this new bound profile. Among eligible nonzero entries choose earliest.
	zero := takeFixturePackage(t, f, [32]byte{}, 35*time.Hour)
	long := takeFixturePackage(t, f, takeFixtureReference(), 48*time.Hour)
	short := takeFixturePackage(t, f, takeFixtureReference(), 36*time.Hour)
	s, n, sig := issueSignedPairProof(t, f)
	out, err := f.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
	require.NoError(t, err)
	require.NotEqual(t, [32]byte{}, out.binding)
	require.NotNil(t, out.keyPackage)
	require.Equal(t, short.Reference, out.keyPackage.Reference)
	require.Equal(t, short.Wire, out.keyPackage.Wire)
	digest := sha256.Sum256(short.Wire)
	require.Equal(t, digest[:], out.keyPackage.WireDigest)
	require.Equal(t, short.UserID, out.keyPackage.UserID)
	require.Equal(t, short.DeviceID, out.keyPackage.DeviceID)
	require.Equal(t, uint64(1), out.keyPackage.TrustVersion)
	require.NotNil(t, out.keyPackage.ConsumedAt)
	require.True(t, out.boundAt.Equal(*out.keyPackage.ConsumedAt))
	require.True(t, out.expiresAt.Equal(short.NotAfter.Add(-24*time.Hour)))
	require.True(t, out.expiresAt.After(out.boundAt))
	var wire, marker []byte
	var consumed *time.Time
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT wire,consumed_at,pair_delivery_binding_id FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, short.UserID, short.DeviceID, short.Reference).Scan(&wire, &consumed, &marker))
	require.Nil(t, wire)
	require.NotNil(t, consumed)
	require.True(t, out.boundAt.Equal(*consumed))
	require.Equal(t, out.binding[:], marker)
	var room, group, owner, ownerDevice, peer, peerDevice, phase string
	var ov, pv int64
	var ref, storedDigest []byte
	var storedBound, storedExpiry time.Time
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT room_id::text,group_id::text,owner_user_id::text,owner_device_id::text,recipient_user_id::text,recipient_device_id::text,owner_trust_version,recipient_trust_version,kp_reference,kp_wire_digest,bound_at,expires_at,phase FROM mls_pair_deliveries WHERE binding_id=$1`, out.binding[:]).Scan(&room, &group, &owner, &ownerDevice, &peer, &peerDevice, &ov, &pv, &ref, &storedDigest, &storedBound, &storedExpiry, &phase))
	require.Equal(t, []string{i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String(), "bound"}, []string{room, group, owner, ownerDevice, peer, peerDevice, phase})
	require.Equal(t, int64(1), ov)
	require.Equal(t, int64(1), pv)
	require.Equal(t, short.Reference, ref)
	require.Equal(t, digest[:], storedDigest)
	require.True(t, out.boundAt.Equal(storedBound))
	require.True(t, out.expiresAt.Equal(storedExpiry))
	assertTakeFixtureNonce(t, f, n, true)
	replay, err := f.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairTakeResult{}, replay)
	_, err = f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofInvalid)
	cross := f.scope
	cross.intent.Room = uuid.New()
	_, err = f.repo.issuePairProof(ctx, cross)
	require.ErrorIs(t, err, errPairProofInvalid)
	assertTakeFixturePending(t, f, long)
	assertTakeFixturePending(t, f, zero)
	// The separate legacy endpoint remains available, but cannot reissue the
	// bound package nor promote its own consumed package into this group.
	legacy, err := f.repo.TakeKeyPackage(ctx, zero.UserID, zero.DeviceID, 1)
	require.NoError(t, err)
	require.Equal(t, zero.Reference, legacy.Reference)
	require.Equal(t, zero.Wire, legacy.Wire)
}

func TestBoundPairTakeMissingRollbackAndExactRetry(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	s, n, sig := issueSignedPairProof(t, f)
	wrong := s
	wrong.intent.Operation = validator.PairProofPublish
	out, err := f.repo.takeBoundPairKeyPackage(ctx, wrong, n, sig)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairTakeResult{}, out)
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 1
	out, err = f.repo.takeBoundPairKeyPackage(ctx, s, n, badSig)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairTakeResult{}, out)
	out, err = f.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
	require.ErrorIs(t, err, ErrKeyPackageNotFound)
	require.Equal(t, pairTakeResult{}, out)
	assertTakeFixtureNonce(t, f, n, false)
	// Ordinary inventory's 24h minimum is stricter for a bound delivery: a
	// package with no positive post-reserve delivery interval cannot be taken.
	near := takeFixturePackage(t, f, takeFixtureReference(), 24*time.Hour+5*time.Second)
	require.Eventually(t, func() bool {
		var expired bool
		return f.repo.pool.QueryRow(ctx, `SELECT clock_timestamp()>=not_after-interval '24 hours' FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, near.UserID, near.DeviceID, near.Reference).Scan(&expired) == nil && expired
	}, 12*time.Second, 50*time.Millisecond)
	out, err = f.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
	require.ErrorIs(t, err, ErrKeyPackageNotFound)
	require.Equal(t, pairTakeResult{}, out)
	assertTakeFixtureNonce(t, f, n, false)
	assertTakeFixturePending(t, f, near)
	valid := takeFixturePackage(t, f, takeFixtureReference(), 72*time.Hour)
	out, err = f.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
	require.NoError(t, err)
	require.Equal(t, valid.Reference, out.keyPackage.Reference)
	require.True(t, out.expiresAt.Equal(out.boundAt.Add(24*time.Hour)))
	assertTakeFixtureNonce(t, f, n, true)
}

func TestBoundPairTakeRevokedAndStaleScope(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"owner-device", "peer-trust", "actor-family"} {
		t.Run(kind, func(t *testing.T) {
			f := newPairProofFixture(t)
			kp := takeFixturePackage(t, f, takeFixtureReference(), 48*time.Hour)
			s, n, sig := issueSignedPairProof(t, f)
			switch kind {
			case "owner-device":
				require.NoError(t, f.repo.RevokeDevice(ctx, s.intent.OwnerUser.String(), s.intent.OwnerDevice.String()))
			case "peer-trust":
				_, err := f.repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: s.intent.RecipientUser.String(), Version: 2, ListWire: []byte("new trust"), LinkWire: []byte("link")})
				require.NoError(t, err)
			case "actor-family":
				require.NoError(t, f.repo.RevokeFamily(ctx, s.user.String(), s.session.String()))
			}
			out, err := f.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairTakeResult{}, out)
			assertTakeFixtureNonce(t, f, n, false)
			assertTakeFixturePending(t, f, kp)
			var count int
			require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE group_id=$1::uuid`, s.intent.Group.String()).Scan(&count))
			require.Zero(t, count)
		})
	}
}

func TestBoundPairTakeConcurrentCrossRoomGroup(t *testing.T) {
	a, b := newPairProofFixture(t), newPairProofFixture(t)
	b.scope.intent.Group = a.scope.intent.Group
	type candidate struct {
		f   pairProofFixture
		kp  *domain.KeyPackage
		s   pairProofScope
		n   [32]byte
		sig []byte
	}
	items := make([]candidate, 0, 2)
	for _, f := range []pairProofFixture{a, b} {
		kp := takeFixturePackage(t, f, takeFixtureReference(), 48*time.Hour)
		s, n, sig := issueSignedPairProof(t, f)
		items = append(items, candidate{f, kp, s, n, sig})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	type result struct {
		idx int
		out pairTakeResult
		err error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for idx, c := range items {
		wg.Go(func() {
			<-start
			out, err := c.f.repo.takeBoundPairKeyPackage(ctx, c.s, c.n, c.sig)
			results <- result{idx, out, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	wins := 0
	for result := range results {
		c := items[result.idx]
		if result.err == nil {
			wins++
			require.Equal(t, c.kp.Reference, result.out.keyPackage.Reference)
			assertTakeFixtureNonce(t, c.f, c.n, true)
		} else {
			require.ErrorIs(t, result.err, errPairProofInvalid)
			require.Equal(t, pairTakeResult{}, result.out)
			assertTakeFixturePending(t, c.f, c.kp)
			assertTakeFixtureNonce(t, c.f, c.n, false)
		}
	}
	require.Equal(t, 1, wins)
	var count int
	require.NoError(t, a.repo.pool.QueryRow(ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE group_id=$1::uuid`, a.scope.intent.Group.String()).Scan(&count))
	require.Equal(t, 1, count)
}

func TestBoundPairTakeRecipientActiveBudget(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	// Seed only synthetic structural deliveries with real constraints enabled.
	// A new actor then tries the already-full recipient device's inventory.
	for range activePairDeliveryDeviceLimit {
		kp, binding := pairProofRaceKeyPackage(t, f)
		i := f.scope.intent
		i.Room = uuid.New()
		i.Group = uuid.New()
		tx, err := f.repo.pool.Begin(ctx)
		require.NoError(t, err)
		err = pairProofRaceBind(ctx, tx, i, kp, binding, time.Hour)
		if err != nil {
			_ = tx.Rollback(ctx)
		}
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))
	}
	other := newPairProofFixture(t)
	other.scope.intent.RecipientUser = f.scope.intent.RecipientUser
	other.scope.intent.RecipientDevice = f.scope.intent.RecipientDevice
	kp := takeFixturePackage(t, other, takeFixtureReference(), 48*time.Hour)
	s, n, sig := issueSignedPairProof(t, other)
	out, err := other.repo.takeBoundPairKeyPackage(ctx, s, n, sig)
	require.ErrorIs(t, err, errPairDeliveryLimit)
	require.Equal(t, pairTakeResult{}, out)
	assertTakeFixturePending(t, other, kp)
	assertTakeFixtureNonce(t, other, n, false)
}
