package repository

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

type pairProofFixture struct {
	repo         *SessionRepository
	scope        pairProofScope
	key, peerKey ed25519.PrivateKey
	peerSession  uuid.UUID
}

// Direct unit-only runs can deliberately lack PostgreSQL. Certified CI must
// provide the generated dedicated fixture, not silently report skipped tests.
// Compare database names rather than full DSNs: different users, options or
// host aliases do not guarantee isolation from another test package's TRUNCATE.
func pairProofFixtureConfig() (*pgxpool.Config, error) {
	dsn := os.Getenv("VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL")
	required := os.Getenv("VAULT_CHAT_TEST_PAIR_PROOF_REQUIRED") != ""
	if dsn == "" {
		if required {
			return nil, errors.New("required Auth pair-proof test database is missing")
		}
		return nil, nil
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid Auth pair-proof test database configuration")
	}
	database := cfg.ConnConfig.Database
	if !strings.HasSuffix(database, "_test") || (required && database != "auth_pair_proof_test") {
		return nil, errors.New("Auth pair-proof tests require a dedicated disposable database")
	}
	for _, name := range []string{"VAULT_CHAT_TEST_DATABASE_URL", "VAULT_CHAT_TEST_CHAT_DATABASE_URL", "VAULT_CHAT_TEST_MEDIA_DATABASE_URL", "VAULT_CHAT_TEST_CALLS_DATABASE_URL"} {
		if other := os.Getenv(name); other != "" {
			otherCfg, err := pgxpool.ParseConfig(other)
			if err != nil || otherCfg.ConnConfig.Database == database {
				return nil, errors.New("Auth pair-proof database is not isolated from another test database")
			}
		}
	}
	return cfg, nil
}

func TestPairProofFixtureConfig(t *testing.T) {
	for _, name := range []string{"VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL", "VAULT_CHAT_TEST_PAIR_PROOF_REQUIRED", "VAULT_CHAT_TEST_DATABASE_URL", "VAULT_CHAT_TEST_CHAT_DATABASE_URL", "VAULT_CHAT_TEST_MEDIA_DATABASE_URL", "VAULT_CHAT_TEST_CALLS_DATABASE_URL"} {
		t.Setenv(name, "")
	}
	cfg, err := pairProofFixtureConfig()
	require.NoError(t, err)
	require.Nil(t, cfg, "unit-only without a fixture")
	t.Setenv("VAULT_CHAT_TEST_PAIR_PROOF_REQUIRED", "1")
	_, err = pairProofFixtureConfig()
	require.Error(t, err, "certified CI must not skip missing fixture")
	t.Setenv("VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL", "postgres://auth@127.0.0.1:12345/auth_test?sslmode=disable")
	_, err = pairProofFixtureConfig()
	require.Error(t, err, "certified fixture must use its dedicated name")
	t.Setenv("VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL", "postgres://auth@127.0.0.1:12345/auth_pair_proof_test?sslmode=disable")
	t.Setenv("VAULT_CHAT_TEST_DATABASE_URL", "postgres://other@localhost:12345/auth_pair_proof_test?sslmode=disable&application_name=other")
	_, err = pairProofFixtureConfig()
	require.Error(t, err, "same database with a different DSN is not isolated")
	t.Setenv("VAULT_CHAT_TEST_DATABASE_URL", "postgres://auth@127.0.0.1:12345/auth_test?sslmode=disable")
	cfg, err = pairProofFixtureConfig()
	require.NoError(t, err)
	require.Equal(t, "auth_pair_proof_test", cfg.ConnConfig.Database)
	t.Setenv("VAULT_CHAT_TEST_PAIR_PROOF_REQUIRED", "")
	t.Setenv("VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL", "postgres://auth@127.0.0.1:12345/production?sslmode=disable")
	_, err = pairProofFixtureConfig()
	require.Error(t, err, "manual fixtures must also be disposable")
	t.Setenv("VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL", "postgres://auth@127.0.0.1:12345/vault_chat_auth_pair_proof_test?sslmode=disable")
	cfg, err = pairProofFixtureConfig()
	require.NoError(t, err)
	require.Equal(t, "vault_chat_auth_pair_proof_test", cfg.ConnConfig.Database)
}

func newPairProofFixture(t *testing.T) pairProofFixture {
	t.Helper()
	cfg, err := pairProofFixtureConfig()
	require.NoError(t, err)
	if cfg == nil {
		t.Skip("VAULT_CHAT_TEST_PAIR_PROOF_DATABASE_URL not set (unit-only run)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	require.NoError(t, Migrate(ctx, pool, migrations.AuthFS, "auth"))
	repo := NewSessionRepository(pool)
	create := func() (uuid.UUID, uuid.UUID, uuid.UUID, ed25519.PrivateKey) {
		u, d, s := uuid.New(), uuid.New(), uuid.New()
		name := "u" + u.String()[:8]
		require.NoError(t, NewUserRepository(pool).Create(ctx, &domain.User{ID: u.String(), Email: u.String() + "@example.com", Username: name, PasswordHash: "synthetic"}))
		t.Cleanup(func() {
			_, e := pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1::uuid`, u.String())
			require.NoError(t, e)
		})
		require.NoError(t, repo.Create(ctx, &domain.Session{ID: s.String(), UserID: u.String(), ExpiresAt: time.Now().Add(time.Hour)}))
		pub, key, e := ed25519.GenerateKey(nil)
		require.NoError(t, e)
		_, e = pool.Exec(ctx, `INSERT INTO devices(user_id,device_id,algorithm,public_key,enrolled_session_id) VALUES($1::uuid,$2::uuid,'ed25519',$3,$4::uuid)`, u.String(), d.String(), []byte(pub), s.String())
		require.NoError(t, e)
		_, e = repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: u.String(), Version: 1, ListWire: []byte("synthetic trust metadata")})
		require.NoError(t, e)
		return u, d, s, key
	}
	u, d, s, key := create()
	peer, pd, ps, peerKey := create()
	i := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Room: uuid.New(), Group: uuid.New(), OwnerUser: u, OwnerDevice: d, RecipientUser: peer, RecipientDevice: pd, OwnerTrust: 1, RecipientTrust: 1}
	return pairProofFixture{repo, pairProofScope{uuid.New(), u, s, i}, key, peerKey, ps}
}
func issueSignedPairProof(t *testing.T, f pairProofFixture) (pairProofScope, [32]byte, []byte) {
	t.Helper()
	out, err := f.repo.issuePairProof(context.Background(), f.scope)
	require.NoError(t, err)
	require.NotEqual(t, [32]byte{}, out.nonce)
	require.True(t, out.expiresAt.After(time.Now().Add(-time.Second)))
	scope := f.scope
	scope.intent = out.intent
	s, err := validator.CanonicalPairProofStatement(out.intent, out.nonce)
	require.NoError(t, err)
	return scope, out.nonce, ed25519.Sign(f.key, s)
}
func TestPairProofRepositoryAtomicReplayRollback(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	s, n, sig := issueSignedPairProof(t, f)
	hash := sha256.Sum256(n[:])
	var used *time.Time
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT used_at FROM mls_pair_proof_challenges WHERE challenge_hash=$1`, hash[:]).Scan(&used))
	require.Nil(t, used)
	abort := errors.New("synthetic rollback")
	err := f.repo.withPairProofAction(ctx, s, n, sig, func(tx pgx.Tx, i validator.PairProofIntent) error {
		_, e := tx.Exec(ctx, `UPDATE users SET username='pairrollback' WHERE id=$1::uuid`, i.OwnerUser.String())
		if e != nil {
			return e
		}
		return abort
	})
	require.ErrorIs(t, err, abort)
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT used_at FROM mls_pair_proof_challenges WHERE challenge_hash=$1`, hash[:]).Scan(&used))
	require.Nil(t, used)
	var name string
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT username FROM users WHERE id=$1::uuid`, f.scope.user.String()).Scan(&name))
	require.NotEqual(t, "pairrollback", name)
	var calls atomic.Int32
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			results <- f.repo.withPairProofAction(ctx, s, n, sig, func(tx pgx.Tx, i validator.PairProofIntent) error {
				calls.Add(1)
				_, e := tx.Exec(ctx, `UPDATE users SET username='paircommit' WHERE id=$1::uuid`, i.OwnerUser.String())
				return e
			})
		})
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e == nil {
			successes++
		} else {
			require.ErrorIs(t, e, errPairProofInvalid)
		}
	}
	require.Equal(t, 1, successes)
	require.Equal(t, int32(1), calls.Load())
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT used_at FROM mls_pair_proof_challenges WHERE challenge_hash=$1`, hash[:]).Scan(&used))
	require.NotNil(t, used)
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT username FROM users WHERE id=$1::uuid`, f.scope.user.String()).Scan(&name))
	require.Equal(t, "paircommit", name)
	_, err = f.repo.pool.Exec(ctx, `UPDATE mls_pair_proof_challenges SET used_at=NULL WHERE challenge_hash=$1`, hash[:])
	require.Error(t, err)
}
func TestPairProofRepositoryScopeFamilyAndRevocation(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	s, n, sig := issueSignedPairProof(t, f)
	called := false
	action := func(pgx.Tx, validator.PairProofIntent) error { called = true; return nil }
	changed := s
	changed.deployment = uuid.New()
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, changed, n, sig, action), errPairProofInvalid)
	changed = s
	changed.intent.Room = uuid.New()
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, changed, n, sig, action), errPairProofInvalid)
	changed = s
	changed.intent.Group = uuid.New()
	statement, err := validator.CanonicalPairProofStatement(changed.intent, n)
	require.NoError(t, err)
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, changed, n, ed25519.Sign(f.key, statement), action), errPairProofInvalid)
	other := uuid.New()
	require.NoError(t, f.repo.Create(ctx, &domain.Session{ID: other.String(), UserID: s.user.String(), ExpiresAt: time.Now().Add(time.Hour)}))
	changed = s
	changed.session = other
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, changed, n, sig, action), errPairProofInvalid)
	require.False(t, called)
	// Auth permits an older session ID in the same still-active rotated family.
	next := uuid.New()
	_, err = f.repo.Rotate(ctx, s.session.String(), &domain.Session{ID: next.String(), UserID: s.user.String(), ExpiresAt: time.Now().Add(time.Hour)}, 0)
	require.NoError(t, err)
	changed = s
	changed.session = next
	require.NoError(t, f.repo.withPairProofAction(ctx, changed, n, sig, action))
	require.True(t, called)
	f.scope.session = next
	s, n, sig = issueSignedPairProof(t, f)
	called = false
	require.NoError(t, f.repo.RevokeFamily(ctx, s.user.String(), next.String()))
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, s, n, sig, action), errPairProofInvalid)
	require.False(t, called)
}
func TestPairProofRepositoryBudgetExpiryAndTrust(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	s, n, sig := issueSignedPairProof(t, f)
	_, _, _ = issueSignedPairProof(t, f)
	_, err := f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofLimit)
	// Actual vault clock expiry without a sleep or rewriting immutable metadata:
	// insert a synthetic already-expired independently signed challenge fixture.
	expired := [32]byte{99}
	hash := sha256.Sum256(expired[:])
	digest, err := validator.PairProofIntentDigest(s.intent)
	require.NoError(t, err)
	_, err = f.repo.pool.Exec(ctx, `INSERT INTO mls_pair_proof_challenges(challenge_hash,actor_user_id,actor_device_id,family_id,deployment_id,intent_digest,operation,role,issued_at,expires_at) VALUES($1,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6,1,1,clock_timestamp()-interval '2 minutes',clock_timestamp()-interval '1 minute 1 second')`, hash[:], s.user.String(), s.intent.OwnerDevice.String(), s.intent.Family.String(), s.deployment.String(), digest[:])
	require.NoError(t, err)
	statement, err := validator.CanonicalPairProofStatement(s.intent, expired)
	require.NoError(t, err)
	action := func(pgx.Tx, validator.PairProofIntent) error { t.Error("invalid challenge executed"); return nil }
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, s, expired, ed25519.Sign(f.key, statement), action), errPairProofInvalid)
	_, err = f.repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: s.intent.RecipientUser.String(), Version: 2, ListWire: []byte("new trust"), LinkWire: []byte("link")})
	require.NoError(t, err)
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, s, n, sig, action), errPairProofInvalid)
	f.scope.intent.RecipientTrust = 2
	_, err = f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofLimit)
	require.NoError(t, f.repo.RevokeDevice(ctx, s.intent.RecipientUser.String(), s.intent.RecipientDevice.String()))
	_, err = f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofInvalid)
}
func TestPairProofRepositoryOppositeLockOrder(t *testing.T) {
	f := newPairProofFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	other := f.scope
	other.user, other.session = f.scope.intent.RecipientUser, f.peerSession
	other.intent.OwnerUser, other.intent.RecipientUser = other.intent.RecipientUser, other.intent.OwnerUser
	other.intent.OwnerDevice, other.intent.RecipientDevice = other.intent.RecipientDevice, other.intent.OwnerDevice
	var wg sync.WaitGroup
	result := make(chan error, 2)
	for _, s := range []pairProofScope{f.scope, other} {
		wg.Go(func() { _, err := f.repo.issuePairProof(ctx, s); result <- err })
	}
	wg.Wait()
	close(result)
	for err := range result {
		require.NoError(t, err)
	}
}

// Storage-only synthetic binding: exercise proof/ledger tuple admission and
// rollback, NOT real MLS artifacts or a server-verified manifest/ACK.
func TestPairProofRepositoryExactBoundLedgerStage(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	i := f.scope.intent
	ref := sha256.Sum256([]byte(uuid.NewString()))
	binding := sha256.Sum256([]byte(uuid.NewString()))
	manifest := sha256.Sum256([]byte("synthetic manifest"))
	now := time.Now()
	kp, err := f.repo.PublishKeyPackage(ctx, &domain.KeyPackage{UserID: i.RecipientUser.String(), DeviceID: i.RecipientDevice.String(), Reference: ref[:], Wire: []byte("synthetic KP, not MLS"), TrustVersion: 1, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour)})
	require.NoError(t, err)
	s, n, sig := issueSignedPairProof(t, f)
	require.NoError(t, f.repo.withPairProofAction(ctx, s, n, sig, func(tx pgx.Tx, i validator.PairProofIntent) error {
		var consumed time.Time
		if e := tx.QueryRow(ctx, `UPDATE mls_key_packages SET consumed_at=clock_timestamp(),wire=NULL,pair_delivery_binding_id=$4 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3 AND consumed_at IS NULL RETURNING consumed_at`, kp.UserID, kp.DeviceID, ref[:], binding[:]).Scan(&consumed); e != nil {
			return e
		}
		_, e := tx.Exec(ctx, `INSERT INTO mls_pair_deliveries(binding_id,room_id,group_id,owner_user_id,owner_device_id,recipient_user_id,recipient_device_id,owner_trust_version,recipient_trust_version,kp_reference,kp_wire_digest,bound_at,expires_at,phase) VALUES($1,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,1,1,$8,$9,$10,$11,'bound')`, binding[:], i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String(), ref[:], kp.WireDigest, consumed, consumed.Add(time.Hour))
		return e
	}))
	_, err = f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofInvalid)
	f.scope.intent.Operation = validator.PairProofPublish
	f.scope.intent.Binding = binding
	f.scope.intent.Reference = ref
	f.scope.intent.Manifest = manifest
	wrong := f.scope
	wrong.intent.Reference[0] ^= 1
	_, err = f.repo.issuePairProof(ctx, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	wrong = f.scope
	wrong.intent.Group = uuid.New()
	_, err = f.repo.issuePairProof(ctx, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	wrong = f.scope
	wrong.intent.Operation = validator.PairProofRead
	wrong.intent.Role = validator.PairProofRecipient
	wrong.user = i.RecipientUser
	wrong.session = f.peerSession
	_, err = f.repo.issuePairProof(ctx, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	s, n, sig = issueSignedPairProof(t, f)
	// Signature-shaped storage fixture only, NOT an actual owner manifest.
	require.NoError(t, f.repo.withPairProofAction(ctx, s, n, sig, func(tx pgx.Tx, _ validator.PairProofIntent) error {
		wire := []byte("synthetic artifact")
		_, e := tx.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='published',manifest_digest=$2,epoch=1,owner_signature=$3,published_at=clock_timestamp(),commit_length=octet_length($4::bytea),commit_digest=sha256($4::bytea),commit_wire=$4,welcome_length=octet_length($4::bytea),welcome_digest=sha256($4::bytea),welcome_wire=$4,tree_length=octet_length($4::bytea),tree_digest=sha256($4::bytea),tree_wire=$4 WHERE binding_id=$1`, binding[:], manifest[:], make([]byte, 64), wire)
		return e
	}))
	wrong = f.scope
	wrong.intent.Manifest[0] ^= 1
	_, err = f.repo.issuePairProof(ctx, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	wrong = f.scope
	wrong.intent.Operation = validator.PairProofBoundStatus
	wrong.intent.Manifest = [32]byte{}
	_, err = f.repo.issuePairProof(ctx, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	recipient := f.scope
	recipient.user = i.RecipientUser
	recipient.session = f.peerSession
	recipient.intent.Operation = validator.PairProofRead
	recipient.intent.Role = validator.PairProofRecipient
	challenge, err := f.repo.issuePairProof(ctx, recipient)
	require.NoError(t, err)
	recipient.intent = challenge.intent
	statement, err := validator.CanonicalPairProofStatement(recipient.intent, challenge.nonce)
	require.NoError(t, err)
	require.ErrorIs(t, f.repo.withPairProofAction(ctx, recipient, challenge.nonce, ed25519.Sign(f.key, statement), func(pgx.Tx, validator.PairProofIntent) error { t.Error("owner cannot prove recipient"); return nil }), errPairProofInvalid)
	var observed []byte
	require.NoError(t, f.repo.withPairProofAction(ctx, recipient, challenge.nonce, ed25519.Sign(f.peerKey, statement), func(tx pgx.Tx, i validator.PairProofIntent) error {
		return tx.QueryRow(ctx, `SELECT manifest_digest FROM mls_pair_deliveries WHERE binding_id=$1`, i.Binding[:]).Scan(&observed)
	}))
	require.Equal(t, manifest[:], observed)
}

// Storage-only synthetic binding helper. It uses the actual consumed marker
// and deferred ledger FK; the wire is not MLS and no ACK is authenticated.
func pairProofRaceKeyPackage(t *testing.T, f pairProofFixture) (*domain.KeyPackage, [32]byte) {
	t.Helper()
	ref := sha256.Sum256([]byte(uuid.NewString()))
	binding := sha256.Sum256([]byte(uuid.NewString()))
	now := time.Now()
	i := f.scope.intent
	kp, err := f.repo.PublishKeyPackage(context.Background(), &domain.KeyPackage{UserID: i.RecipientUser.String(), DeviceID: i.RecipientDevice.String(), Reference: ref[:], Wire: []byte("synthetic KP " + uuid.NewString()), TrustVersion: 1, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour)})
	require.NoError(t, err)
	return kp, binding
}

func pairProofRaceBind(ctx context.Context, tx pgx.Tx, i validator.PairProofIntent, kp *domain.KeyPackage, binding [32]byte, ttl time.Duration) error {
	var consumed time.Time
	if err := tx.QueryRow(ctx, `UPDATE mls_key_packages SET consumed_at=clock_timestamp(),wire=NULL,pair_delivery_binding_id=$4 WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3 AND consumed_at IS NULL RETURNING consumed_at`, kp.UserID, kp.DeviceID, kp.Reference, binding[:]).Scan(&consumed); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mls_pair_deliveries(binding_id,room_id,group_id,owner_user_id,owner_device_id,recipient_user_id,recipient_device_id,owner_trust_version,recipient_trust_version,kp_reference,kp_wire_digest,bound_at,expires_at,phase) VALUES($1,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,1,1,$8,$9,$10,$11,'bound')`, binding[:], i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String(), kp.Reference, kp.WireDigest, consumed, consumed.Add(ttl))
	return err
}

func TestPairProofRepositoryGlobalGroupTombstone(t *testing.T) {
	f := newPairProofFixture(t)
	ctx := context.Background()
	kp, binding := pairProofRaceKeyPackage(t, f)
	s, n, sig := issueSignedPairProof(t, f)
	require.NoError(t, f.repo.withPairProofAction(ctx, s, n, sig, func(tx pgx.Tx, i validator.PairProofIntent) error {
		return pairProofRaceBind(ctx, tx, i, kp, binding, 3*time.Second)
	}))
	cross := f.scope
	cross.intent.Room = uuid.New()
	_, err := f.repo.issuePairProof(ctx, cross)
	require.ErrorIs(t, err, errPairProofInvalid, "same group in another room")
	sameRoom := f.scope
	sameRoom.intent.Group = uuid.New()
	_, err = f.repo.issuePairProof(ctx, sameRoom)
	require.ErrorIs(t, err, errPairProofInvalid, "active room cannot start another group")
	unrelated := cross
	unrelated.intent.Group = uuid.New()
	_, err = f.repo.issuePairProof(ctx, unrelated)
	require.NoError(t, err, "unrelated room and group")
	// Use the actual database clock and legal expiry transition, not trigger
	// disabling or rewriting the immutable bound_at/expires_at fields.
	require.Eventually(t, func() bool {
		var expired bool
		return f.repo.pool.QueryRow(ctx, `SELECT clock_timestamp()>=expires_at FROM mls_pair_deliveries WHERE binding_id=$1`, binding[:]).Scan(&expired) == nil && expired
	}, 8*time.Second, 50*time.Millisecond)
	_, err = f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='expired',expired_at=clock_timestamp() WHERE binding_id=$1`, binding[:])
	require.NoError(t, err)
	_, err = f.repo.issuePairProof(ctx, cross)
	require.ErrorIs(t, err, errPairProofInvalid, "expired group remains globally burned")
	_, err = f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofInvalid, "expired group remains burned in original room")
	_, err = f.repo.issuePairProof(ctx, sameRoom)
	require.NoError(t, err, "expired room may bootstrap a different group")
	// Database-level barrier must reject even direct DML in a different room.
	kp2, binding2 := pairProofRaceKeyPackage(t, f)
	tx, err := f.repo.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	err = pairProofRaceBind(ctx, tx, cross.intent, kp2, binding2, time.Hour)
	var pgerr *pgconn.PgError
	require.ErrorAs(t, err, &pgerr)
	require.Equal(t, "23505", pgerr.Code)
	require.Equal(t, "mls_pair_deliveries_global_group_unique", pgerr.ConstraintName)
	require.NoError(t, tx.Rollback(ctx))
	var wire []byte
	var consumed *time.Time
	var marker []byte
	require.NoError(t, f.repo.pool.QueryRow(ctx, `SELECT wire,consumed_at,pair_delivery_binding_id FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, kp2.UserID, kp2.DeviceID, kp2.Reference).Scan(&wire, &consumed, &marker))
	require.Equal(t, kp2.Wire, wire)
	require.Nil(t, consumed)
	require.Nil(t, marker)
}

func TestPairProofRepositoryConcurrentCrossRoomGroupBind(t *testing.T) {
	a, b := newPairProofFixture(t), newPairProofFixture(t)
	// Different users and rooms take different advisory locks; only the global
	// database uniqueness fence can arbitrate simultaneous same-group bindings.
	b.scope.intent.Group = a.scope.intent.Group
	type candidate struct {
		f       pairProofFixture
		s       pairProofScope
		n       [32]byte
		sig     []byte
		kp      *domain.KeyPackage
		binding [32]byte
	}
	items := make([]candidate, 0, 2)
	for _, f := range []pairProofFixture{a, b} {
		kp, binding := pairProofRaceKeyPackage(t, f)
		s, n, sig := issueSignedPairProof(t, f)
		items = append(items, candidate{f, s, n, sig, kp, binding})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, c := range items {
		wg.Go(func() {
			results <- c.f.repo.withPairProofAction(ctx, c.s, c.n, c.sig, func(tx pgx.Tx, i validator.PairProofIntent) error {
				ready <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
				return pairProofRaceBind(ctx, tx, i, c.kp, c.binding, time.Hour)
			})
		})
	}
	for range 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Error("both independent transactions must reach binding")
		}
	}
	close(release)
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
			continue
		}
		var pgerr *pgconn.PgError
		require.ErrorAs(t, err, &pgerr)
		require.Equal(t, "23505", pgerr.Code)
		require.Equal(t, "mls_pair_deliveries_global_group_unique", pgerr.ConstraintName)
	}
	require.Equal(t, 1, wins)
	var count int
	require.NoError(t, a.repo.pool.QueryRow(ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE group_id=$1::uuid`, a.scope.intent.Group.String()).Scan(&count))
	require.Equal(t, 1, count)
	for _, c := range items {
		var wire, marker []byte
		var consumed, used *time.Time
		hash := sha256.Sum256(c.n[:])
		require.NoError(t, c.f.repo.pool.QueryRow(ctx, `SELECT wire,consumed_at,pair_delivery_binding_id FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, c.kp.UserID, c.kp.DeviceID, c.kp.Reference).Scan(&wire, &consumed, &marker))
		require.NoError(t, c.f.repo.pool.QueryRow(ctx, `SELECT used_at FROM mls_pair_proof_challenges WHERE challenge_hash=$1`, hash[:]).Scan(&used))
		if consumed == nil {
			require.Equal(t, c.kp.Wire, wire)
			require.Nil(t, marker)
			require.Nil(t, used, "losing transaction rolls back nonce consumption too")
		} else {
			require.Nil(t, wire)
			require.Equal(t, c.binding[:], marker)
			require.NotNil(t, used)
		}
	}
}
