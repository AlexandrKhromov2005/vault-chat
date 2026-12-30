package integration

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

// Storage-only fixture: synthetic opaque bytes are not valid MLS or device
// signatures. No server/API acceptance or product lifecycle is asserted here.
type pairLedgerFixture struct {
	pool                            *pgxpool.Pool
	repo                            *repository.SessionRepository
	kp                              *domain.KeyPackage
	owner, ownerDevice, room, group string
	binding                         []byte
}

func newPairLedgerFixture(t *testing.T) pairLedgerFixture {
	t.Helper()
	pool, repo, peer, peerDevice := newKeyPackageFixture(t)
	ctx := context.Background()
	owner := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, owner))
	login := newLogin(t, repo, owner.ID)
	ownerDevice := uuid.NewString()
	enrollDevice(t, repo, owner.ID, login.ID, ownerDevice, newDeviceBytes(t))
	publishTrustVersion(t, repo, owner.ID, 1)
	kp := mustPublishKeyPackage(t, repo, newKeyPackageFor(t, peer.ID, peerDevice, 1))
	return pairLedgerFixture{pool, repo, kp, owner.ID, ownerDevice, uuid.NewString(), uuid.NewString(), newDeviceBytes(t)}
}

// Direct DML deliberately exercises the migration guards; the production
// repository must additionally verify proof, current device/trust, room and
// session authorization before this transaction. No exported take API yet.
func (f pairLedgerFixture) bind(ctx context.Context, insert bool, digest []byte) error {
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var consumed time.Time
	err = tx.QueryRow(ctx, `UPDATE mls_key_packages SET consumed_at=clock_timestamp(),wire=NULL,pair_delivery_binding_id=$4
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3 AND consumed_at IS NULL AND retired_at IS NULL
RETURNING consumed_at`, f.kp.UserID, f.kp.DeviceID, f.kp.Reference, f.binding).Scan(&consumed)
	if err != nil {
		return err
	}
	if insert {
		_, err = tx.Exec(ctx, `INSERT INTO mls_pair_deliveries
(binding_id,room_id,group_id,owner_user_id,owner_device_id,recipient_user_id,recipient_device_id,
 owner_trust_version,recipient_trust_version,kp_reference,kp_wire_digest,bound_at,expires_at,phase)
VALUES ($1,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,1,1,$8,$9,$10,$11,'bound')`,
			f.binding, f.room, f.group, f.owner, f.ownerDevice, f.kp.UserID, f.kp.DeviceID,
			f.kp.Reference, digest, consumed, consumed.Add(time.Hour))
		if err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func TestPairDeliveryLedger_BoundConsumeIsAtomicAndLegacyCannotRetroclaim(t *testing.T) {
	f := newPairLedgerFixture(t)
	ctx := context.Background()
	// Deferred reverse FK rejects dangling bound consumption at commit.
	require.Error(t, f.bind(ctx, false, f.kp.WireDigest))
	wire, consumed, _ := keyPackageTombstoneState(t, f.pool, f.kp.UserID, f.kp.DeviceID, f.kp.Reference)
	require.Equal(t, f.kp.Wire, wire)
	require.Nil(t, consumed)
	// Wrong digest in the binding INSERT rolls back KP consumption and marker.
	require.Error(t, f.bind(ctx, true, bytes.Repeat([]byte{0x9a}, 32)))
	wire, consumed, _ = keyPackageTombstoneState(t, f.pool, f.kp.UserID, f.kp.DeviceID, f.kp.Reference)
	require.Equal(t, f.kp.Wire, wire)
	require.Nil(t, consumed)
	require.NoError(t, f.bind(ctx, true, f.kp.WireDigest))
	wire, consumed, _ = keyPackageTombstoneState(t, f.pool, f.kp.UserID, f.kp.DeviceID, f.kp.Reference)
	require.Nil(t, wire)
	require.NotNil(t, consumed)
	_, err := f.repo.TakeKeyPackage(ctx, f.kp.UserID, f.kp.DeviceID, 1)
	require.ErrorIs(t, err, repository.ErrKeyPackageNotFound)
	// A separate ordinary legacy take remains valid but can never be claimed.
	other := mustPublishKeyPackage(t, f.repo, newKeyPackageFor(t, f.kp.UserID, f.kp.DeviceID, 1))
	_, err = f.repo.TakeKeyPackage(ctx, other.UserID, other.DeviceID, 1)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE mls_key_packages SET pair_delivery_binding_id=$4
WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, other.UserID, other.DeviceID, other.Reference, newDeviceBytes(t))
	require.Error(t, err)

	// A second bootstrap for the same direct room cannot consume another KP.
	competing := f
	competing.kp = mustPublishKeyPackage(t, f.repo, newKeyPackageFor(t, f.kp.UserID, f.kp.DeviceID, 1))
	competing.binding = newDeviceBytes(t)
	competing.group = uuid.NewString()
	require.Error(t, competing.bind(ctx, true, competing.kp.WireDigest))
	wire, consumed, _ = keyPackageTombstoneState(t, f.pool, competing.kp.UserID, competing.kp.DeviceID, competing.kp.Reference)
	require.Equal(t, competing.kp.Wire, wire)
	require.Nil(t, consumed)
}

func TestPairDeliveryLedger_MailboxAndReceiptTransitionsRetainTombstones(t *testing.T) {
	f := newPairLedgerFixture(t)
	ctx := context.Background()
	require.NoError(t, f.bind(ctx, true, f.kp.WireDigest))
	_, err := f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='acknowledged',ack_digest=$2,recipient_signature=$3,acknowledged_at=clock_timestamp() WHERE binding_id=$1`,
		f.binding, newDeviceBytes(t), bytes.Repeat([]byte{1}, 64))
	require.Error(t, err, "ACK before published mailbox")
	commit, welcome, tree := []byte("synthetic commit"), []byte("synthetic welcome"), []byte("synthetic tree")
	manifest, ack := newDeviceBytes(t), newDeviceBytes(t)
	_, err = f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='published',manifest_digest=$2,epoch=1,owner_signature=$3,published_at=clock_timestamp(),
commit_length=octet_length($4::bytea),commit_digest=sha256($4::bytea),commit_wire=$4,
welcome_length=octet_length($5::bytea),welcome_digest=sha256($5::bytea),welcome_wire=$5,
tree_length=octet_length($6::bytea),tree_digest=sha256($6::bytea),tree_wire=$6 WHERE binding_id=$1`,
		f.binding, manifest, bytes.Repeat([]byte{2}, 64), commit, welcome, tree)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET welcome_wire=$2 WHERE binding_id=$1`, f.binding, []byte("changed"))
	require.Error(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='acknowledged',ack_digest=$2,recipient_signature=$3,acknowledged_at=clock_timestamp() WHERE binding_id=$1`, f.binding, ack, bytes.Repeat([]byte{3}, 64))
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET ack_digest=$2 WHERE binding_id=$1`, f.binding, newDeviceBytes(t))
	require.Error(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET commit_wire=NULL,welcome_wire=NULL,tree_wire=NULL,artifacts_purged_at=clock_timestamp() WHERE binding_id=$1`, f.binding)
	require.NoError(t, err)
	var phase string
	var storedManifest, storedAck, raw []byte
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT phase,manifest_digest,ack_digest,welcome_wire FROM mls_pair_deliveries WHERE binding_id=$1`, f.binding).Scan(&phase, &storedManifest, &storedAck, &raw))
	require.Equal(t, "acknowledged", phase)
	require.Equal(t, manifest, storedManifest)
	require.Equal(t, ack, storedAck)
	require.Nil(t, raw)
	_, err = f.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET welcome_wire=$2,artifacts_purged_at=NULL WHERE binding_id=$1`, f.binding, welcome)
	require.Error(t, err, "purged artifacts cannot be resurrected")
	// Account deletion cascades devices/KeyPackages, NOT the historical
	// delivery binding or receipt. The room remains blocked, even though
	// the recipient KP row no longer exists.
	_, err = f.pool.Exec(ctx, `DELETE FROM users WHERE id=$1::uuid`, f.kp.UserID)
	require.NoError(t, err)
	var kpCount int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM mls_key_packages WHERE user_id=$1::uuid`, f.kp.UserID).Scan(&kpCount))
	require.Zero(t, kpCount)
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT phase,manifest_digest,ack_digest,welcome_wire FROM mls_pair_deliveries WHERE binding_id=$1`, f.binding).Scan(&phase, &storedManifest, &storedAck, &raw))
	require.Equal(t, "acknowledged", phase)
	require.Equal(t, manifest, storedManifest)
	require.Equal(t, ack, storedAck)
	require.Nil(t, raw)
	_, err = f.pool.Exec(ctx, `DELETE FROM mls_pair_deliveries WHERE binding_id=$1`, f.binding)
	require.Error(t, err)
	_, err = f.pool.Exec(ctx, `TRUNCATE mls_pair_deliveries CASCADE`)
	require.Error(t, err, "even privileged structural DML cannot erase delivery tombstones")
}

func TestPairDeliveryLedger_CurrentTrustAndRuntimeDenial(t *testing.T) {
	f := newPairLedgerFixture(t)
	ctx := context.Background()
	// Active/current registered devices are structural defense-in-depth, not PoP.
	publishTrustVersion(t, f.repo, f.owner, 2)
	require.Error(t, f.bind(ctx, true, f.kp.WireDigest))
	wire, consumed, _ := keyPackageTombstoneState(t, f.pool, f.kp.UserID, f.kp.DeviceID, f.kp.Reference)
	require.Equal(t, f.kp.Wire, wire)
	require.Nil(t, consumed)
	// Reconciliation starts with broad table grants; disabled ledger must remain
	// denied after the actual runtime provisioning path in this disposable DB.
	require.NoError(t, migration.ProvisionRuntime(ctx, f.pool, "auth_app", "test-runtime-password"))
	cfg := f.pool.Config()
	cfg.ConnConfig.User = "auth_app"
	cfg.ConnConfig.Password = "test-runtime-password"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	for _, q := range []string{
		"SELECT * FROM mls_pair_deliveries LIMIT 1",
		"INSERT INTO mls_pair_deliveries DEFAULT VALUES",
		"UPDATE mls_pair_deliveries SET phase=phase",
		"DELETE FROM mls_pair_deliveries",
		"TRUNCATE mls_pair_deliveries",
		"SELECT * FROM mls_pair_proof_challenges LIMIT 1",
		"INSERT INTO mls_pair_proof_challenges DEFAULT VALUES",
		"UPDATE mls_pair_proof_challenges SET used_at=NULL",
		"DELETE FROM mls_pair_proof_challenges",
		"TRUNCATE mls_pair_proof_challenges",
	} {
		_, err := runtime.Exec(ctx, q)
		var pgerr *pgconn.PgError
		require.ErrorAs(t, err, &pgerr, q)
		require.Equal(t, "42501", pgerr.Code, q)
	}
	var anyColumn bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT has_any_column_privilege(current_user,'public.mls_pair_deliveries','SELECT,INSERT,UPDATE,REFERENCES')`).Scan(&anyColumn))
	require.False(t, anyColumn)
	// Existing legacy KP take remains usable and does not create any binding.
	taken, err := repository.NewSessionRepository(runtime).TakeKeyPackage(ctx, f.kp.UserID, f.kp.DeviceID, f.kp.TrustVersion)
	require.NoError(t, err)
	require.Equal(t, f.kp.Wire, taken.Wire)
	var marker []byte
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT pair_delivery_binding_id FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, f.kp.UserID, f.kp.DeviceID, f.kp.Reference).Scan(&marker))
	require.Nil(t, marker)
}
