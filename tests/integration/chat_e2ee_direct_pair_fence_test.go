package integration

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

const pairFenceMigration = "0012_e2ee_direct_pair_fence"

// Only in disposable integration DB: downgrade while the E2EE domain is
// empty, then restore exact schema after exercising a pre-fence legacy case.
// This never disables triggers on live data, and production does not use it.
func downPairFenceForLegacyFixture(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	down, err := migrations.ChatFS.ReadFile("chat/" + pairFenceMigration + ".down.sql")
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, string(down))
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `DELETE FROM schema_migrations WHERE version=$1`, pairFenceMigration+".up.sql")
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	t.Cleanup(func() {
		_, e := pool.Exec(context.Background(), `TRUNCATE rooms CASCADE`)
		require.NoError(t, e)
		require.NoError(t, migration.Apply(context.Background(), pool, migrations.ChatFS, "chat"))
	})
}

func TestChatE2EEDirectPairFenceImmutableRoomAndMembers(t *testing.T) {
	pool := newChatPool(t)
	ctx := context.Background()
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	a, b, c := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, a, b)
	require.NoError(t, err)
	same, err := repo.GetOrCreateEncryptedDirect(ctx, b, a)
	require.NoError(t, err)
	require.Equal(t, room.ID, same.ID)
	channel, err := repo.CreateChannel(ctx, a, "synthetic", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, a, b))
	for _, tc := range []struct {
		sql, msg string
		args     []any
	}{
		{`UPDATE rooms SET id=$2::uuid WHERE id=$1::uuid`, "E2EE direct pair identity is immutable", []any{room.ID, uuid.NewString()}},
		{`UPDATE rooms SET direct_user_low=LEAST($2::uuid,$3::uuid),direct_user_high=GREATEST($2::uuid,$3::uuid) WHERE id=$1::uuid`, "E2EE direct pair identity is immutable", []any{room.ID, a, c}},
		{`UPDATE rooms SET kind='channel',owner_id=$2::uuid,name='changed',direct_user_low=NULL,direct_user_high=NULL WHERE id=$1::uuid`, "E2EE direct pair identity is immutable", []any{room.ID, a}},
		{`DELETE FROM rooms WHERE id=$1::uuid`, "E2EE direct room cannot be deleted", []any{room.ID}},
		{`DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, "E2EE direct member cannot be deleted", []any{room.ID, b}},
		{`UPDATE room_members SET user_id=$3::uuid WHERE room_id=$1::uuid AND user_id=$2::uuid`, "E2EE direct member identity and ordinary role are immutable", []any{room.ID, b, c}},
		{`UPDATE room_members SET role='moderator' WHERE room_id=$1::uuid AND user_id=$2::uuid`, "E2EE direct member identity and ordinary role are immutable", []any{room.ID, b}},
		{`UPDATE room_members SET room_id=$3::uuid WHERE room_id=$1::uuid AND user_id=$2::uuid`, "E2EE direct member identity and ordinary role are immutable", []any{room.ID, b, channel.ID}},
		{`INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, "E2EE direct member must be an exact ordinary participant", []any{room.ID, c}},
		{`UPDATE room_members SET room_id=$3::uuid WHERE room_id=$1::uuid AND user_id=$2::uuid`, "membership cannot move into an E2EE direct room", []any{channel.ID, b, room.ID}},
	} {
		_, err := pool.Exec(ctx, tc.sql, tc.args...)
		require.ErrorContains(t, err, tc.msg)
	}
	out, err := svc.AuthorizePairRoom(ctx, a, room.ID, service.PairRoomAck, service.PairRoomRecipient)
	require.NoError(t, err)
	require.Equal(t, b, out.OwnerUserID)
	require.Equal(t, a, out.RecipientUserID)
	// Non-authorization room/member metadata and normal channel operations remain.
	_, err = pool.Exec(ctx, `UPDATE room_members SET joined_at=clock_timestamp() WHERE room_id=$1::uuid`, room.ID)
	require.NoError(t, err)
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, a, b))
	encChannel, err := repo.CreateEncryptedChannel(ctx, a, "encrypted channel", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, encChannel.ID, a, b))
	require.NoError(t, repo.RemoveChannelMember(ctx, encChannel.ID, a, b))
	plain, err := repo.GetOrCreateDirect(ctx, a, b)
	require.NoError(t, err)
	require.Equal(t, domain.Plain, plain.EncryptionMode)
}

func TestChatE2EEDirectPairFenceDeferredCompleteEnrollment(t *testing.T) {
	pool := newChatPool(t)
	ctx := context.Background()
	a, b := uuid.NewString(), uuid.NewString()
	for _, members := range []int{0, 1, 2} {
		id := uuid.NewString()
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, `INSERT INTO rooms(id,kind,encryption_mode,private,direct_user_low,direct_user_high) VALUES($1::uuid,'direct','e2ee_v1',true,LEAST($2::uuid,$3::uuid),GREATEST($2::uuid,$3::uuid))`, id, a, b)
		require.NoError(t, err)
		if members >= 1 {
			_, err = tx.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, id, a)
			require.NoError(t, err)
		}
		if members == 2 {
			_, err = tx.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, id, b)
			require.NoError(t, err)
		}
		err = tx.Commit(ctx)
		if members < 2 {
			require.ErrorContains(t, err, "E2EE direct room requires exactly both ordinary participants at commit")
		} else {
			require.NoError(t, err)
		}
		var count int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM rooms WHERE id=$1::uuid`, id).Scan(&count))
		if members < 2 {
			require.Zero(t, count)
		} else {
			require.Equal(t, 1, count)
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM room_members WHERE room_id=$1::uuid`, id).Scan(&count))
			require.Equal(t, 2, count)
		}
	}
}

func TestChatE2EEDirectPairFenceLegacyDirtyMigrationAndNonemptyDown(t *testing.T) {
	pool := newChatPool(t)
	downPairFenceForLegacyFixture(t, pool)
	ctx := context.Background()
	repo := repository.NewRoomRepository(pool)
	svc := service.NewService(repo)
	a, b, c := uuid.NewString(), uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, a, b)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, room.ID, b)
	require.NoError(t, err)
	_, err = svc.AuthorizePairRoom(ctx, a, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	require.ErrorContains(t, migration.Apply(ctx, pool, migrations.ChatFS, "chat"), "inconsistent E2EE direct pair membership")
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM room_members WHERE room_id=$1::uuid`, room.ID).Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version=$1`, pairFenceMigration+".up.sql").Scan(&count))
	require.Zero(t, count)
	_, err = pool.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, room.ID, c)
	require.NoError(t, err)
	_, err = svc.AuthorizePairRoom(ctx, a, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible, "wrong second member")
	_, err = pool.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1::uuid,$2::uuid)`, room.ID, b)
	require.NoError(t, err)
	require.ErrorContains(t, migration.Apply(ctx, pool, migrations.ChatFS, "chat"), "inconsistent E2EE direct pair membership")
	_, err = pool.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, room.ID, c)
	require.NoError(t, err)
	require.NoError(t, migration.Apply(ctx, pool, migrations.ChatFS, "chat"))
	out, err := svc.AuthorizePairRoom(ctx, a, room.ID, service.PairRoomTake, service.PairRoomOwner)
	require.NoError(t, err)
	require.Equal(t, b, out.PeerUserID)
	down, err := migrations.ChatFS.ReadFile("chat/" + pairFenceMigration + ".down.sql")
	require.NoError(t, err)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, string(down))
	require.ErrorContains(t, err, "cannot remove E2EE direct pair lifecycle fence while rooms exist")
	require.NoError(t, tx.Rollback(ctx))
	_, err = pool.Exec(ctx, `DELETE FROM rooms WHERE id=$1::uuid`, room.ID)
	require.ErrorContains(t, err, "E2EE direct room cannot be deleted")
}
func TestChatE2EEDirectPairFenceRuntimePrivilegesAndOrdinaryDML(t *testing.T) {
	pool := newChatPool(t)
	ctx := context.Background()
	const password = "synthetic-test-runtime-password"
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "chat_app", password))
	// Deliberately simulate a preexisting unsafe direct grant in this disposable
	// DB; reconciliation must revoke it rather than relying on default grants.
	_, err := pool.Exec(ctx, `GRANT TRUNCATE,TRIGGER ON rooms,room_members TO chat_app; GRANT TRUNCATE,TRIGGER ON rooms,room_members TO PUBLIC`)
	require.NoError(t, err)
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "chat_app", password))
	cfg := pool.Config()
	cfg.ConnConfig.User = "chat_app"
	cfg.ConnConfig.Password = password
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	for _, table := range []string{"public.rooms", "public.room_members"} {
		var bypass bool
		require.NoError(t, runtime.QueryRow(ctx, `SELECT has_table_privilege(current_user,$1,'TRUNCATE,TRIGGER')`, table).Scan(&bypass))
		require.False(t, bypass)
	}
	for _, sql := range []string{`TRUNCATE rooms CASCADE`, `TRUNCATE room_members CASCADE`} {
		_, err = runtime.Exec(ctx, sql)
		var pgerr *pgconn.PgError
		require.ErrorAs(t, err, &pgerr)
		require.Equal(t, "42501", pgerr.Code)
	}
	repo := repository.NewRoomRepository(runtime)
	a, b := uuid.NewString(), uuid.NewString()
	room, err := repo.GetOrCreateEncryptedDirect(ctx, a, b)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, `DELETE FROM rooms WHERE id=$1::uuid`, room.ID)
	require.ErrorContains(t, err, "E2EE direct room cannot be deleted")
	_, err = runtime.Exec(ctx, `DELETE FROM room_members WHERE room_id=$1::uuid AND user_id=$2::uuid`, room.ID, b)
	require.ErrorContains(t, err, "E2EE direct member cannot be deleted")
	channel, err := repo.CreateChannel(ctx, a, "runtime ordinary DML", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, a, b))
	require.NoError(t, repo.RemoveChannelMember(ctx, channel.ID, a, b))
}
