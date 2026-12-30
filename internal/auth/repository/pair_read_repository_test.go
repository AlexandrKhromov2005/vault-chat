package repository

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func signedRead(t *testing.T, a ackFixture) (pairProofScope, [32]byte, []byte) {
	t.Helper()
	f := ackActorFixture(t, a.p, a.manifest)
	f.scope.intent.Operation = validator.PairProofRead
	return issueSignedPairProof(t, f)
}
func TestBoundPairReadExactRetainedReplayAndFreshRetry(t *testing.T) {
	a := newAckFixture(t, 48*time.Hour)
	ctx := context.Background()
	s, n, sig := signedRead(t, a)
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	out, e := a.p.f.repo.readBoundPairManifest(ctx, s, n, bad)
	require.ErrorIs(t, e, errPairProofInvalid)
	require.Equal(t, pairdelivery.ReadResponse{}, out)
	wrong := s
	wrong.intent.Group[15] ^= 1
	out, e = a.p.f.repo.readBoundPairManifest(ctx, wrong, n, sig)
	require.ErrorIs(t, e, errPairProofInvalid)
	require.Equal(t, pairdelivery.ReadResponse{}, out)
	assertTakeFixtureNonce(t, a.p.f, n, false)
	out, e = a.p.f.repo.readBoundPairManifest(ctx, s, n, sig)
	require.NoError(t, e)
	require.Equal(t, a.artifacts.commit, out.Artifacts.Commit)
	require.Equal(t, a.artifacts.welcome, out.Artifacts.Welcome)
	require.Equal(t, a.artifacts.tree, out.Artifacts.Tree)
	require.Equal(t, a.artifacts.ownerSignature, out.Artifacts.OwnerSignature[:])
	require.Equal(t, a.p.scope.WireDigest, out.KPWireDigest)
	require.Equal(t, a.p.scope.Binding, out.Intent.Binding)
	require.Equal(t, a.receipt.manifest, out.Intent.Manifest)
	require.Equal(t, uint64(1), out.Epoch)
	require.True(t, a.receipt.publishedAt.Equal(out.PublishedAt))
	require.True(t, a.receipt.expiresAt.Equal(out.ExpiresAt))
	assertTakeFixtureNonce(t, a.p.f, n, true)
	replay, e := a.p.f.repo.readBoundPairManifest(ctx, s, n, sig)
	require.ErrorIs(t, e, errPairProofInvalid)
	require.Equal(t, pairdelivery.ReadResponse{}, replay)
	s, n, sig = signedRead(t, a)
	fresh, e := a.p.f.repo.readBoundPairManifest(ctx, s, n, sig)
	require.NoError(t, e)
	require.Equal(t, out, fresh)
	assertTakeFixtureNonce(t, a.p.f, n, true)
	assertAckStillPublished(t, a)
}
func TestBoundPairReadBeforePublishAfterAckAndPurge(t *testing.T) {
	ctx := context.Background()
	p := newPublishFixture(t, 48*time.Hour)
	ps, pn, po, a, m := signedPublish(t, p, publishFixtureArtifacts("read stages"))
	f := ackActorFixture(t, p, m)
	f.scope.intent.Operation = validator.PairProofRead
	_, e := p.f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, e, errPairProofInvalid)
	receipt, e := p.f.repo.publishBoundPairManifest(ctx, ps, pn, po, a)
	require.NoError(t, e)
	af := ackFixture{p, receipt, m, a}
	s, n, sig := signedRead(t, af)
	as, an, outer, inner := signedAck(t, af)
	_, e = p.f.repo.acknowledgePairDelivery(ctx, as, an, outer, inner)
	require.NoError(t, e)
	out, e := p.f.repo.readBoundPairManifest(ctx, s, n, sig)
	require.ErrorIs(t, e, errPairProofInvalid)
	require.Equal(t, pairdelivery.ReadResponse{}, out)
	assertTakeFixtureNonce(t, p.f, n, false)
	_, e = p.f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, e, errPairProofInvalid)
	_, e = p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET commit_wire=NULL,welcome_wire=NULL,tree_wire=NULL,artifacts_purged_at=clock_timestamp() WHERE binding_id=$1`, p.scope.Binding[:])
	require.NoError(t, e)
	out, e = p.f.repo.readBoundPairManifest(ctx, s, n, sig)
	require.ErrorIs(t, e, errPairProofInvalid)
	require.Equal(t, pairdelivery.ReadResponse{}, out)
	assertTakeFixtureNonce(t, p.f, n, false)
}
func TestBoundPairReadRejectUnverifiedOwnerStorage(t *testing.T) {
	p := newPublishFixture(t, 48*time.Hour)
	ctx := context.Background()
	_, _, _, a, m := signedPublish(t, p, publishFixtureArtifacts("unverified owner read"))
	digest, e := validator.PairManifestDigest(m)
	require.NoError(t, e)
	_, e = p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='published',manifest_digest=$2,epoch=1,owner_signature=$3,published_at=clock_timestamp(),commit_length=$4,commit_digest=$5,commit_wire=$6,welcome_length=$7,welcome_digest=$8,welcome_wire=$9,tree_length=$10,tree_digest=$11,tree_wire=$12 WHERE binding_id=$1`, p.scope.Binding[:], digest[:], make([]byte, 64), int32(m.Commit.Size), m.Commit.Digest[:], a.commit, int32(m.Welcome.Size), m.Welcome.Digest[:], a.welcome, int32(m.Tree.Size), m.Tree.Digest[:], a.tree)
	require.NoError(t, e)
	s, n, sig := signedRead(t, ackFixture{p, pairPublishReceipt{}, m, a})
	out, e := p.f.repo.readBoundPairManifest(ctx, s, n, sig)
	require.ErrorIs(t, e, errPairProofInvalid)
	require.Equal(t, pairdelivery.ReadResponse{}, out)
	assertTakeFixtureNonce(t, p.f, n, false)
}
func TestBoundPairReadRevokedStaleExpired(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"owner-device", "recipient-device", "owner-trust", "recipient-family", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			life := 48 * time.Hour
			if kind == "expiry" {
				life = 24*time.Hour + 10*time.Second
			}
			a := newAckFixture(t, life)
			s, n, sig := signedRead(t, a)
			switch kind {
			case "owner-device":
				require.NoError(t, a.p.f.repo.RevokeDevice(ctx, s.intent.OwnerUser.String(), s.intent.OwnerDevice.String()))
			case "recipient-device":
				require.NoError(t, a.p.f.repo.RevokeDevice(ctx, s.intent.RecipientUser.String(), s.intent.RecipientDevice.String()))
			case "owner-trust":
				_, e := a.p.f.repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: s.intent.OwnerUser.String(), Version: 2, ListWire: []byte("new trust"), LinkWire: []byte("link")})
				require.NoError(t, e)
			case "recipient-family":
				require.NoError(t, a.p.f.repo.RevokeFamily(ctx, s.user.String(), s.session.String()))
			case "expiry":
				require.Eventually(t, func() bool {
					var expired bool
					return a.p.f.repo.pool.QueryRow(ctx, `SELECT clock_timestamp()>=expires_at FROM mls_pair_deliveries WHERE binding_id=$1`, a.p.scope.Binding[:]).Scan(&expired) == nil && expired
				}, 18*time.Second, 50*time.Millisecond)
			}
			out, e := a.p.f.repo.readBoundPairManifest(ctx, s, n, sig)
			require.ErrorIs(t, e, errPairProofInvalid)
			require.Equal(t, pairdelivery.ReadResponse{}, out)
			assertTakeFixtureNonce(t, a.p.f, n, false)
			assertAckStillPublished(t, a)
		})
	}
}
