package repository

import (
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

type ackFixture struct {
	p         publishFixture
	receipt   pairPublishReceipt
	manifest  validator.PairManifest
	artifacts pairPublishArtifacts
}

func newAckFixture(t *testing.T, lifetime time.Duration) ackFixture {
	t.Helper()
	p := newPublishFixture(t, lifetime)
	s, n, outer, a, m := signedPublish(t, p, publishFixtureArtifacts("ACK fixture"))
	receipt, err := p.f.repo.publishBoundPairManifest(context.Background(), s, n, outer, a)
	require.NoError(t, err)
	return ackFixture{p, receipt, m, a}
}
func ackActorFixture(t *testing.T, p publishFixture, m validator.PairManifest) pairProofFixture {
	t.Helper()
	f := p.f
	f.scope.user = p.scope.RecipientUser
	f.scope.session = f.peerSession
	f.key = f.peerKey
	f.scope.intent.Operation = validator.PairProofAck
	f.scope.intent.Role = validator.PairProofRecipient
	f.scope.intent.Binding = p.scope.Binding
	f.scope.intent.Reference = p.scope.Reference
	digest, err := validator.PairManifestDigest(m)
	require.NoError(t, err)
	f.scope.intent.Manifest = digest
	return f
}
func signedAck(t *testing.T, a ackFixture) (pairProofScope, [32]byte, []byte, []byte) {
	t.Helper()
	f := ackActorFixture(t, a.p, a.manifest)
	s, n, outer := issueSignedPairProof(t, f)
	statement, err := validator.CanonicalPairDeliveryAckStatement(a.manifest)
	require.NoError(t, err)
	return s, n, outer, ed25519.Sign(f.key, statement)
}
func assertAckStillPublished(t *testing.T, a ackFixture) {
	t.Helper()
	var phase string
	var digest, sig, commit, welcome, tree []byte
	var acked *time.Time
	require.NoError(t, a.p.f.repo.pool.QueryRow(context.Background(), `SELECT phase,ack_digest,recipient_signature,acknowledged_at,commit_wire,welcome_wire,tree_wire FROM mls_pair_deliveries WHERE binding_id=$1`, a.p.scope.Binding[:]).Scan(&phase, &digest, &sig, &acked, &commit, &welcome, &tree))
	require.Equal(t, "published", phase)
	require.Nil(t, digest)
	require.Nil(t, sig)
	require.Nil(t, acked)
	require.Equal(t, a.artifacts.commit, commit)
	require.Equal(t, a.artifacts.welcome, welcome)
	require.Equal(t, a.artifacts.tree, tree)
}

func TestBoundPairAckAtomicReceiptExactRetryAndPurge(t *testing.T) {
	a := newAckFixture(t, 48*time.Hour)
	ctx := context.Background()
	s, n, outer, inner := signedAck(t, a)
	assertAckStillPublished(t, a)
	out, err := a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.NoError(t, err)
	digest, err := validator.PairDeliveryAckDigest(a.manifest)
	require.NoError(t, err)
	require.Equal(t, a.p.scope.Binding, out.binding)
	require.Equal(t, a.receipt.manifest, out.manifest)
	require.Equal(t, digest, out.ackDigest)
	require.Equal(t, inner, out.recipientSignature[:])
	require.True(t, out.expiresAt.Equal(a.receipt.expiresAt))
	require.True(t, !out.acknowledgedAt.Before(a.receipt.publishedAt))
	assertTakeFixtureNonce(t, a.p.f, n, true)
	var phase string
	var manifest, ack, sig, ownerSig, commit, welcome, tree []byte
	var acked, published time.Time
	require.NoError(t, a.p.f.repo.pool.QueryRow(ctx, `SELECT phase,manifest_digest,ack_digest,recipient_signature,acknowledged_at,owner_signature,published_at,commit_wire,welcome_wire,tree_wire FROM mls_pair_deliveries WHERE binding_id=$1`, out.binding[:]).Scan(&phase, &manifest, &ack, &sig, &acked, &ownerSig, &published, &commit, &welcome, &tree))
	require.Equal(t, "acknowledged", phase)
	require.Equal(t, out.manifest[:], manifest)
	require.Equal(t, digest[:], ack)
	require.Equal(t, inner, sig)
	require.True(t, acked.Equal(out.acknowledgedAt))
	require.Equal(t, a.artifacts.ownerSignature, ownerSig)
	require.True(t, published.Equal(a.receipt.publishedAt))
	require.Equal(t, a.artifacts.commit, commit)
	require.Equal(t, a.artifacts.welcome, welcome)
	require.Equal(t, a.artifacts.tree, tree)
	replay, err := a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, replay)
	s, n, outer, inner = signedAck(t, a)
	retry, err := a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.NoError(t, err)
	require.Equal(t, out, retry)
	// Authorized storage-only purge after actual recipient signature receipt.
	// Exact retry must verify retained owner manifest and never restore bytes.
	_, err = a.p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET commit_wire=NULL,welcome_wire=NULL,tree_wire=NULL,artifacts_purged_at=clock_timestamp() WHERE binding_id=$1`, out.binding[:])
	require.NoError(t, err)
	s, n, outer, inner = signedAck(t, a)
	retry, err = a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.NoError(t, err)
	require.Equal(t, out, retry)
	var purged time.Time
	require.NoError(t, a.p.f.repo.pool.QueryRow(ctx, `SELECT commit_wire,welcome_wire,tree_wire,ack_digest,artifacts_purged_at FROM mls_pair_deliveries WHERE binding_id=$1`, out.binding[:]).Scan(&commit, &welcome, &tree, &ack, &purged))
	require.Nil(t, commit)
	require.Nil(t, welcome)
	require.Nil(t, tree)
	require.Equal(t, digest[:], ack)
	require.False(t, purged.IsZero())
}
func TestBoundPairAckRejectBeforePublishAndWrongRecipientStatement(t *testing.T) {
	ctx := context.Background()
	p := newPublishFixture(t, 48*time.Hour)
	ps, pn, po, a, m := signedPublish(t, p, publishFixtureArtifacts("before ACK"))
	recipient := ackActorFixture(t, p, m)
	_, err := recipient.repo.issuePairProof(ctx, recipient.scope)
	require.ErrorIs(t, err, errPairProofInvalid, "no published manifest")
	receipt, err := p.f.repo.publishBoundPairManifest(ctx, ps, pn, po, a)
	require.NoError(t, err)
	fixture := ackFixture{p, receipt, m, a}
	s, n, outer, inner := signedAck(t, fixture)
	statement, err := validator.CanonicalPairDeliveryAckStatement(m)
	require.NoError(t, err)
	out, err := p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, ed25519.Sign(p.f.key, statement))
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, out)
	wrong := m
	wrong.Scope.Group[15] ^= 1
	statement, err = validator.CanonicalPairDeliveryAckStatement(wrong)
	require.NoError(t, err)
	out, err = p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, ed25519.Sign(p.f.peerKey, statement))
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, out)
	manifestStatement, err := validator.CanonicalPairManifestStatement(m)
	require.NoError(t, err)
	out, err = p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, ed25519.Sign(p.f.peerKey, manifestStatement))
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, out)
	badOuter := append([]byte(nil), outer...)
	badOuter[0] ^= 1
	out, err = p.f.repo.acknowledgePairDelivery(ctx, s, n, badOuter, inner)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, out)
	wrongScope := s
	wrongScope.intent.Role = validator.PairProofOwner
	out, err = p.f.repo.acknowledgePairDelivery(ctx, wrongScope, n, outer, inner)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, out)
	assertTakeFixtureNonce(t, p.f, n, false)
	assertAckStillPublished(t, fixture)
	out, err = p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.NoError(t, err)
	require.Equal(t, s.intent.Manifest, out.manifest)
	assertTakeFixtureNonce(t, p.f, n, true)
}
func TestBoundPairAckRejectSignatureShapedUnverifiedOwnerManifest(t *testing.T) {
	p := newPublishFixture(t, 48*time.Hour)
	ctx := context.Background()
	_, _, _, a, m := signedPublish(t, p, publishFixtureArtifacts("unverified owner"))
	digest, err := validator.PairManifestDigest(m)
	require.NoError(t, err)
	// Storage-only fixture: structural constraints permit signature-shaped bytes.
	// This is NOT a successful PUBLISH action. A valid recipient signature must
	// never convert this unverified owner manifest into a delivery receipt.
	_, err = p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='published',manifest_digest=$2,epoch=1,owner_signature=$3,published_at=clock_timestamp(),commit_length=$4,commit_digest=$5,commit_wire=$6,welcome_length=$7,welcome_digest=$8,welcome_wire=$9,tree_length=$10,tree_digest=$11,tree_wire=$12 WHERE binding_id=$1`, p.scope.Binding[:], digest[:], make([]byte, 64), int32(m.Commit.Size), m.Commit.Digest[:], a.commit, int32(m.Welcome.Size), m.Welcome.Digest[:], a.welcome, int32(m.Tree.Size), m.Tree.Digest[:], a.tree)
	require.NoError(t, err)
	fixture := ackFixture{p, pairPublishReceipt{}, m, a}
	s, n, outer, inner := signedAck(t, fixture)
	out, err := p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairAckReceipt{}, out)
	assertTakeFixtureNonce(t, p.f, n, false)
	assertAckStillPublished(t, fixture)
}
func TestBoundPairAckConcurrentExactDeliveryReceipt(t *testing.T) {
	a := newAckFixture(t, 48*time.Hour)
	type candidate struct {
		s            pairProofScope
		n            [32]byte
		outer, inner []byte
	}
	items := make([]candidate, 0, 2)
	for range 2 {
		s, n, outer, inner := signedAck(t, a)
		items = append(items, candidate{s, n, outer, inner})
	}
	require.Equal(t, items[0].inner, items[1].inner)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := make(chan struct{})
	type result struct {
		idx int
		out pairAckReceipt
		err error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for idx, c := range items {
		wg.Go(func() {
			<-start
			out, err := a.p.f.repo.acknowledgePairDelivery(ctx, c.s, c.n, c.outer, c.inner)
			results <- result{idx, out, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var first pairAckReceipt
	count := 0
	for r := range results {
		require.NoError(t, r.err)
		if count == 0 {
			first = r.out
		} else {
			require.Equal(t, first, r.out)
		}
		count++
		assertTakeFixtureNonce(t, a.p.f, items[r.idx].n, true)
	}
	require.Equal(t, 2, count)
	var stored time.Time
	require.NoError(t, a.p.f.repo.pool.QueryRow(ctx, `SELECT acknowledged_at FROM mls_pair_deliveries WHERE binding_id=$1`, first.binding[:]).Scan(&stored))
	require.True(t, stored.Equal(first.acknowledgedAt))
}
func TestBoundPairAckRevokedStaleAndExpired(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"owner-device", "recipient-device", "owner-trust", "recipient-family", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			lifetime := 48 * time.Hour
			if kind == "expiry" {
				lifetime = 24*time.Hour + 10*time.Second
			}
			a := newAckFixture(t, lifetime)
			s, n, outer, inner := signedAck(t, a)
			switch kind {
			case "owner-device":
				require.NoError(t, a.p.f.repo.RevokeDevice(ctx, s.intent.OwnerUser.String(), s.intent.OwnerDevice.String()))
			case "recipient-device":
				require.NoError(t, a.p.f.repo.RevokeDevice(ctx, s.intent.RecipientUser.String(), s.intent.RecipientDevice.String()))
			case "owner-trust":
				_, err := a.p.f.repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: s.intent.OwnerUser.String(), Version: 2, ListWire: []byte("new trust"), LinkWire: []byte("link")})
				require.NoError(t, err)
			case "recipient-family":
				require.NoError(t, a.p.f.repo.RevokeFamily(ctx, s.user.String(), s.session.String()))
			case "expiry":
				require.Eventually(t, func() bool {
					var expired bool
					return a.p.f.repo.pool.QueryRow(ctx, `SELECT clock_timestamp()>=expires_at FROM mls_pair_deliveries WHERE binding_id=$1`, a.p.scope.Binding[:]).Scan(&expired) == nil && expired
				}, 18*time.Second, 50*time.Millisecond)
			}
			out, err := a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairAckReceipt{}, out)
			assertTakeFixtureNonce(t, a.p.f, n, false)
			assertAckStillPublished(t, a)
		})
	}
}
