package repository

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

type publishFixture struct {
	f     pairProofFixture
	take  pairTakeResult
	scope validator.PairManifestScope
}

func newPublishFixture(t *testing.T, lifetime time.Duration) publishFixture {
	t.Helper()
	f := newPairProofFixture(t)
	i := f.scope.intent
	kp := takeFixturePackage(t, f, takeFixtureReference(), lifetime)
	s, n, sig := issueSignedPairProof(t, f)
	out, err := f.repo.takeBoundPairKeyPackage(context.Background(), s, n, sig)
	require.NoError(t, err)
	require.Equal(t, kp.Reference, out.keyPackage.Reference)
	var ref, digest [32]byte
	copy(ref[:], kp.Reference)
	copy(digest[:], kp.WireDigest)
	return publishFixture{f, out, validator.PairManifestScope{Binding: out.binding, Room: i.Room, Group: i.Group, OwnerUser: i.OwnerUser, OwnerDevice: i.OwnerDevice, RecipientUser: i.RecipientUser, RecipientDevice: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust, Epoch: 1, Reference: ref, WireDigest: digest}}
}
func publishFixtureArtifacts(label string) pairPublishArtifacts {
	return pairPublishArtifacts{commit: []byte("synthetic Commit NOT MLS: " + label), welcome: []byte("synthetic Welcome NOT MLS: " + label), tree: []byte("synthetic RatchetTree NOT MLS: " + label)}
}
func signedPublish(t *testing.T, p publishFixture, a pairPublishArtifacts) (pairProofScope, [32]byte, []byte, pairPublishArtifacts, validator.PairManifest) {
	t.Helper()
	m, err := validator.BuildPairManifest(p.scope, a.commit, a.welcome, a.tree)
	require.NoError(t, err)
	statement, err := validator.CanonicalPairManifestStatement(m)
	require.NoError(t, err)
	digest, err := validator.PairManifestDigest(m)
	require.NoError(t, err)
	a.ownerSignature = ed25519.Sign(p.f.key, statement)
	f := p.f
	f.scope.intent.Operation = validator.PairProofPublish
	f.scope.intent.Binding = p.scope.Binding
	f.scope.intent.Reference = p.scope.Reference
	f.scope.intent.Manifest = digest
	s, n, outer := issueSignedPairProof(t, f)
	return s, n, outer, a, m
}
func assertPublishBound(t *testing.T, p publishFixture) {
	t.Helper()
	var phase string
	var digest, ack, commit, welcome, tree []byte
	var published *time.Time
	require.NoError(t, p.f.repo.pool.QueryRow(context.Background(), `SELECT phase,manifest_digest,ack_digest,commit_wire,welcome_wire,tree_wire,published_at FROM mls_pair_deliveries WHERE binding_id=$1`, p.scope.Binding[:]).Scan(&phase, &digest, &ack, &commit, &welcome, &tree, &published))
	require.Equal(t, "bound", phase)
	require.Nil(t, digest)
	require.Nil(t, ack)
	require.Nil(t, commit)
	require.Nil(t, welcome)
	require.Nil(t, tree)
	require.Nil(t, published)
}
func TestBoundPairPublishAtomicReceiptAndExactRetry(t *testing.T) {
	p := newPublishFixture(t, 48*time.Hour)
	ctx := context.Background()
	s, n, outer, a, m := signedPublish(t, p, publishFixtureArtifacts("one"))
	assertPublishBound(t, p)
	out, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
	require.NoError(t, err)
	require.Equal(t, p.scope.Binding, out.binding)
	require.Equal(t, s.intent.Manifest, out.manifest)
	require.True(t, out.expiresAt.Equal(p.take.expiresAt))
	require.False(t, out.publishedAt.IsZero())
	assertTakeFixtureNonce(t, p.f, n, true)
	var phase string
	var digest, sig, commit, welcome, tree, cd, wd, td, ack []byte
	var epoch, cl, wl, tl int64
	var published time.Time
	require.NoError(t, p.f.repo.pool.QueryRow(ctx, `SELECT phase,manifest_digest,epoch,owner_signature,published_at,commit_length,commit_digest,commit_wire,welcome_length,welcome_digest,welcome_wire,tree_length,tree_digest,tree_wire,ack_digest FROM mls_pair_deliveries WHERE binding_id=$1`, p.scope.Binding[:]).Scan(&phase, &digest, &epoch, &sig, &published, &cl, &cd, &commit, &wl, &wd, &welcome, &tl, &td, &tree, &ack))
	require.Equal(t, "published", phase)
	require.Equal(t, out.manifest[:], digest)
	require.Equal(t, int64(1), epoch)
	require.Equal(t, a.ownerSignature, sig)
	require.True(t, out.publishedAt.Equal(published))
	require.Equal(t, int64(m.Commit.Size), cl)
	require.Equal(t, m.Commit.Digest[:], cd)
	require.Equal(t, a.commit, commit)
	require.Equal(t, int64(m.Welcome.Size), wl)
	require.Equal(t, m.Welcome.Digest[:], wd)
	require.Equal(t, a.welcome, welcome)
	require.Equal(t, int64(m.Tree.Size), tl)
	require.Equal(t, m.Tree.Digest[:], td)
	require.Equal(t, a.tree, tree)
	require.Nil(t, ack)
	replay, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, replay)
	s, n, outer, a, _ = signedPublish(t, p, a)
	wrong := a
	wrong.commit = append([]byte(nil), a.commit...)
	wrong.commit[0] ^= 1
	retry, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, retry)
	assertTakeFixtureNonce(t, p.f, n, false)
	retry, err = p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
	require.NoError(t, err)
	require.Equal(t, out, retry)
	assertTakeFixtureNonce(t, p.f, n, true)
	f := p.f
	f.scope.intent = s.intent
	f.scope.intent.Manifest[0] ^= 1
	_, err = f.repo.issuePairProof(ctx, f.scope)
	require.ErrorIs(t, err, errPairProofInvalid, "changed manifest cannot obtain retry proof")
}
func TestBoundPairPublishRejectWrongOwnerDigestAndBounds(t *testing.T) {
	p := newPublishFixture(t, 48*time.Hour)
	ctx := context.Background()
	s, n, outer, a, m := signedPublish(t, p, publishFixtureArtifacts("wrong"))
	statement, err := validator.CanonicalPairManifestStatement(m)
	require.NoError(t, err)
	wrong := a
	wrong.ownerSignature = ed25519.Sign(p.f.peerKey, statement)
	out, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, out)
	wrong = a
	wrong.welcome = make([]byte, validator.MaxPairWelcomeBytes+1)
	out, err = p.f.repo.publishBoundPairManifest(ctx, s, n, outer, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, out)
	wrong = a
	wrong.tree = append([]byte(nil), a.tree...)
	wrong.tree[0] ^= 1
	out, err = p.f.repo.publishBoundPairManifest(ctx, s, n, outer, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, out)
	badOuter := append([]byte(nil), outer...)
	badOuter[0] ^= 1
	out, err = p.f.repo.publishBoundPairManifest(ctx, s, n, badOuter, a)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, out)
	assertTakeFixtureNonce(t, p.f, n, false)
	assertPublishBound(t, p)
	// A valid outer proof over an independently signed but wrong KP digest
	// still cannot publish: the exact consumed wire digest is server-derived.
	wrongScope := p.scope
	wrongScope.WireDigest[0] ^= 1
	wrongManifest, err := validator.BuildPairManifest(wrongScope, a.commit, a.welcome, a.tree)
	require.NoError(t, err)
	wrongStatement, err := validator.CanonicalPairManifestStatement(wrongManifest)
	require.NoError(t, err)
	wrongDigest, err := validator.PairManifestDigest(wrongManifest)
	require.NoError(t, err)
	f := p.f
	f.scope.intent = s.intent
	f.scope.intent.Manifest = wrongDigest
	ws, wn, wo := issueSignedPairProof(t, f)
	wrong = a
	wrong.ownerSignature = ed25519.Sign(p.f.key, wrongStatement)
	out, err = p.f.repo.publishBoundPairManifest(ctx, ws, wn, wo, wrong)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairPublishReceipt{}, out)
	assertTakeFixtureNonce(t, p.f, wn, false)
	assertPublishBound(t, p)
	out, err = p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
	require.NoError(t, err)
	require.Equal(t, s.intent.Manifest, out.manifest)
	assertTakeFixtureNonce(t, p.f, n, true)
}
func TestBoundPairPublishCompetingManifests(t *testing.T) {
	p := newPublishFixture(t, 48*time.Hour)
	type candidate struct {
		s     pairProofScope
		n     [32]byte
		outer []byte
		a     pairPublishArtifacts
	}
	items := make([]candidate, 0, 2)
	for _, label := range []string{"first", "second"} {
		s, n, outer, a, _ := signedPublish(t, p, publishFixtureArtifacts(label))
		items = append(items, candidate{s, n, outer, a})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := make(chan struct{})
	type result struct {
		idx int
		out pairPublishReceipt
		err error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for idx, c := range items {
		wg.Go(func() {
			<-start
			out, err := p.f.repo.publishBoundPairManifest(ctx, c.s, c.n, c.outer, c.a)
			results <- result{idx, out, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	wins := 0
	var winner result
	for r := range results {
		c := items[r.idx]
		if r.err == nil {
			wins++
			winner = r
			require.Equal(t, c.s.intent.Manifest, r.out.manifest)
			assertTakeFixtureNonce(t, p.f, c.n, true)
		} else {
			require.ErrorIs(t, r.err, errPairProofInvalid)
			require.Equal(t, pairPublishReceipt{}, r.out)
			assertTakeFixtureNonce(t, p.f, c.n, false)
		}
	}
	require.Equal(t, 1, wins)
	var digest, wire, ack []byte
	require.NoError(t, p.f.repo.pool.QueryRow(ctx, `SELECT manifest_digest,commit_wire,ack_digest FROM mls_pair_deliveries WHERE binding_id=$1`, p.scope.Binding[:]).Scan(&digest, &wire, &ack))
	require.Equal(t, winner.out.manifest[:], digest)
	require.Equal(t, items[winner.idx].a.commit, wire)
	require.Nil(t, ack)
}
func TestBoundPairPublishRevokedStaleAndExpired(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"owner-device", "peer-trust", "actor-family", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			lifetime := 48 * time.Hour
			if kind == "expiry" {
				lifetime = 24*time.Hour + 8*time.Second
			}
			p := newPublishFixture(t, lifetime)
			s, n, outer, a, _ := signedPublish(t, p, publishFixtureArtifacts(kind))
			switch kind {
			case "owner-device":
				require.NoError(t, p.f.repo.RevokeDevice(ctx, s.intent.OwnerUser.String(), s.intent.OwnerDevice.String()))
			case "peer-trust":
				_, err := p.f.repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: s.intent.RecipientUser.String(), Version: 2, ListWire: []byte("new trust"), LinkWire: []byte("link")})
				require.NoError(t, err)
			case "actor-family":
				require.NoError(t, p.f.repo.RevokeFamily(ctx, s.user.String(), s.session.String()))
			case "expiry":
				require.Eventually(t, func() bool {
					var expired bool
					return p.f.repo.pool.QueryRow(ctx, `SELECT clock_timestamp()>=expires_at FROM mls_pair_deliveries WHERE binding_id=$1`, p.scope.Binding[:]).Scan(&expired) == nil && expired
				}, 15*time.Second, 50*time.Millisecond)
			}
			out, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairPublishReceipt{}, out)
			assertTakeFixtureNonce(t, p.f, n, false)
			assertPublishBound(t, p)
		})
	}
}
func TestBoundPairPublishPurgedExactRetryNeverRehydrates(t *testing.T) {
	p := newPublishFixture(t, 48*time.Hour)
	ctx := context.Background()
	s, n, outer, a, _ := signedPublish(t, p, publishFixtureArtifacts("purge"))
	out, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
	require.NoError(t, err)
	// Storage-only fixture: signature-shaped synthetic ACK, explicitly NOT a
	// verified ACK or actual MLS acceptance. Exercise a legal terminal purge.
	ack := sha256.Sum256([]byte("synthetic ack"))
	_, err = p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='acknowledged',ack_digest=$2,recipient_signature=$3,acknowledged_at=clock_timestamp() WHERE binding_id=$1`, p.scope.Binding[:], ack[:], make([]byte, 64))
	require.NoError(t, err)
	_, err = p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET commit_wire=NULL,welcome_wire=NULL,tree_wire=NULL,artifacts_purged_at=clock_timestamp() WHERE binding_id=$1`, p.scope.Binding[:])
	require.NoError(t, err)
	s, n, outer, a, _ = signedPublish(t, p, a)
	retry, err := p.f.repo.publishBoundPairManifest(ctx, s, n, outer, a)
	require.NoError(t, err)
	require.Equal(t, out, retry)
	var phase string
	var commit, welcome, tree, storedAck []byte
	var purged time.Time
	require.NoError(t, p.f.repo.pool.QueryRow(ctx, `SELECT phase,commit_wire,welcome_wire,tree_wire,ack_digest,artifacts_purged_at FROM mls_pair_deliveries WHERE binding_id=$1`, p.scope.Binding[:]).Scan(&phase, &commit, &welcome, &tree, &storedAck, &purged))
	require.Equal(t, "acknowledged", phase)
	require.Nil(t, commit)
	require.Nil(t, welcome)
	require.Nil(t, tree)
	require.Equal(t, ack[:], storedAck)
	require.False(t, purged.IsZero())
}
