package repository

import (
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func statusActorFixture(t *testing.T, a ackFixture, role validator.PairProofRole) pairProofFixture {
	t.Helper()
	f := ackActorFixture(t, a.p, a.manifest)
	if role == validator.PairProofOwner {
		f.scope.user, f.scope.session, f.key = a.p.f.scope.user, a.p.f.scope.session, a.p.f.key
	}
	f.scope.intent.Role = role
	f.scope.intent.Operation = validator.PairProofManifestStatus
	return f
}

func assertManifestObservation(t *testing.T, a ackFixture, out pairManifestObservation, phase pairManifestPhase, ack *pairAckReceipt) {
	t.Helper()
	require.Equal(t, a.p.scope.Binding, out.binding)
	require.Equal(t, a.receipt.manifest, out.manifest)
	require.EqualValues(t, 1, out.epoch)
	require.Equal(t, phase, out.phase)
	require.True(t, a.receipt.publishedAt.Equal(out.publishedAt))
	require.True(t, a.receipt.expiresAt.Equal(out.expiresAt))
	require.False(t, out.observedAt.Before(out.publishedAt))
	require.True(t, out.observedAt.Before(out.expiresAt))
	require.Equal(t, ack, out.ack)
	if ack != nil {
		require.False(t, out.observedAt.Before(ack.acknowledgedAt))
	}
}

func TestBoundPairManifestStatusBothRolesPublishedAcknowledgedPurged(t *testing.T) {
	ctx := context.Background()
	a := newAckFixture(t, 48*time.Hour)
	check := func(phase pairManifestPhase, ack *pairAckReceipt) {
		t.Helper()
		for _, role := range []validator.PairProofRole{validator.PairProofOwner, validator.PairProofRecipient} {
			s, n, sig := issueSignedPairProof(t, statusActorFixture(t, a, role))
			out, err := a.p.f.repo.observePairManifest(ctx, s, n, sig)
			require.NoError(t, err)
			assertManifestObservation(t, a, out, phase, ack)
			assertTakeFixtureNonce(t, a.p.f, n, true)
			replay, err := a.p.f.repo.observePairManifest(ctx, s, n, sig)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairManifestObservation{}, replay)
		}
	}
	check(pairManifestPublished, nil)
	assertAckStillPublished(t, a)
	s, n, outer, inner := signedAck(t, a)
	ack, err := a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.NoError(t, err)
	check(pairManifestAcknowledged, &ack)
	var phase string
	var digest, recipientSig, commit, welcome, tree []byte
	var acknowledged, published time.Time
	require.NoError(t, a.p.f.repo.pool.QueryRow(ctx, `SELECT phase,ack_digest,recipient_signature,acknowledged_at,published_at,commit_wire,welcome_wire,tree_wire FROM mls_pair_deliveries WHERE binding_id=$1`,
		a.p.scope.Binding[:]).Scan(&phase, &digest, &recipientSig, &acknowledged, &published, &commit, &welcome, &tree))
	require.Equal(t, "acknowledged", phase)
	require.Equal(t, ack.ackDigest[:], digest)
	require.Equal(t, ack.recipientSignature[:], recipientSig)
	require.True(t, ack.acknowledgedAt.Equal(acknowledged) && a.receipt.publishedAt.Equal(published))
	require.Equal(t, a.artifacts.commit, commit)
	require.Equal(t, a.artifacts.welcome, welcome)
	require.Equal(t, a.artifacts.tree, tree)
	_, err = a.p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET commit_wire=NULL,welcome_wire=NULL,tree_wire=NULL,artifacts_purged_at=clock_timestamp() WHERE binding_id=$1`, a.p.scope.Binding[:])
	require.NoError(t, err)
	check(pairManifestAcknowledged, &ack)
	require.NoError(t, a.p.f.repo.pool.QueryRow(ctx, `SELECT commit_wire,welcome_wire,tree_wire,ack_digest,acknowledged_at FROM mls_pair_deliveries WHERE binding_id=$1`, a.p.scope.Binding[:]).Scan(&commit, &welcome, &tree, &digest, &acknowledged))
	require.Nil(t, commit)
	require.Nil(t, welcome)
	require.Nil(t, tree)
	require.Equal(t, ack.ackDigest[:], digest)
	require.True(t, ack.acknowledgedAt.Equal(acknowledged))
}

func TestBoundPairManifestStatusExactProofScopeRollback(t *testing.T) {
	ctx := context.Background()
	a := newAckFixture(t, 48*time.Hour)
	s, n, sig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofOwner))
	for _, change := range []struct {
		name string
		edit func(*pairProofScope)
	}{
		{"role", func(p *pairProofScope) { p.intent.Role = validator.PairProofRecipient }},
		{"operation", func(p *pairProofScope) { p.intent.Operation = validator.PairProofPublish }},
		{"actor", func(p *pairProofScope) { p.user = p.intent.RecipientUser }},
		{"session", func(p *pairProofScope) { p.session = a.p.f.peerSession }},
		{"family", func(p *pairProofScope) { p.intent.Family = uuid.New() }},
		{"deployment", func(p *pairProofScope) { p.deployment = uuid.New() }},
		{"room", func(p *pairProofScope) { p.intent.Room = uuid.New() }},
		{"group", func(p *pairProofScope) { p.intent.Group = uuid.New() }},
		{"binding", func(p *pairProofScope) { p.intent.Binding[0] ^= 1 }},
		{"reference", func(p *pairProofScope) { p.intent.Reference[0] ^= 1 }},
		{"manifest", func(p *pairProofScope) { p.intent.Manifest[0] ^= 1 }},
	} {
		t.Run(change.name, func(t *testing.T) {
			wrong := s
			change.edit(&wrong)
			out, err := a.p.f.repo.observePairManifest(ctx, wrong, n, sig)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairManifestObservation{}, out)
			assertTakeFixtureNonce(t, a.p.f, n, false)
		})
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	out, err := a.p.f.repo.observePairManifest(ctx, s, n, bad)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairManifestObservation{}, out)
	assertTakeFixtureNonce(t, a.p.f, n, false)
	out, err = a.p.f.repo.observePairManifest(ctx, s, n, sig)
	require.NoError(t, err)
	assertManifestObservation(t, a, out, pairManifestPublished, nil)
	assertTakeFixtureNonce(t, a.p.f, n, true)
	assertAckStillPublished(t, a)
}

func TestBoundPairManifestStatusRejectCurrentCredentialChanges(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"owner-device", "recipient-device", "peer-trust", "actor-logout", "actor-credential-version", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			lifetime := 48 * time.Hour
			if kind == "expiry" {
				lifetime = 24*time.Hour + 10*time.Second
			}
			a := newAckFixture(t, lifetime)
			s, n, sig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofRecipient))
			switch kind {
			case "owner-device":
				require.NoError(t, a.p.f.repo.RevokeDevice(ctx, s.intent.OwnerUser.String(), s.intent.OwnerDevice.String()))
			case "recipient-device":
				require.NoError(t, a.p.f.repo.RevokeDevice(ctx, s.intent.RecipientUser.String(), s.intent.RecipientDevice.String()))
			case "peer-trust":
				_, err := a.p.f.repo.PublishDeviceTrust(ctx, &domain.DeviceTrust{UserID: s.intent.OwnerUser.String(), Version: 2, ListWire: []byte("new trust"), LinkWire: []byte("link")})
				require.NoError(t, err)
			case "actor-logout":
				require.NoError(t, a.p.f.repo.RevokeFamily(ctx, s.user.String(), s.session.String()))
			case "actor-credential-version":
				// Synthetic committed credential generation change, independent
				// of session row revocation; status must check the generation.
				_, err := a.p.f.repo.pool.Exec(ctx, `UPDATE users SET credential_version=credential_version+1 WHERE id=$1::uuid`, s.user.String())
				require.NoError(t, err)
			case "expiry":
				require.Eventually(t, func() bool {
					var expired bool
					return a.p.f.repo.pool.QueryRow(ctx, `SELECT clock_timestamp()>=expires_at FROM mls_pair_deliveries WHERE binding_id=$1`, a.p.scope.Binding[:]).Scan(&expired) == nil && expired
				}, 18*time.Second, 50*time.Millisecond)
			}
			out, err := a.p.f.repo.observePairManifest(ctx, s, n, sig)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairManifestObservation{}, out)
			assertTakeFixtureNonce(t, a.p.f, n, false)
			assertAckStillPublished(t, a)
		})
	}
}

func TestBoundPairManifestStatusRejectUnverifiedHistoricalSignatures(t *testing.T) {
	ctx := context.Background()
	t.Run("owner", func(t *testing.T) {
		p := newPublishFixture(t, 48*time.Hour)
		_, _, _, a, m := signedPublish(t, p, publishFixtureArtifacts("unverified owner"))
		digest, err := validator.PairManifestDigest(m)
		require.NoError(t, err)
		// Structural fixture, not a successful PUBLISH. Existing SQL shape
		// constraints do not establish Ed25519 verification.
		_, err = p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='published',manifest_digest=$2,epoch=1,owner_signature=$3,published_at=clock_timestamp(),commit_length=$4,commit_digest=$5,commit_wire=$6,welcome_length=$7,welcome_digest=$8,welcome_wire=$9,tree_length=$10,tree_digest=$11,tree_wire=$12 WHERE binding_id=$1`,
			p.scope.Binding[:], digest[:], make([]byte, 64), int32(m.Commit.Size), m.Commit.Digest[:], a.commit, int32(m.Welcome.Size), m.Welcome.Digest[:], a.welcome, int32(m.Tree.Size), m.Tree.Digest[:], a.tree)
		require.NoError(t, err)
		fixture := ackFixture{p, pairPublishReceipt{}, m, a}
		s, n, sig := issueSignedPairProof(t, statusActorFixture(t, fixture, validator.PairProofRecipient))
		out, err := p.f.repo.observePairManifest(ctx, s, n, sig)
		require.ErrorIs(t, err, errPairProofInvalid)
		require.Equal(t, pairManifestObservation{}, out)
		assertTakeFixtureNonce(t, p.f, n, false)
		assertAckStillPublished(t, fixture)
	})
	for _, kind := range []string{"recipient-signature", "ack-digest"} {
		t.Run(kind, func(t *testing.T) {
			a := newAckFixture(t, 48*time.Hour)
			digest, err := validator.PairDeliveryAckDigest(a.manifest)
			require.NoError(t, err)
			statement, err := validator.CanonicalPairDeliveryAckStatement(a.manifest)
			require.NoError(t, err)
			inner := ed25519.Sign(a.p.f.peerKey, statement)
			if kind == "recipient-signature" {
				inner = ed25519.Sign(a.p.f.key, statement)
			} else {
				digest[0] ^= 1
			}
			_, err = a.p.f.repo.pool.Exec(ctx, `UPDATE mls_pair_deliveries SET phase='acknowledged',ack_digest=$2,recipient_signature=$3,acknowledged_at=clock_timestamp() WHERE binding_id=$1`, a.p.scope.Binding[:], digest[:], inner)
			require.NoError(t, err)
			s, n, sig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofOwner))
			out, err := a.p.f.repo.observePairManifest(ctx, s, n, sig)
			require.ErrorIs(t, err, errPairProofInvalid)
			require.Equal(t, pairManifestObservation{}, out)
			assertTakeFixtureNonce(t, a.p.f, n, false)
		})
	}
}

func TestBoundPairManifestStatusConcurrentAckObservation(t *testing.T) {
	a := newAckFixture(t, 48*time.Hour)
	ss, sn, sig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofOwner))
	as, an, outer, inner := signedAck(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := make(chan struct{})
	var wg sync.WaitGroup
	var status pairManifestObservation
	var ack pairAckReceipt
	var statusErr, ackErr error
	wg.Go(func() {
		<-start
		status, statusErr = a.p.f.repo.observePairManifest(ctx, ss, sn, sig)
	})
	wg.Go(func() {
		<-start
		ack, ackErr = a.p.f.repo.acknowledgePairDelivery(ctx, as, an, outer, inner)
	})
	close(start)
	wg.Wait()
	require.NoError(t, statusErr)
	require.NoError(t, ackErr)
	switch status.phase {
	case pairManifestPublished:
		assertManifestObservation(t, a, status, pairManifestPublished, nil)
		require.False(t, status.observedAt.After(ack.acknowledgedAt))
	case pairManifestAcknowledged:
		assertManifestObservation(t, a, status, pairManifestAcknowledged, &ack)
	default:
		t.Fatal("unexpected manifest observation phase")
	}
	assertTakeFixtureNonce(t, a.p.f, sn, true)
	assertTakeFixtureNonce(t, a.p.f, an, true)
	ss, sn, sig = issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofOwner))
	final, err := a.p.f.repo.observePairManifest(ctx, ss, sn, sig)
	require.NoError(t, err)
	assertManifestObservation(t, a, final, pairManifestAcknowledged, &ack)
}

// A ledger observation is not mutual current consent: a current owner may
// inspect its exact acknowledged row after the recipient logs out. The
// recipient's own fresh proof still requires its current family.
func TestBoundPairManifestStatusHistoricalAckNotPeerSessionConsent(t *testing.T) {
	ctx := context.Background()
	a := newAckFixture(t, 48*time.Hour)
	as, an, outer, inner := signedAck(t, a)
	ack, err := a.p.f.repo.acknowledgePairDelivery(ctx, as, an, outer, inner)
	require.NoError(t, err)
	rs, rn, recipientSig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofRecipient))
	require.NoError(t, a.p.f.repo.RevokeFamily(ctx, rs.user.String(), rs.session.String()))
	out, err := a.p.f.repo.observePairManifest(ctx, rs, rn, recipientSig)
	require.ErrorIs(t, err, errPairProofInvalid)
	require.Equal(t, pairManifestObservation{}, out)
	assertTakeFixtureNonce(t, a.p.f, rn, false)
	os, on, ownerSig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofOwner))
	out, err = a.p.f.repo.observePairManifest(ctx, os, on, ownerSig)
	require.NoError(t, err)
	assertManifestObservation(t, a, out, pairManifestAcknowledged, &ack)
	assertTakeFixtureNonce(t, a.p.f, on, true)
	var recipientActive bool
	require.NoError(t, a.p.f.repo.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE family_id=$1::uuid AND user_id=$2::uuid AND revoked_at IS NULL AND expires_at>clock_timestamp())`,
		rs.intent.Family.String(), rs.user.String()).Scan(&recipientActive))
	require.False(t, recipientActive)
}

func TestBoundPairManifestStatusNoUnpublishedObservation(t *testing.T) {
	ctx := context.Background()
	p := newPublishFixture(t, 48*time.Hour)
	_, _, _, a, m := signedPublish(t, p, publishFixtureArtifacts("not published"))
	fixture := ackFixture{p, pairPublishReceipt{}, m, a}
	for _, role := range []validator.PairProofRole{validator.PairProofOwner, validator.PairProofRecipient} {
		f := statusActorFixture(t, fixture, role)
		out, err := f.repo.issuePairProof(ctx, f.scope)
		require.ErrorIs(t, err, errPairProofInvalid)
		require.Equal(t, pairProofChallenge{}, out)
	}
	assertPublishBound(t, p)
}

func TestBoundPairManifestStatusOwnerFacadeExactProjection(t *testing.T) {
	ctx := context.Background()
	a := newAckFixture(t, 48*time.Hour)
	check := func(phase pairdelivery.ManifestPhase, ack *pairAckReceipt) {
		t.Helper()
		s, n, sig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofOwner))
		scope := PairAdmissionScope{Deployment: s.deployment, Actor: s.user, Session: s.session, Intent: s.intent}
		out, err := a.p.f.repo.ObserveOwnerManifest(ctx, scope, n, [64]byte(sig))
		require.NoError(t, err)
		require.Equal(t, phase, out.Phase)
		require.Equal(t, s.intent.Room, out.RoomID)
		require.Equal(t, s.intent.OwnerUser, out.OwnerUserID)
		require.Equal(t, s.intent.RecipientUser, out.RecipientUserID)
		require.Equal(t, s.intent.Binding, out.Intent.Binding)
		require.Equal(t, s.intent.Reference, out.Intent.Reference)
		require.Equal(t, s.intent.Manifest, out.Intent.Manifest)
		require.Equal(t, pairdelivery.Owner, out.Intent.Role)
		require.Equal(t, pairdelivery.ManifestStatus, out.Intent.Operation)
		require.EqualValues(t, 1, out.Epoch)
		require.True(t, a.receipt.publishedAt.Equal(out.PublishedAt))
		require.True(t, a.receipt.expiresAt.Equal(out.ExpiresAt))
		require.False(t, out.ObservedAt.Before(out.PublishedAt))
		require.True(t, out.ObservedAt.Before(out.ExpiresAt))
		if ack == nil {
			require.Nil(t, out.Ack)
		} else {
			require.Equal(t, &pairdelivery.AckReceipt{Binding: ack.binding, Manifest: ack.manifest, AckDigest: ack.ackDigest,
				RecipientSignature: ack.recipientSignature, AcknowledgedAt: ack.acknowledgedAt, ExpiresAt: ack.expiresAt}, out.Ack)
		}
		assertTakeFixtureNonce(t, a.p.f, n, true)
	}
	check(pairdelivery.ManifestPublished, nil)
	assertAckStillPublished(t, a)
	s, n, outer, inner := signedAck(t, a)
	ack, err := a.p.f.repo.acknowledgePairDelivery(ctx, s, n, outer, inner)
	require.NoError(t, err)
	check(pairdelivery.ManifestAcknowledged, &ack)
	s, n, sig := issueSignedPairProof(t, statusActorFixture(t, a, validator.PairProofRecipient))
	scope := PairAdmissionScope{Deployment: s.deployment, Actor: s.user, Session: s.session, Intent: s.intent}
	out, err := a.p.f.repo.ObserveOwnerManifest(ctx, scope, n, [64]byte(sig))
	require.ErrorIs(t, err, ErrPairAdmissionInvalid)
	require.Equal(t, pairdelivery.ManifestObservation{}, out)
	assertTakeFixtureNonce(t, a.p.f, n, false)
}
