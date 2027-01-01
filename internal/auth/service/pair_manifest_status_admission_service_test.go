package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

type ownerManifestStore struct {
	pairAdmissionStore
	phase pairdelivery.ManifestPhase
	edit  func(*pairdelivery.ManifestObservation)
	err   error
}

func (s *ownerManifestStore) ObserveOwnerManifest(_ context.Context, scope repository.PairAdmissionScope, nonce [32]byte, signature [64]byte) (pairdelivery.ManifestObservation, error) {
	s.scopes = append(s.scopes, scope)
	s.nonce, s.sig = nonce, signature
	if s.err != nil {
		return pairdelivery.ManifestObservation{}, s.err
	}
	i := scope.Intent
	intent := pairdelivery.ChallengeIntent{Operation: pairdelivery.ManifestStatus, Role: pairdelivery.Owner,
		Fields: pairdelivery.TakeFields{GroupID: i.Group, OwnerDeviceID: i.OwnerDevice, RecipientDeviceID: i.RecipientDevice,
			OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust},
		Binding: i.Binding, Reference: i.Reference, Manifest: i.Manifest}
	now := time.Now().UTC().Truncate(time.Microsecond)
	out := pairdelivery.ManifestObservation{Intent: intent, RoomID: i.Room, OwnerUserID: i.OwnerUser, RecipientUserID: i.RecipientUser,
		Epoch: 1, Phase: s.phase, PublishedAt: now.Add(-time.Minute), ObservedAt: now, ExpiresAt: now.Add(time.Hour)}
	if s.phase == pairdelivery.ManifestAcknowledged {
		// Independent existing Auth canonical ACK vector; the mock tests
		// only the typed projection, not real signature authentication.
		ack := i
		ack.Operation, ack.Role = validator.PairProofAck, validator.PairProofRecipient
		digest, err := validator.PairDeliveryAckDigestForIntent(ack)
		if err != nil {
			return pairdelivery.ManifestObservation{}, err
		}
		out.Ack = &pairdelivery.AckReceipt{Binding: i.Binding, Manifest: i.Manifest, AckDigest: digest,
			RecipientSignature: [64]byte{1}, AcknowledgedAt: now.Add(-time.Second), ExpiresAt: out.ExpiresAt}
	}
	if s.edit != nil {
		s.edit(&out)
	}
	return out, nil
}

func ownerManifestRequest() pairdelivery.OwnerManifestStatusRequest {
	room, fields := pairAdmissionInput()
	return pairdelivery.OwnerManifestStatusRequest{AccessToken: "access", Room: room,
		Intent: pairdelivery.ChallengeIntent{Operation: pairdelivery.ManifestStatus, Role: pairdelivery.Owner, Fields: fields,
			Binding: [32]byte{1}, Reference: [32]byte{2}, Manifest: [32]byte{3}}, Nonce: [32]byte{4}, Signature: [64]byte{5}}
}

func TestOwnerManifestAdmissionExactVerifiedChatOriginalSession(t *testing.T) {
	fx := newServiceFixture(t)
	ctx := pairAdmissionContext(t, "chat")
	store := &ownerManifestStore{phase: pairdelivery.ManifestPublished}
	deployment := uuid.New()
	a, err := service.NewPairDeliveryAdmission(fx.svc, store, deployment)
	require.NoError(t, err)
	req := ownerManifestRequest()
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil).Times(3)
	challenge, err := a.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: req.AccessToken, Room: req.Room, Intent: req.Intent})
	require.NoError(t, err)
	req.Nonce = challenge.Nonce
	out, err := a.ObserveOwnerManifest(ctx, req)
	require.NoError(t, err)
	require.Equal(t, pairdelivery.ManifestPublished, out.Phase)
	require.Nil(t, out.Ack)
	require.Equal(t, req.Intent, out.Intent)
	require.Equal(t, req.Nonce, store.nonce)
	// The mock only checks adapter projection. Use a distinct synthetic
	// nonce for the second snapshot; real PG tests prove one-use semantics.
	req.Nonce = [32]byte{6}
	store.phase = pairdelivery.ManifestAcknowledged
	out, err = a.ObserveOwnerManifest(ctx, req)
	require.NoError(t, err)
	require.Equal(t, pairdelivery.ManifestAcknowledged, out.Phase)
	require.NotNil(t, out.Ack)
	require.Equal(t, req.Intent.Binding, out.Ack.Binding)
	require.Equal(t, req.Intent.Manifest, out.Ack.Manifest)
	require.Len(t, store.scopes, 3)
	require.Equal(t, store.scopes[0], store.scopes[1])
	require.Equal(t, store.scopes[1], store.scopes[2])
	s := store.scopes[2]
	require.Equal(t, deployment, s.Deployment)
	require.Equal(t, uuid.MustParse(pairAdmissionActor), s.Actor)
	require.Equal(t, uuid.MustParse(pairAdmissionSession), s.Session)
	require.Equal(t, uuid.MustParse(fixtureLogin), s.Intent.Family)
	require.NotEqual(t, s.Session, s.Intent.Family)
	require.Equal(t, req.Room.RoomID, s.Intent.Room)
	require.Equal(t, req.Room.PeerUserID, s.Intent.RecipientUser)
	require.Equal(t, req.Nonce, store.nonce)
	require.Equal(t, req.Signature, store.sig)
}

func TestOwnerManifestAdmissionRejectsCallerRoleScopeAndProof(t *testing.T) {
	fx := newServiceFixture(t)
	store := &ownerManifestStore{phase: pairdelivery.ManifestPublished}
	a, err := service.NewPairDeliveryAdmission(fx.svc, store, uuid.New())
	require.NoError(t, err)
	req := ownerManifestRequest()
	for _, tc := range []struct {
		caller string
		code   codes.Code
	}{{"", codes.Unauthenticated}, {"gateway", codes.PermissionDenied}, {"auth", codes.PermissionDenied}} {
		out, err := a.ObserveOwnerManifest(pairAdmissionContext(t, tc.caller), req)
		require.Equal(t, tc.code, status.Code(err))
		require.Equal(t, pairdelivery.ManifestObservation{}, out)
	}
	ctx := pairAdmissionContext(t, "chat")
	for _, edit := range []func(*pairdelivery.OwnerManifestStatusRequest){
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Intent.Role = pairdelivery.Recipient },
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Intent.Operation = pairdelivery.Read },
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Intent.Binding = [32]byte{} },
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Intent.Reference = [32]byte{} },
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Intent.Manifest = [32]byte{} },
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Nonce = [32]byte{} },
		func(p *pairdelivery.OwnerManifestStatusRequest) { p.Signature = [64]byte{} },
	} {
		wrong := req
		edit(&wrong)
		out, err := a.ObserveOwnerManifest(ctx, wrong)
		require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionInvalid)
		require.Equal(t, pairdelivery.ManifestObservation{}, out)
	}
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil)
	req.Room.PeerUserID = uuid.MustParse(pairAdmissionActor)
	out, err := a.ObserveOwnerManifest(ctx, req)
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionInvalid)
	require.Equal(t, pairdelivery.ManifestObservation{}, out)
	require.Empty(t, store.scopes)
}

func TestOwnerManifestAdmissionRejectsMalformedObservationWithoutRetry(t *testing.T) {
	fx := newServiceFixture(t)
	ctx := pairAdmissionContext(t, "chat")
	store := &ownerManifestStore{phase: pairdelivery.ManifestAcknowledged}
	a, err := service.NewPairDeliveryAdmission(fx.svc, store, uuid.New())
	require.NoError(t, err)
	req := ownerManifestRequest()
	for idx, tc := range []struct {
		name string
		edit func(*pairdelivery.ManifestObservation)
	}{
		{"role", func(p *pairdelivery.ManifestObservation) { p.Intent.Role = pairdelivery.Recipient }},
		{"operation", func(p *pairdelivery.ManifestObservation) { p.Intent.Operation = pairdelivery.Ack }},
		{"binding", func(p *pairdelivery.ManifestObservation) { p.Intent.Binding[0] ^= 1 }},
		{"reference", func(p *pairdelivery.ManifestObservation) { p.Intent.Reference[0] ^= 1 }},
		{"manifest", func(p *pairdelivery.ManifestObservation) { p.Intent.Manifest[0] ^= 1 }},
		{"group", func(p *pairdelivery.ManifestObservation) { p.Intent.Fields.GroupID = uuid.New() }},
		{"room", func(p *pairdelivery.ManifestObservation) { p.RoomID = uuid.New() }},
		{"owner", func(p *pairdelivery.ManifestObservation) { p.OwnerUserID = uuid.New() }},
		{"recipient", func(p *pairdelivery.ManifestObservation) { p.RecipientUserID = uuid.New() }},
		{"epoch", func(p *pairdelivery.ManifestObservation) { p.Epoch++ }},
		{"phase", func(p *pairdelivery.ManifestObservation) { p.Phase = 0 }},
		{"published-with-ack", func(p *pairdelivery.ManifestObservation) { p.Phase = pairdelivery.ManifestPublished }},
		{"acknowledged-without-ack", func(p *pairdelivery.ManifestObservation) { p.Ack = nil }},
		{"ack-digest", func(p *pairdelivery.ManifestObservation) { p.Ack.AckDigest[0] ^= 1 }},
		{"ack-binding", func(p *pairdelivery.ManifestObservation) { p.Ack.Binding[0] ^= 1 }},
		{"ack-manifest", func(p *pairdelivery.ManifestObservation) { p.Ack.Manifest[0] ^= 1 }},
		{"ack-signature", func(p *pairdelivery.ManifestObservation) { p.Ack.RecipientSignature = [64]byte{} }},
		{"ack-before-publication", func(p *pairdelivery.ManifestObservation) { p.Ack.AcknowledgedAt = p.PublishedAt.Add(-time.Microsecond) }},
		{"ack-after-observation", func(p *pairdelivery.ManifestObservation) { p.Ack.AcknowledgedAt = p.ObservedAt.Add(time.Microsecond) }},
		{"ack-expiry", func(p *pairdelivery.ManifestObservation) { p.Ack.ExpiresAt = p.ExpiresAt.Add(time.Microsecond) }},
		{"observation-before-publication", func(p *pairdelivery.ManifestObservation) { p.ObservedAt = p.PublishedAt.Add(-time.Microsecond) }},
		{"observation-at-expiry", func(p *pairdelivery.ManifestObservation) { p.ObservedAt = p.ExpiresAt }},
		{"delivery-window", func(p *pairdelivery.ManifestObservation) {
			p.ExpiresAt = p.PublishedAt.Add(24*time.Hour + time.Microsecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil)
			store.edit = tc.edit
			out, err := a.ObserveOwnerManifest(ctx, req)
			require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionUnavailable)
			require.Equal(t, pairdelivery.ManifestObservation{}, out)
			require.Len(t, store.scopes, idx+1)
		})
	}
	store.edit = nil
	store.err = repository.ErrPairAdmissionInvalid
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil)
	before := len(store.scopes)
	out, err := a.ObserveOwnerManifest(ctx, req)
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionInvalid)
	require.Equal(t, pairdelivery.ManifestObservation{}, out)
	require.Len(t, store.scopes, before+1)
}

func TestOwnerManifestAdmissionMissingTypedStoreFailsClosed(t *testing.T) {
	fx := newServiceFixture(t)
	a, err := service.NewPairDeliveryAdmission(fx.svc, &pairAdmissionStore{}, uuid.New())
	require.NoError(t, err)
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil)
	out, err := a.ObserveOwnerManifest(pairAdmissionContext(t, "chat"), ownerManifestRequest())
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionUnavailable)
	require.Equal(t, pairdelivery.ManifestObservation{}, out)
}
