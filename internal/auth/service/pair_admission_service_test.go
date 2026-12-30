package service_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func pairAdmissionContext(t *testing.T, caller string) context.Context {
	t.Helper()
	if caller == "" {
		return context.Background()
	}
	uri, err := url.Parse("spiffe://vault-chat/service/" + caller)
	require.NoError(t, err)
	cert := &x509.Certificate{URIs: []*url.URL{uri}}
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
}

type pairAdmissionStore struct {
	scopes  []repository.PairAdmissionScope
	nonce   [32]byte
	sig     [64]byte
	takeErr error
	mutate  bool
}

func (s *pairAdmissionStore) IssuePairDeliveryChallenge(_ context.Context, scope repository.PairAdmissionScope) (pairdelivery.ChallengeResponse, error) {
	s.scopes = append(s.scopes, scope)
	i := scope.Intent
	d, err := validator.PairProofIntentDigest(i)
	if err != nil {
		return pairdelivery.ChallengeResponse{}, err
	}
	return pairdelivery.ChallengeResponse{Deployment: i.Deployment, Family: i.Family, RoomID: i.Room, OwnerUserID: i.OwnerUser, RecipientUserID: i.RecipientUser, IntentDigest: d, Nonce: [32]byte{1}, ExpiresAt: time.Now().Add(time.Minute)}, nil
}
func (s *pairAdmissionStore) TakePairDelivery(_ context.Context, scope repository.PairAdmissionScope, n [32]byte, sig [64]byte) (pairdelivery.TakeResponse, error) {
	s.scopes = append(s.scopes, scope)
	s.nonce = n
	s.sig = sig
	if s.takeErr != nil {
		return pairdelivery.TakeResponse{}, s.takeErr
	}
	i := scope.Intent
	now := time.Now()
	wire := []byte("synthetic KP")
	out := pairdelivery.TakeResponse{Binding: [32]byte{1}, Reference: [32]byte{2}, WireDigest: sha256.Sum256(wire), RoomID: i.Room, GroupID: i.Group, PeerUserID: i.RecipientUser, PeerDeviceID: i.RecipientDevice, TrustVersion: i.RecipientTrust, Wire: wire, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), BoundAt: now, ExpiresAt: now.Add(time.Hour)}
	if s.mutate {
		out.PeerUserID = uuid.New()
	}
	return out, nil
}
func pairAdmissionInput() (pairdelivery.RoomScope, pairdelivery.TakeFields) {
	return pairdelivery.RoomScope{RoomID: uuid.New(), PeerUserID: uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")}, pairdelivery.TakeFields{GroupID: uuid.New(), OwnerDeviceID: uuid.New(), RecipientDeviceID: uuid.New(), OwnerTrust: 1, RecipientTrust: 2}
}

const pairAdmissionActor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const pairAdmissionSession = "11111111-1111-4111-8111-111111111111"

func TestPairDeliveryAdmissionVerifiedChatOriginalSessionAndScope(t *testing.T) {
	fx := newServiceFixture(t)
	ctx := pairAdmissionContext(t, "chat")
	store := &pairAdmissionStore{}
	deployment := uuid.New()
	admission, err := service.NewPairDeliveryAdmission(fx.svc, store, deployment)
	require.NoError(t, err)
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil).Times(2)
	room, fields := pairAdmissionInput()
	intent := pairdelivery.ChallengeIntent{Operation: pairdelivery.Take, Role: pairdelivery.Owner, Fields: fields}
	challenge, err := admission.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: "access", Room: room, Intent: intent})
	require.NoError(t, err)
	require.Equal(t, deployment, challenge.Deployment)
	require.Equal(t, uuid.MustParse(fixtureLogin), challenge.Family)
	require.Equal(t, uuid.MustParse(pairAdmissionActor), challenge.OwnerUserID)
	require.Equal(t, room.PeerUserID, challenge.RecipientUserID)
	out, err := admission.Take(ctx, pairdelivery.TakeRequest{AccessToken: "access", Room: room, Fields: fields, Nonce: challenge.Nonce, Signature: [64]byte{7}})
	require.NoError(t, err)
	require.Equal(t, room.PeerUserID, out.PeerUserID)
	require.Len(t, store.scopes, 2)
	require.Equal(t, store.scopes[0], store.scopes[1])
	require.Equal(t, uuid.MustParse(pairAdmissionSession), store.scopes[1].Session)
	require.NotEqual(t, store.scopes[1].Session, store.scopes[1].Intent.Family)
	require.Equal(t, uuid.MustParse(pairAdmissionActor), store.scopes[1].Actor)
	require.Equal(t, challenge.Nonce, store.nonce)
	require.Equal(t, [64]byte{7}, store.sig)
}
func TestPairDeliveryAdmissionRejectsUntrustedCallerBeforeTokenOrStorage(t *testing.T) {
	fx := newServiceFixture(t)
	store := &pairAdmissionStore{}
	a, err := service.NewPairDeliveryAdmission(fx.svc, store, uuid.New())
	require.NoError(t, err)
	room, fields := pairAdmissionInput()
	intent := pairdelivery.ChallengeIntent{Operation: pairdelivery.Take, Role: pairdelivery.Owner, Fields: fields}
	for _, tc := range []struct {
		caller string
		code   codes.Code
	}{{"", codes.Unauthenticated}, {"gateway", codes.PermissionDenied}, {"media", codes.PermissionDenied}, {"auth", codes.PermissionDenied}} {
		ctx := pairAdmissionContext(t, tc.caller)
		out, err := a.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: "access", Room: room, Intent: intent})
		require.Equal(t, tc.code, status.Code(err))
		require.Equal(t, pairdelivery.ChallengeResponse{}, out)
		took, err := a.Take(ctx, pairdelivery.TakeRequest{AccessToken: "access", Room: room, Fields: fields, Nonce: [32]byte{1}, Signature: [64]byte{7}})
		require.Equal(t, tc.code, status.Code(err))
		require.Equal(t, pairdelivery.TakeResponse{}, took)
	}
	require.Empty(t, store.scopes)
	_, err = service.NewPairDeliveryAdmission(fx.svc, store, uuid.Nil)
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionUnavailable)
}
func TestPairDeliveryAdmissionRecipientChallengeAndInvalidScope(t *testing.T) {
	fx := newServiceFixture(t)
	ctx := pairAdmissionContext(t, "chat")
	store := &pairAdmissionStore{}
	a, err := service.NewPairDeliveryAdmission(fx.svc, store, uuid.New())
	require.NoError(t, err)
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil).Times(4)
	room, fields := pairAdmissionInput()
	intent := pairdelivery.ChallengeIntent{Operation: pairdelivery.Ack, Role: pairdelivery.Recipient, Fields: fields, Binding: [32]byte{1}, Reference: [32]byte{2}, Manifest: [32]byte{3}}
	out, err := a.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: "access", Room: room, Intent: intent})
	require.NoError(t, err)
	require.Equal(t, room.PeerUserID, out.OwnerUserID)
	require.Equal(t, uuid.MustParse(pairAdmissionActor), out.RecipientUserID)
	wrong := intent
	wrong.Role = pairdelivery.Owner
	_, err = a.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: "access", Room: room, Intent: wrong})
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionInvalid)
	wrong = intent
	wrong.Operation = pairdelivery.Take
	_, err = a.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: "access", Room: room, Intent: wrong})
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionInvalid)
	badRoom := room
	badRoom.PeerUserID = uuid.MustParse(pairAdmissionActor)
	_, err = a.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: "access", Room: badRoom, Intent: intent})
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionInvalid)
	require.Len(t, store.scopes, 1)
}
func TestPairDeliveryAdmissionNoRetryOnWrongResponseOrStorageFailure(t *testing.T) {
	fx := newServiceFixture(t)
	ctx := pairAdmissionContext(t, "chat")
	store := &pairAdmissionStore{mutate: true}
	a, err := service.NewPairDeliveryAdmission(fx.svc, store, uuid.New())
	require.NoError(t, err)
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{UserID: pairAdmissionActor, SessionID: pairAdmissionSession, TokenType: jwt.AccessToken}, nil).Times(2)
	room, fields := pairAdmissionInput()
	req := pairdelivery.TakeRequest{AccessToken: "access", Room: room, Fields: fields, Nonce: [32]byte{1}, Signature: [64]byte{7}}
	out, err := a.Take(ctx, req)
	require.ErrorIs(t, err, service.ErrPairDeliveryAdmissionUnavailable)
	require.Equal(t, pairdelivery.TakeResponse{}, out)
	require.Len(t, store.scopes, 1)
	store.takeErr = repository.ErrKeyPackageNotFound
	out, err = a.Take(ctx, req)
	require.ErrorIs(t, err, service.ErrKeyPackageNotFound)
	require.Equal(t, pairdelivery.TakeResponse{}, out)
	require.Len(t, store.scopes, 2)
}
