package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

	authservice "github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	chatrepo "github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	chatservice "github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

// Synthetic verified TLS context only: the actual private adapter is NOT
// registered as a network RPC. Real JWT, account/session/device and both PG
// stores are exercised; the existing legacy actual mTLS test is separate.
func pairPrivateChatContext(ctx context.Context, t *testing.T, caller string) context.Context {
	t.Helper()
	uri, err := url.Parse("spiffe://vault-chat/service/" + caller)
	require.NoError(t, err)
	cert := &x509.Certificate{URIs: []*url.URL{uri}}
	return peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
}

type pairPrivateFixture struct {
	auth                                          *keyPackageAPIFixture
	chat                                          *chatservice.Service
	admission                                     *authservice.PairDeliveryAdmission
	deployment                                    uuid.UUID
	actor, peerUser, roomID                       string
	access, peerAccess, ownerRefresh, peerRefresh string
	fields                                        pairdelivery.TakeFields
	key, peerKey                                  ed25519.PrivateKey
}

func newPairPrivateFixture(t *testing.T) pairPrivateFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	peerPub, peerKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	f := newPairPrivateFixtureWithPublicKeys(t, pub, peerPub)
	f.key, f.peerKey = key, peerKey
	return f
}

// A native acceptance fixture enrolls independently provided public keys;
// it never acquires the native clients' private seeds or signing handles.
func newPairPrivateFixtureWithPublicKeys(t *testing.T, pub, peerPub ed25519.PublicKey) pairPrivateFixture {
	t.Helper()
	require.NoError(t, validator.ValidateDevicePublicKey(pub))
	require.NoError(t, validator.ValidateDevicePublicKey(peerPub))
	require.False(t, bytes.Equal(pub, peerPub))
	f := newKeyPackageAPI(t)
	chatPool := newKeyPackageTakeBudgetPool(t)
	rooms := chatrepo.NewRoomRepository(chatPool)
	actor, tokens := f.registerAndLogin("pairactor")
	peerUser, peerTokens := f.registerAndLogin("pairpeer")
	actorAccess, err := f.svc.ValidateToken(f.ctx, tokens.access)
	require.NoError(t, err)
	peerAccess, err := f.svc.ValidateToken(f.ctx, peerTokens.access)
	require.NoError(t, err)
	ownerDevice, peerDevice := uuid.New(), uuid.New()
	enrollDevice(t, f.repo, actor, actorAccess.SessionID, ownerDevice.String(), pub)
	enrollDevice(t, f.repo, peerUser, peerAccess.SessionID, peerDevice.String(), peerPub)
	publishTrustVersion(t, f.repo, actor, 1)
	publishTrustVersion(t, f.repo, peerUser, 1)
	room, err := rooms.GetOrCreateEncryptedDirect(f.ctx, actor, peerUser)
	require.NoError(t, err)
	// Exercise the real refreshed token: its original SID differs from the
	// stable family. Auth resolves original SID from JWT, never Chat or client.
	rotated, err := f.svc.RefreshToken(f.ctx, tokens.refresh)
	require.NoError(t, err)
	after, err := f.svc.ValidateToken(f.ctx, rotated.AccessToken)
	require.NoError(t, err)
	require.NotEqual(t, actorAccess.SessionID, after.SessionID)
	require.Equal(t, actorAccess.LoginID, after.LoginID)
	deployment := uuid.New()
	admission, err := authservice.NewPairDeliveryAdmission(f.svc, f.repo, deployment)
	require.NoError(t, err)
	return pairPrivateFixture{f, chatservice.NewService(rooms), admission, deployment, actor, peerUser, room.ID, rotated.AccessToken, peerTokens.access, rotated.RefreshToken, peerTokens.refresh, pairdelivery.TakeFields{GroupID: uuid.New(), OwnerDeviceID: ownerDevice, RecipientDeviceID: peerDevice, OwnerTrust: 1, RecipientTrust: 1}, nil, nil}
}
func pairPrivateScope(t *testing.T, a chatservice.PairRoomAuthorization) pairdelivery.RoomScope {
	t.Helper()
	return pairdelivery.RoomScope{RoomID: uuid.MustParse(a.RoomID), PeerUserID: uuid.MustParse(a.PeerUserID)}
}
func pairPrivateChallenge(t *testing.T, f pairPrivateFixture) (pairdelivery.ChallengeResponse, [64]byte) {
	t.Helper()
	a, err := f.chat.AuthorizePairRoom(f.auth.ctx, f.actor, f.roomID, chatservice.PairRoomTake, chatservice.PairRoomOwner)
	require.NoError(t, err)
	scope := pairPrivateScope(t, a)
	ctx := pairPrivateChatContext(f.auth.ctx, t, "chat")
	w := pairdelivery.ChallengeIntent{Operation: pairdelivery.Take, Role: pairdelivery.Owner, Fields: f.fields}
	challenge, err := f.admission.IssueChallenge(ctx, pairdelivery.ChallengeRequest{AccessToken: f.access, Room: scope, Intent: w})
	require.NoError(t, err)
	require.Equal(t, uuid.MustParse(f.actor), challenge.OwnerUserID)
	require.Equal(t, uuid.MustParse(f.peerUser), challenge.RecipientUserID)
	i := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Deployment: challenge.Deployment, Family: challenge.Family, Room: challenge.RoomID, Group: f.fields.GroupID, OwnerUser: challenge.OwnerUserID, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: challenge.RecipientUserID, RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 1}
	digest, err := validator.PairProofIntentDigest(i)
	require.NoError(t, err)
	require.Equal(t, challenge.IntentDigest, digest)
	statement, err := validator.CanonicalPairProofStatement(i, challenge.Nonce)
	require.NoError(t, err)
	var sig [64]byte
	copy(sig[:], ed25519.Sign(f.key, statement))
	return challenge, sig
}
func pairPrivateReserve(t *testing.T, f pairPrivateFixture, c pairdelivery.ChallengeResponse, sig [64]byte) pairdelivery.TakeRequest {
	t.Helper()
	a, err := f.chat.ReservePairRoomTake(f.auth.ctx, f.actor, f.roomID)
	require.NoError(t, err)
	return pairdelivery.TakeRequest{AccessToken: f.access, Room: pairPrivateScope(t, a), Fields: f.fields, Nonce: c.Nonce, Signature: sig}
}
func TestPairPrivateContractActualAuthChatPGAndOriginalJWTSession(t *testing.T) {
	f := newPairPrivateFixture(t)
	ctx := pairPrivateChatContext(f.auth.ctx, t, "chat")
	kp := mustPublishKeyPackage(t, f.auth.repo, newKeyPackageFor(t, f.peerUser, f.fields.RecipientDeviceID.String(), 1))
	c, sig := pairPrivateChallenge(t, f)
	req := pairPrivateReserve(t, f, c, sig)
	wrongCaller, err := f.admission.Take(pairPrivateChatContext(f.auth.ctx, t, "gateway"), req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, pairdelivery.TakeResponse{}, wrongCaller)
	// Even a changed scope submitted by the trusted transport cannot consume
	// the prior exact proof: membership is Chat's responsibility, signature and
	// immutable tuple are independently Auth's. No claim against compromised Chat.
	altered := req
	altered.Room.RoomID = uuid.New()
	out, err := f.admission.Take(ctx, altered)
	require.ErrorIs(t, err, authservice.ErrPairDeliveryAdmissionInvalid)
	require.Equal(t, pairdelivery.TakeResponse{}, out)
	out, err = f.admission.Take(ctx, req)
	require.NoError(t, err)
	require.Equal(t, kp.Reference, out.Reference[:])
	require.Equal(t, kp.Wire, out.Wire)
	require.Equal(t, sha256.Sum256(kp.Wire), out.WireDigest)
	require.Equal(t, req.Room.RoomID, out.RoomID)
	require.Equal(t, req.Fields.GroupID, out.GroupID)
	require.Equal(t, req.Room.PeerUserID, out.PeerUserID)
	require.Equal(t, req.Fields.RecipientDeviceID, out.PeerDeviceID)
	require.NotEqual(t, [32]byte{}, out.Binding)
	wire, consumed, _ := keyPackageTombstoneState(t, f.auth.pool, f.peerUser, f.fields.RecipientDeviceID.String(), kp.Reference)
	require.Nil(t, wire)
	require.NotNil(t, consumed)
	var marker []byte
	require.NoError(t, f.auth.pool.QueryRow(f.auth.ctx, `SELECT pair_delivery_binding_id FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid AND reference=$3`, f.peerUser, f.fields.RecipientDeviceID.String(), kp.Reference).Scan(&marker))
	require.Equal(t, out.Binding[:], marker)
	req = pairPrivateReserve(t, f, c, sig)
	out, err = f.admission.Take(ctx, req)
	require.ErrorIs(t, err, authservice.ErrPairDeliveryAdmissionInvalid)
	require.Equal(t, pairdelivery.TakeResponse{}, out)
}
func TestPairPrivateContractReservationNotRefundedOnMissingKPThenExactRetry(t *testing.T) {
	f := newPairPrivateFixture(t)
	ctx := pairPrivateChatContext(f.auth.ctx, t, "chat")
	c, sig := pairPrivateChallenge(t, f)
	req := pairPrivateReserve(t, f, c, sig)
	out, err := f.admission.Take(ctx, req)
	require.ErrorIs(t, err, authservice.ErrKeyPackageNotFound)
	require.Equal(t, pairdelivery.TakeResponse{}, out)
	var used *time.Time
	hash := sha256.Sum256(c.Nonce[:])
	require.NoError(t, f.auth.pool.QueryRow(f.auth.ctx, `SELECT used_at FROM mls_pair_proof_challenges WHERE challenge_hash=$1`, hash[:]).Scan(&used))
	require.Nil(t, used)
	kp := mustPublishKeyPackage(t, f.auth.repo, newKeyPackageFor(t, f.peerUser, f.fields.RecipientDeviceID.String(), 1))
	req = pairPrivateReserve(t, f, c, sig)
	out, err = f.admission.Take(ctx, req)
	require.NoError(t, err)
	require.Equal(t, kp.Wire, out.Wire)
	// Both reservations committed before Auth outcome; third/fourth are still
	// admitted and fifth rejected, proving failure did not refund the first.
	_, err = f.chat.ReservePairRoomTake(f.auth.ctx, f.actor, f.roomID)
	require.NoError(t, err)
	_, err = f.chat.ReservePairRoomTake(f.auth.ctx, f.actor, f.roomID)
	require.NoError(t, err)
	_, err = f.chat.ReservePairRoomTake(f.auth.ctx, f.actor, f.roomID)
	require.ErrorIs(t, err, domain.ErrKeyPackageTakeBudget)
}
