package integration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func TestPairDeliveryTakeHTTPSActualMutualTLSAuthChatPG(t *testing.T) {
	t.Run("correct-deployment", func(t *testing.T) { checkPairTakeHTTPS(t, false) })
	t.Run("wrong-deployment", func(t *testing.T) { checkPairTakeHTTPS(t, true) })
}

func checkPairTakeHTTPS(t *testing.T, wrongDeployment bool) {
	t.Helper()
	f := newPairPrivateFixture(t)
	kp := newKeyPackageFor(t, f.peerUser, f.fields.RecipientDeviceID.String(), 1)
	// Auth treats these as opaque bytes. Native wire is tested separately.
	kp.Wire = bytes.Repeat([]byte{0x42}, 16*1024)
	kp = mustPublishKeyPackage(t, f.auth.repo, kp)
	cfg := keyPackageRPCConfigs(t)
	dial := func(caller, target, addr string) *grpc.ClientConn {
		t.Helper()
		c, err := cfg[caller].Dial(addr, target)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	authNormal := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterAuthServiceServer(s, authhandler.NewAuthGRPCHandler(f.auth.svc)) })
	authPair := pairAcceptanceListener(t, cfg["auth"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryAuthServiceServer(s, authhandler.NewPairDeliveryAcceptanceRPC(f.admission))
	})
	chat := chathandler.NewGRPCHandler(f.chat, nil, authv1.NewAuthServiceClient(dial("chat", "auth", authNormal)), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	chatPair := pairAcceptanceListener(t, cfg["chat"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryChatServiceServer(s, chathandler.NewPairDeliveryAcceptanceRPC(chat, pb.NewPairDeliveryAuthServiceClient(dial("chat", "auth", authPair))))
	})
	deployment := f.deployment
	if wrongDeployment {
		deployment = uuid.New()
	}
	bridge := newPairNativeHTTPSBridge(t, cfg["gateway"], authNormal, chatPair, deployment)
	ctx := f.auth.ctx
	encode := func(m proto.Message) []byte {
		t.Helper()
		b, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(m)
		require.NoError(t, err)
		return b
	}
	const challengePath = "/pair-delivery/take/challenge"
	const takePath = "/pair-delivery/take"
	challengeReq := encode(&pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)})
	// Actual refresh: the original access bearer remains valid while its
	// login family is active. Only refresh rotation/reuse/logout rules apply.
	old, err := f.auth.svc.ValidateToken(ctx, f.access)
	require.NoError(t, err)
	current := bridge.refresh(ctx, t, f.ownerRefresh, f.actor)
	now, err := f.auth.svc.ValidateToken(ctx, current)
	require.NoError(t, err)
	require.NotEqual(t, old.SessionID, now.SessionID)
	require.Equal(t, old.LoginID, now.LoginID)
	require.Equal(t, http.StatusUnauthorized, bridge.post(ctx, t, challengePath, "", challengeReq).Code)
	oldAfter, err := f.auth.svc.ValidateToken(ctx, f.access)
	require.NoError(t, err)
	require.Equal(t, old.SessionID, oldAfter.SessionID)
	require.Equal(t, now.LoginID, oldAfter.LoginID)
	// Verify actual revoked family denial, not an incorrect latest-SID rule.
	_, loggedOut := f.auth.registerAndLogin("take-logged-out")
	require.NoError(t, f.auth.svc.Logout(ctx, loggedOut.refresh))
	require.Equal(t, http.StatusUnauthorized, bridge.post(ctx, t, challengePath, loggedOut.access, challengeReq).Code)
	unknown := append([]byte(`{"owner_user_id":"not-client-controlled",`), challengeReq[1:]...)
	require.Equal(t, http.StatusBadRequest, bridge.post(ctx, t, challengePath, current, unknown).Code)
	require.Equal(t, http.StatusForbidden, bridge.post(ctx, t, challengePath, f.peerAccess, challengeReq).Code)
	reply := bridge.post(ctx, t, challengePath, current, challengeReq)
	if wrongDeployment {
		require.Equal(t, http.StatusInternalServerError, reply.Code)
		wire, consumed, _ := keyPackageTombstoneState(t, f.auth.pool, f.peerUser, f.fields.RecipientDeviceID.String(), kp.Reference)
		require.True(t, bytes.Equal(wire, kp.Wire) && consumed == nil, "wrong deployment consumed package")
		return
	}
	require.Equal(t, http.StatusOK, reply.Code)
	var response pb.PairDeliveryChatServiceIssueTakeChallengeResponse
	require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), &response))
	room, owner, recipient := uuid.MustParse(f.roomID), uuid.MustParse(f.actor), uuid.MustParse(f.peerUser)
	c, err := pairdelivery.DecodeChallenge(response.GetChallenge(), room, owner, recipient)
	require.NoError(t, err)
	require.Equal(t, f.deployment, c.Deployment)
	require.Equal(t, now.LoginID, c.Family.String())
	i := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Deployment: c.Deployment, Family: c.Family, Room: room, Group: f.fields.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 1}
	digest, err := validator.PairProofIntentDigest(i)
	require.NoError(t, err)
	require.Equal(t, c.IntentDigest, digest)
	statement, err := validator.CanonicalPairProofStatement(i, c.Nonce)
	require.NoError(t, err)
	request := &pb.PairDeliveryChatServiceTakeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields), Nonce: c.Nonce[:], Signature: ed25519.Sign(f.key, statement)}
	wrong := proto.Clone(request).(*pb.PairDeliveryChatServiceTakeRequest)
	wrong.Signature[0] ^= 1
	require.Equal(t, http.StatusForbidden, bridge.post(ctx, t, takePath, current, encode(wrong)).Code)
	result := bridge.post(ctx, t, takePath, current, encode(request))
	require.Equal(t, http.StatusOK, result.Code)
	var take pb.PairDeliveryChatServiceTakeResponse
	require.NoError(t, protojson.Unmarshal(result.Body.Bytes(), &take))
	got, err := pairdelivery.DecodeTake(take.GetResult(), pairdelivery.RoomScope{RoomID: room, PeerUserID: recipient}, f.fields)
	require.NoError(t, err)
	require.True(t, bytes.Equal(got.Wire, kp.Wire) && bytes.Equal(got.Reference[:], kp.Reference) && got.WireDigest == sha256.Sum256(kp.Wire), "wrong exact consumed package")
	replayed := bridge.post(ctx, t, takePath, current, encode(request))
	require.Equal(t, http.StatusForbidden, replayed.Code)
	wire, consumed, _ := keyPackageTombstoneState(t, f.auth.pool, f.peerUser, f.fields.RecipientDeviceID.String(), kp.Reference)
	require.True(t, wire == nil && consumed != nil, "missing consumed tombstone")
}
