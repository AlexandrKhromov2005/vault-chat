package integration

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func TestPairDeliveryPublishHTTPSActualMutualTLSAuthChatPG(t *testing.T) {
	t.Run("correct-deployment", func(t *testing.T) { checkPairPublishHTTPS(t, false) })
	t.Run("wrong-deployment", func(t *testing.T) { checkPairPublishHTTPS(t, true) })
}

func checkPairPublishHTTPS(t *testing.T, wrongDeployment bool) {
	t.Helper()
	f := newPairPrivateFixture(t)
	kp := mustPublishKeyPackage(t, f.auth.repo, newKeyPackageFor(t, f.peerUser, f.fields.RecipientDeviceID.String(), 1))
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
	client := pb.NewPairDeliveryChatServiceClient(dial("gateway", "chat", chatPair))
	ctx := f.auth.ctx
	bearer := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+f.access))
	// Prior TAKE is a real private mTLS operation, not a seeded binding.
	challenge, err := client.IssueTakeChallenge(bearer, &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)})
	require.NoError(t, err)
	room, owner, recipient := uuid.MustParse(f.roomID), uuid.MustParse(f.actor), uuid.MustParse(f.peerUser)
	c, err := pairdelivery.DecodeChallenge(challenge.GetChallenge(), room, owner, recipient)
	require.NoError(t, err)
	i := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Deployment: c.Deployment, Family: c.Family, Room: room, Group: f.fields.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 1}
	statement, err := validator.CanonicalPairProofStatement(i, c.Nonce)
	require.NoError(t, err)
	got, err := client.Take(bearer, &pb.PairDeliveryChatServiceTakeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields), Nonce: c.Nonce[:], Signature: ed25519.Sign(f.key, statement)})
	require.NoError(t, err)
	r, err := pairdelivery.DecodeTake(got.GetResult(), pairdelivery.RoomScope{RoomID: room, PeerUserID: recipient}, f.fields)
	require.NoError(t, err)
	require.Equal(t, kp.Reference, r.Reference[:])
	// Synthetic opaque server test, not a native artifact creation claim.
	a := pairdelivery.PublishArtifacts{Commit: bytes.Repeat([]byte{1}, validator.MaxPairCommitBytes), Welcome: bytes.Repeat([]byte{2}, validator.MaxPairWelcomeBytes), Tree: bytes.Repeat([]byte{3}, validator.MaxPairTreeBytes)}
	m, err := validator.BuildPairManifest(validator.PairManifestScope{Binding: r.Binding, Room: room, Group: r.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: r.PeerDeviceID, OwnerTrust: 1, RecipientTrust: 1, Epoch: 1, Reference: r.Reference, WireDigest: r.WireDigest}, a.Commit, a.Welcome, a.Tree)
	require.NoError(t, err)
	manifest, err := validator.PairManifestDigest(m)
	require.NoError(t, err)
	stable, err := validator.CanonicalPairManifestStatement(m)
	require.NoError(t, err)
	a.OwnerSignature = [64]byte(ed25519.Sign(f.key, stable))
	i.Operation = validator.PairProofPublish
	i.Binding = r.Binding
	i.Reference = r.Reference
	i.Manifest = manifest
	pi := pairdelivery.ChallengeIntent{Operation: pairdelivery.Publish, Role: pairdelivery.Owner, Fields: f.fields, Binding: r.Binding, Reference: r.Reference, Manifest: manifest}
	deployment := f.deployment
	if wrongDeployment {
		deployment = uuid.New()
	}
	bridge := newPairNativeHTTPSBridge(t, cfg["gateway"], authNormal, chatPair, deployment)
	current := bridge.refresh(ctx, t, f.ownerRefresh, f.actor)
	now, err := f.auth.svc.ValidateToken(ctx, current)
	require.NoError(t, err)
	require.Equal(t, c.Family.String(), now.LoginID)
	encode := func(p proto.Message) []byte {
		t.Helper()
		b, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(p)
		require.NoError(t, err)
		return b
	}
	const challengePath = "/pair-delivery/publish/challenge"
	const publishPath = "/pair-delivery/publish"
	pReq := encode(&pb.PairDeliveryChatServiceIssuePublishChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi)})
	require.Equal(t, http.StatusUnauthorized, bridge.post(ctx, t, challengePath, "", pReq).Code)
	require.Equal(t, http.StatusBadRequest, bridge.post(ctx, t, challengePath, current, append([]byte(`{"owner_user_id":"not-client-controlled",`), pReq[1:]...)).Code)
	require.Equal(t, http.StatusForbidden, bridge.post(ctx, t, challengePath, f.peerAccess, pReq).Code)
	out := bridge.post(ctx, t, challengePath, current, pReq)
	if wrongDeployment {
		require.Equal(t, http.StatusInternalServerError, out.Code)
		var untouched bool
		require.NoError(t, f.auth.pool.QueryRow(ctx, `SELECT phase='bound' AND manifest_digest IS NULL AND commit_wire IS NULL AND welcome_wire IS NULL AND tree_wire IS NULL FROM mls_pair_deliveries WHERE binding_id=$1`, r.Binding[:]).Scan(&untouched))
		require.True(t, untouched, "wrong deployment published artifacts")
		return
	}
	require.Equal(t, http.StatusOK, out.Code)
	var response pb.PairDeliveryChatServiceIssuePublishChallengeResponse
	require.NoError(t, protojson.Unmarshal(out.Body.Bytes(), &response))
	cc, err := pairdelivery.DecodeChallenge(response.GetChallenge(), room, owner, recipient)
	require.NoError(t, err)
	require.Equal(t, f.deployment, cc.Deployment)
	digest, err := validator.PairProofIntentDigest(i)
	require.NoError(t, err)
	require.Equal(t, digest, cc.IntentDigest)
	proof, err := validator.CanonicalPairProofStatement(i, cc.Nonce)
	require.NoError(t, err)
	req := &pb.PairDeliveryChatServicePublishRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi), Nonce: cc.Nonce[:], Signature: ed25519.Sign(f.key, proof), Artifacts: pairdelivery.EncodePublishArtifacts(a)}
	// Large malformed HTTP body stops before protobuf decode; exact max
	// artifacts fit the dedicated PUBLISH body and RPC caps.
	require.Equal(t, http.StatusRequestEntityTooLarge, bridge.post(ctx, t, publishPath, current, bytes.Repeat([]byte{' '}, 512*1024)).Code)
	bad := proto.Clone(req).(*pb.PairDeliveryChatServicePublishRequest)
	bad.Artifacts.OwnerSignature[0] ^= 1
	require.Equal(t, http.StatusForbidden, bridge.post(ctx, t, publishPath, current, encode(bad)).Code)
	out = bridge.post(ctx, t, publishPath, current, encode(req))
	require.Equal(t, http.StatusOK, out.Code)
	var published pb.PairDeliveryChatServicePublishResponse
	require.NoError(t, protojson.Unmarshal(out.Body.Bytes(), &published))
	receipt, err := pairdelivery.DecodePublishReceipt(published.GetReceipt(), pi)
	require.NoError(t, err)
	require.Equal(t, r.ExpiresAt, receipt.ExpiresAt)
	require.Equal(t, http.StatusForbidden, bridge.post(ctx, t, publishPath, current, encode(req)).Code)
	var exact bool
	require.NoError(t, f.auth.pool.QueryRow(ctx, `SELECT phase='published' AND manifest_digest=$2 AND commit_wire=$3 AND welcome_wire=$4 AND tree_wire=$5 AND owner_signature=$6 AND ack_digest IS NULL FROM mls_pair_deliveries WHERE binding_id=$1`, r.Binding[:], manifest[:], a.Commit, a.Welcome, a.Tree, a.OwnerSignature[:]).Scan(&exact))
	require.True(t, exact, "exact published artifact ledger missing")
}
