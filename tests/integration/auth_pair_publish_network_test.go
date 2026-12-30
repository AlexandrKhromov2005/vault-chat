package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func TestPairDeliveryPublishNetworkActualMutualTLSAuthChatPG(t *testing.T) {
	f := newPairPrivateFixture(t)
	kp := mustPublishKeyPackage(t, f.auth.repo, newKeyPackageFor(t, f.peerUser, f.fields.RecipientDeviceID.String(), 1))
	cfg := keyPackageRPCConfigs(t)
	dial := func(caller, target, addr string) *grpc.ClientConn {
		t.Helper()
		c, e := cfg[caller].Dial(addr, target)
		require.NoError(t, e)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	authNormal := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterAuthServiceServer(s, authhandler.NewAuthGRPCHandler(f.auth.svc)) })
	authPair := pairAcceptanceListener(t, cfg["auth"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryAuthServiceServer(s, authhandler.NewPairDeliveryAcceptanceRPC(f.admission))
	})
	normalAuthClient := authv1.NewAuthServiceClient(dial("chat", "auth", authNormal))
	pairAuthClient := pb.NewPairDeliveryAuthServiceClient(dial("chat", "auth", authPair))
	chatHandler := chathandler.NewGRPCHandler(f.chat, nil, normalAuthClient, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	chatPair := pairAcceptanceListener(t, cfg["chat"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryChatServiceServer(s, chathandler.NewPairDeliveryAcceptanceRPC(chatHandler, pairAuthClient))
	})
	client := pb.NewPairDeliveryChatServiceClient(dial("gateway", "chat", chatPair))
	ctx, cancel := context.WithTimeout(f.auth.ctx, 30*time.Second)
	defer cancel()
	bearer := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+f.access))
	// Actual TAKE across both real private mTLS boundaries first.
	challenge, e := client.IssueTakeChallenge(bearer, &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)})
	require.NoError(t, e)
	room, owner, recipient := uuid.MustParse(f.roomID), uuid.MustParse(f.actor), uuid.MustParse(f.peerUser)
	c, e := pairdelivery.DecodeChallenge(challenge.GetChallenge(), room, owner, recipient)
	require.NoError(t, e)
	intent := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Deployment: c.Deployment, Family: c.Family, Room: room, Group: f.fields.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 1}
	statement, e := validator.CanonicalPairProofStatement(intent, c.Nonce)
	require.NoError(t, e)
	got, e := client.Take(bearer, &pb.PairDeliveryChatServiceTakeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields), Nonce: c.Nonce[:], Signature: ed25519.Sign(f.key, statement)})
	require.NoError(t, e)
	r, e := pairdelivery.DecodeTake(got.GetResult(), pairdelivery.RoomScope{RoomID: room, PeerUserID: recipient}, f.fields)
	require.NoError(t, e)
	require.Equal(t, kp.Reference, r.Reference[:])
	// Opaque synthetic artifacts at exact individual size limits. This proves
	// bounded PUBLISH wire (>24 KiB) succeeds without increasing TAKE cap.
	a := pairdelivery.PublishArtifacts{Commit: bytes.Repeat([]byte{1}, validator.MaxPairCommitBytes), Welcome: bytes.Repeat([]byte{2}, validator.MaxPairWelcomeBytes), Tree: bytes.Repeat([]byte{3}, validator.MaxPairTreeBytes)}
	m, e := validator.BuildPairManifest(validator.PairManifestScope{Binding: r.Binding, Room: room, Group: r.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: r.PeerDeviceID, OwnerTrust: 1, RecipientTrust: 1, Epoch: 1, Reference: r.Reference, WireDigest: r.WireDigest}, a.Commit, a.Welcome, a.Tree)
	require.NoError(t, e)
	manifest, e := validator.PairManifestDigest(m)
	require.NoError(t, e)
	canonical, e := validator.CanonicalPairManifestStatement(m)
	require.NoError(t, e)
	a.OwnerSignature = [64]byte(ed25519.Sign(f.key, canonical))
	pi := pairdelivery.ChallengeIntent{Operation: pairdelivery.Publish, Role: pairdelivery.Owner, Fields: f.fields, Binding: r.Binding, Reference: r.Reference, Manifest: manifest}
	pReq := &pb.PairDeliveryChatServiceIssuePublishChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi)}
	authReq := &pb.PairDeliveryAuthServiceIssuePublishChallengeRequest{AccessToken: f.access, RoomId: f.roomID, PeerUserId: f.peerUser, Fields: pairdelivery.EncodePublishFields(pi)}
	_, e = pb.NewPairDeliveryAuthServiceClient(dial("gateway", "auth", authPair)).IssuePublishChallenge(ctx, authReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	_, e = pb.NewPairDeliveryChatServiceClient(dial("chat", "chat", chatPair)).IssuePublishChallenge(bearer, pReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	// Role is derived from actual bearer; the recipient cannot assert owner.
	var peerEmail string
	require.NoError(t, f.auth.pool.QueryRow(ctx, "SELECT email FROM users WHERE id=$1::uuid", f.peerUser).Scan(&peerEmail))
	peerTokens, e := f.auth.svc.Login(ctx, peerEmail, "SyntheticPass1")
	require.NoError(t, e)
	peerCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+peerTokens.AccessToken))
	_, e = client.IssuePublishChallenge(peerCtx, pReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	// Wrong manifest field cannot use original proof; wrong owner signature
	// rolls back nonce and entire artifacts; then exact valid retry succeeds.
	intent.Operation = validator.PairProofPublish
	intent.Binding = r.Binding
	intent.Reference = r.Reference
	intent.Manifest = manifest
	fresh := func() ([32]byte, []byte) {
		t.Helper()
		p, e := client.IssuePublishChallenge(bearer, pReq)
		require.NoError(t, e)
		cc, e := pairdelivery.DecodeChallenge(p.GetChallenge(), room, owner, recipient)
		require.NoError(t, e)
		digest, e := validator.PairProofIntentDigest(intent)
		require.NoError(t, e)
		require.Equal(t, digest, cc.IntentDigest)
		s, e := validator.CanonicalPairProofStatement(intent, cc.Nonce)
		require.NoError(t, e)
		return cc.Nonce, ed25519.Sign(f.key, s)
	}
	nonce, sig := fresh()
	req := &pb.PairDeliveryChatServicePublishRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi), Nonce: nonce[:], Signature: sig, Artifacts: pairdelivery.EncodePublishArtifacts(a)}
	bad := &pb.PairDeliveryChatServicePublishRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi), Nonce: nonce[:], Signature: sig, Artifacts: pairdelivery.EncodePublishArtifacts(a)}
	bad.Artifacts.OwnerSignature[0] ^= 1
	_, e = client.Publish(bearer, bad)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	bad.Artifacts.OwnerSignature[0] ^= 1
	bad.Artifacts.Tree = append(bad.Artifacts.Tree, 0)
	_, e = client.Publish(bearer, bad)
	require.Equal(t, codes.InvalidArgument, status.Code(e))
	p, e := client.Publish(bearer, req)
	require.NoError(t, e)
	receipt, e := pairdelivery.DecodePublishReceipt(p.GetReceipt(), pi)
	require.NoError(t, e)
	_, e = client.Publish(bearer, req)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	nonce, sig = fresh()
	req.Nonce = nonce[:]
	req.Signature = sig
	p, e = client.Publish(bearer, req)
	require.NoError(t, e)
	retry, e := pairdelivery.DecodePublishReceipt(p.GetReceipt(), pi)
	require.NoError(t, e)
	require.Equal(t, receipt, retry)
	var phase string
	var commit, welcome, tree []byte
	require.NoError(t, f.auth.pool.QueryRow(ctx, "SELECT phase,commit_wire,welcome_wire,tree_wire FROM mls_pair_deliveries WHERE binding_id=$1", r.Binding[:]).Scan(&phase, &commit, &welcome, &tree))
	require.Equal(t, "published", phase)
	require.Equal(t, a.Commit, commit)
	require.Equal(t, a.Welcome, welcome)
	require.Equal(t, a.Tree, tree)
	// PUBLISH challenge/submit/retry never take another reservation. One
	// original TAKE leaves exactly three requests in the shared budget.
	for i := 0; i < 3; i++ {
		_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
		require.NoError(t, e)
	}
	_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
	require.Error(t, e)
}
