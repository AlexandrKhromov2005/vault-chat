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

func TestPairDeliveryReadNetworkActualMutualTLSAuthChatPG(t *testing.T) {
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
	ownerCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+f.access))
	peerCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+f.peerAccess))
	challenge, e := client.IssueTakeChallenge(ownerCtx, &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)})
	require.NoError(t, e)
	room, owner, recipient := uuid.MustParse(f.roomID), uuid.MustParse(f.actor), uuid.MustParse(f.peerUser)
	c, e := pairdelivery.DecodeChallenge(challenge.GetChallenge(), room, owner, recipient)
	require.NoError(t, e)
	intent := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Deployment: c.Deployment, Family: c.Family, Room: room, Group: f.fields.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 1}
	statement, e := validator.CanonicalPairProofStatement(intent, c.Nonce)
	require.NoError(t, e)
	got, e := client.Take(ownerCtx, &pb.PairDeliveryChatServiceTakeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields), Nonce: c.Nonce[:], Signature: ed25519.Sign(f.key, statement)})
	require.NoError(t, e)
	r, e := pairdelivery.DecodeTake(got.GetResult(), pairdelivery.RoomScope{RoomID: room, PeerUserID: recipient}, f.fields)
	require.NoError(t, e)
	require.Equal(t, kp.Reference, r.Reference[:])
	a := pairdelivery.PublishArtifacts{Commit: bytes.Repeat([]byte{1}, validator.MaxPairCommitBytes), Welcome: bytes.Repeat([]byte{2}, validator.MaxPairWelcomeBytes), Tree: bytes.Repeat([]byte{3}, validator.MaxPairTreeBytes)}
	m, e := validator.BuildPairManifest(validator.PairManifestScope{Binding: r.Binding, Room: room, Group: r.GroupID, OwnerUser: owner, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: r.PeerDeviceID, OwnerTrust: 1, RecipientTrust: 1, Epoch: 1, Reference: r.Reference, WireDigest: r.WireDigest}, a.Commit, a.Welcome, a.Tree)
	require.NoError(t, e)
	manifest, e := validator.PairManifestDigest(m)
	require.NoError(t, e)
	canonical, e := validator.CanonicalPairManifestStatement(m)
	require.NoError(t, e)
	a.OwnerSignature = [64]byte(ed25519.Sign(f.key, canonical))
	pi := pairdelivery.ChallengeIntent{Operation: pairdelivery.Publish, Role: pairdelivery.Owner, Fields: f.fields, Binding: r.Binding, Reference: r.Reference, Manifest: manifest}
	ri := pi
	ri.Operation = pairdelivery.Read
	ri.Role = pairdelivery.Recipient
	readChallengeReq := &pb.PairDeliveryChatServiceIssueReadChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeReadFields(ri)}
	// Exact known binding cannot yield artifacts until committed PUBLISH.
	_, e = client.IssueReadChallenge(peerCtx, readChallengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	p, e := client.IssuePublishChallenge(ownerCtx, &pb.PairDeliveryChatServiceIssuePublishChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi)})
	require.NoError(t, e)
	pc, e := pairdelivery.DecodeChallenge(p.GetChallenge(), room, owner, recipient)
	require.NoError(t, e)
	intent.Operation = validator.PairProofPublish
	intent.Binding = r.Binding
	intent.Reference = r.Reference
	intent.Manifest = manifest
	ps, e := validator.CanonicalPairProofStatement(intent, pc.Nonce)
	require.NoError(t, e)
	_, e = client.Publish(ownerCtx, &pb.PairDeliveryChatServicePublishRequest{RoomId: f.roomID, Fields: pairdelivery.EncodePublishFields(pi), Nonce: pc.Nonce[:], Signature: ed25519.Sign(f.key, ps), Artifacts: pairdelivery.EncodePublishArtifacts(a)})
	require.NoError(t, e)
	_, e = client.IssueReadChallenge(ownerCtx, readChallengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	_, e = pb.NewPairDeliveryChatServiceClient(dial("chat", "chat", chatPair)).IssueReadChallenge(peerCtx, readChallengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	authReq := &pb.PairDeliveryAuthServiceIssueReadChallengeRequest{AccessToken: f.peerAccess, RoomId: f.roomID, PeerUserId: f.actor, Fields: pairdelivery.EncodeReadFields(ri)}
	_, e = pb.NewPairDeliveryAuthServiceClient(dial("gateway", "auth", authPair)).IssueReadChallenge(ctx, authReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	// Fresh signed recipient proof is derived from server returned recipient
	// original family and exact known manifest. The owner key is not returned
	// by the server; verify independently against the synthetic trusted key.
	intent.Operation = validator.PairProofRead
	intent.Role = validator.PairProofRecipient
	fresh := func() ([32]byte, []byte) {
		t.Helper()
		p, e := client.IssueReadChallenge(peerCtx, readChallengeReq)
		require.NoError(t, e)
		cc, e := pairdelivery.DecodeChallenge(p.GetChallenge(), room, owner, recipient)
		require.NoError(t, e)
		intent.Family = cc.Family
		require.Equal(t, cc.Deployment, intent.Deployment)
		d, e := validator.PairProofIntentDigest(intent)
		require.NoError(t, e)
		require.Equal(t, d, cc.IntentDigest)
		s, e := validator.CanonicalPairProofStatement(intent, cc.Nonce)
		require.NoError(t, e)
		return cc.Nonce, ed25519.Sign(f.peerKey, s)
	}
	n, sig := fresh()
	req := &pb.PairDeliveryChatServiceReadRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeReadFields(ri), Nonce: n[:], Signature: sig}
	wrong := &pb.PairDeliveryChatServiceReadRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeReadFields(ri), Nonce: n[:], Signature: append([]byte(nil), sig...)}
	wrong.Signature[0] ^= 1
	no, e := client.Read(peerCtx, wrong)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, no)
	no, e = client.Read(ownerCtx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, no)
	response, e := client.Read(peerCtx, req, grpc.MaxCallRecvMsgSize(pairdelivery.MaxPublishRPCBytes))
	require.NoError(t, e)
	out, e := pairdelivery.DecodeReadResponse(response.GetResult(), ri, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, a, out.Artifacts)
	require.Equal(t, r.WireDigest, out.KPWireDigest)
	fromWire, e := validator.BuildPairManifest(m.Scope, out.Artifacts.Commit, out.Artifacts.Welcome, out.Artifacts.Tree)
	require.NoError(t, e)
	require.Equal(t, m, fromWire)
	require.True(t, validator.VerifyPairManifestSignature(fromWire, f.key.Public().(ed25519.PublicKey), out.Artifacts.OwnerSignature[:]))
	no, e = client.Read(peerCtx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, no)
	n, sig = fresh()
	req.Nonce = n[:]
	req.Signature = sig
	response, e = client.Read(peerCtx, req, grpc.MaxCallRecvMsgSize(pairdelivery.MaxPublishRPCBytes))
	require.NoError(t, e)
	again, e := pairdelivery.DecodeReadResponse(response.GetResult(), ri, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, out, again)
	// A valid outstanding proof cannot disclose after current device revocation.
	n, sig = fresh()
	req.Nonce = n[:]
	req.Signature = sig
	require.NoError(t, f.auth.repo.RevokeDevice(ctx, f.actor, f.fields.OwnerDeviceID.String()))
	no, e = client.Read(peerCtx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, no)
	// Only original TAKE consumed a shared Chat budget reservation.
	for i := 0; i < 3; i++ {
		_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
		require.NoError(t, e)
	}
	_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
	require.Error(t, e)
}
