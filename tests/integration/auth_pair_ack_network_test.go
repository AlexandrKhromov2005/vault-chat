package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

func TestPairDeliveryAckNetworkActualMutualTLSAuthChatPG(t *testing.T) {
	t.Run("correct-deployment", func(t *testing.T) { checkPairAckNetwork(t, false) })
	t.Run("wrong-deployment", func(t *testing.T) { checkPairAckNetwork(t, true) })
}

func checkPairAckNetwork(t *testing.T, wrongDeploymentOnly bool) {
	t.Helper()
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
	// Exercise actual HTTPS socket + independently provisioned CA/deployment,
	// and the real session refresh that Android's authorizedOnce will use.
	gateway := newPairNativeHTTPSBridge(t, cfg["gateway"], authNormal, chatPair, f.deployment)
	beforeRefresh, e := f.auth.svc.ValidateToken(ctx, f.peerAccess)
	require.NoError(t, e)
	f.peerAccess = gateway.refresh(ctx, t, f.peerRefresh, f.peerUser)
	afterRefresh, e := f.auth.svc.ValidateToken(ctx, f.peerAccess)
	require.NoError(t, e)
	require.NotEqual(t, beforeRefresh.SessionID, afterRefresh.SessionID)
	require.Equal(t, beforeRefresh.LoginID, afterRefresh.LoginID)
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
	// Existing live owner status, not a local acceptance entitlement.
	si := pi
	si.Operation = pairdelivery.ManifestStatus
	statusFields := pairdelivery.EncodeOwnerManifestStatusFields(si)
	statusReq := &pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeRequest{RoomId: f.roomID, Fields: statusFields}
	_, e = client.IssueOwnerManifestStatusChallenge(peerCtx, statusReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	_, e = pb.NewPairDeliveryChatServiceClient(dial("chat", "chat", chatPair)).IssueOwnerManifestStatusChallenge(ownerCtx, statusReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	_, e = pb.NewPairDeliveryAuthServiceClient(dial("gateway", "auth", authPair)).IssueOwnerManifestStatusChallenge(ctx, &pb.PairDeliveryAuthServiceIssueOwnerManifestStatusChallengeRequest{AccessToken: f.access, RoomId: f.roomID, PeerUserId: f.peerUser, Fields: statusFields})
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	freshStatus := func() *pb.PairDeliveryChatServiceObserveOwnerManifestRequest {
		t.Helper()
		body, e := protojson.Marshal(statusReq)
		require.NoError(t, e)
		reply := gateway.post(ctx, t, "/pair-delivery/owner-manifest-status/challenge", f.access, body)
		require.Equal(t, http.StatusOK, reply.Code)
		p := &pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeResponse{}
		require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), p))
		sc, e := pairdelivery.DecodeChallenge(p.GetChallenge(), room, owner, recipient)
		require.NoError(t, e)
		proof := intent
		proof.Operation, proof.Role = validator.PairProofManifestStatus, validator.PairProofOwner
		proof.Deployment, proof.Family = sc.Deployment, sc.Family
		statement, e := validator.CanonicalPairProofStatement(proof, sc.Nonce)
		require.NoError(t, e)
		return &pb.PairDeliveryChatServiceObserveOwnerManifestRequest{RoomId: f.roomID, Fields: statusFields, Nonce: sc.Nonce[:], Signature: ed25519.Sign(f.key, statement)}
	}
	observeStatus := func(phase pairdelivery.ManifestPhase, ack *pairdelivery.AckReceipt) {
		t.Helper()
		req := freshStatus()
		body, e := protojson.Marshal(req)
		require.NoError(t, e)
		reply := gateway.post(ctx, t, "/pair-delivery/owner-manifest-status", f.access, body)
		require.Equal(t, http.StatusOK, reply.Code)
		got := &pb.PairDeliveryChatServiceObserveOwnerManifestResponse{}
		require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), got))
		out, e := pairdelivery.DecodeManifestObservation(got.GetResult(), si, room, owner, recipient)
		require.NoError(t, e)
		require.Equal(t, phase, out.Phase)
		require.Equal(t, ack, out.Ack)
		replay := gateway.post(ctx, t, "/pair-delivery/owner-manifest-status", f.access, body)
		require.Equal(t, http.StatusForbidden, replay.Code)
	}
	statusBody, e := protojson.Marshal(statusReq)
	require.NoError(t, e)
	require.Equal(t, http.StatusUnauthorized, gateway.post(ctx, t, "/pair-delivery/owner-manifest-status/challenge", "", statusBody).Code)
	require.Equal(t, http.StatusForbidden, gateway.post(ctx, t, "/pair-delivery/owner-manifest-status/challenge", f.peerAccess, statusBody).Code)
	require.Equal(t, http.StatusBadRequest, gateway.post(ctx, t, "/pair-delivery/owner-manifest-status/challenge", f.access, []byte(`{"actor_user_id":"invented"}`)).Code)
	require.Equal(t, http.StatusRequestEntityTooLarge, gateway.post(ctx, t, "/pair-delivery/owner-manifest-status/challenge", f.access, bytes.Repeat([]byte("x"), 4097)).Code)
	observeStatus(pairdelivery.ManifestPublished, nil)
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

	// Outstanding exact READ before ACK. Once commitment happens, even this
	// unused, still unexpired signed READ must return no wire.
	n, sig = fresh()
	req.Nonce = n[:]
	req.Signature = sig
	ai := ri
	ai.Operation = pairdelivery.Ack
	ackChallengeReq := &pb.PairDeliveryChatServiceIssueAckChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeAckFields(ai)}
	_, e = client.IssueAckChallenge(ownerCtx, ackChallengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	_, e = pb.NewPairDeliveryChatServiceClient(dial("chat", "chat", chatPair)).IssueAckChallenge(peerCtx, ackChallengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	ackAuthReq := &pb.PairDeliveryAuthServiceIssueAckChallengeRequest{AccessToken: f.peerAccess, RoomId: f.roomID, PeerUserId: f.actor, Fields: pairdelivery.EncodeAckFields(ai)}
	_, e = pb.NewPairDeliveryAuthServiceClient(dial("gateway", "auth", authPair)).IssueAckChallenge(ctx, ackAuthReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	// Stable receipt signed by synthetic current recipient over the verified
	// owner manifest read above. It is not a native durable-state assertion.
	ackStatement, e := validator.CanonicalPairDeliveryAckStatement(fromWire)
	require.NoError(t, e)
	inner := [64]byte(ed25519.Sign(f.peerKey, ackStatement))
	expected, e := validator.PairDeliveryAckDigest(fromWire)
	require.NoError(t, e)
	// Wrong deployment gets its own trusted TLS endpoint and fresh fixture;
	// it cannot consume a nonce from the correct-deployment flow.
	wrongDeployment := newPairNativeHTTPSBridge(t, cfg["gateway"], authNormal, chatPair, uuid.New())
	post := func(b pairNativeHTTPSBridge, path, token string, body []byte) pairHTTPSReply {
		t.Helper()
		return b.post(ctx, t, path, token, body)
	}
	marshal := func(m proto.Message) []byte {
		t.Helper()
		b, err := protojson.Marshal(m)
		require.NoError(t, err)
		return b
	}
	challengeBody := marshal(ackChallengeReq)
	challengePath := "/pair-delivery/ack/challenge"
	ackPath := "/pair-delivery/ack"
	require.Equal(t, http.StatusUnauthorized, post(gateway, challengePath, "", challengeBody).Code)
	require.Equal(t, http.StatusUnauthorized, post(gateway, challengePath, "invalid-token", challengeBody).Code)
	require.Equal(t, http.StatusForbidden, post(gateway, challengePath, f.access, challengeBody).Code)
	require.Equal(t, http.StatusBadRequest, post(gateway, challengePath, f.peerAccess, []byte(`{"actor_user_id":"invented"}`)).Code)
	require.Equal(t, http.StatusBadRequest, post(gateway, challengePath, f.peerAccess, []byte(`{"room_id":"one","roomId":"two"}`)).Code)
	require.Equal(t, http.StatusRequestEntityTooLarge, post(gateway, challengePath, f.peerAccess, bytes.Repeat([]byte("x"), 4097)).Code)
	if wrongDeploymentOnly {
		// A rejected Gateway projection still used one real Auth issuance.
		// Use a separate fixture so it cannot consume the correct flow budget.
		require.Equal(t, http.StatusInternalServerError, post(wrongDeployment, challengePath, f.peerAccess, challengeBody).Code)
		require.Equal(t, http.StatusInternalServerError, post(wrongDeployment, "/pair-delivery/owner-manifest-status/challenge", f.access, statusBody).Code)
		return
	}
	ackIntent := intent
	ackIntent.Operation = validator.PairProofAck
	freshAck := func() ([32]byte, []byte) {
		t.Helper()
		w := post(gateway, challengePath, f.peerAccess, challengeBody)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		p := &pb.PairDeliveryChatServiceIssueAckChallengeResponse{}
		require.NoError(t, protojson.Unmarshal(w.Body.Bytes(), p))
		cc, e := pairdelivery.DecodeChallenge(p.GetChallenge(), room, owner, recipient)
		require.NoError(t, e)
		ackIntent.Family = cc.Family
		require.Equal(t, cc.Deployment, ackIntent.Deployment)
		d, e := validator.PairProofIntentDigest(ackIntent)
		require.NoError(t, e)
		require.Equal(t, d, cc.IntentDigest)
		s, e := validator.CanonicalPairProofStatement(ackIntent, cc.Nonce)
		require.NoError(t, e)
		return cc.Nonce, ed25519.Sign(f.peerKey, s)
	}
	an, as := freshAck()
	ackReq := &pb.PairDeliveryChatServiceAckRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeAckFields(ai), Nonce: an[:], Signature: as, RecipientSignature: inner[:]}
	badAck := &pb.PairDeliveryChatServiceAckRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeAckFields(ai), Nonce: an[:], Signature: as, RecipientSignature: ed25519.Sign(f.key, ackStatement)}
	badReceipt, e := client.Ack(peerCtx, badAck)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, badReceipt)
	badAck.RecipientSignature = ed25519.Sign(f.peerKey, canonical)
	badReceipt, e = client.Ack(peerCtx, badAck)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, badReceipt)
	badReceipt, e = client.Ack(ownerCtx, ackReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, badReceipt)
	w := post(gateway, ackPath, f.peerAccess, marshal(ackReq))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	ackResponse := &pb.PairDeliveryChatServiceAckResponse{}
	require.NoError(t, protojson.Unmarshal(w.Body.Bytes(), ackResponse))
	receipt, e := pairdelivery.DecodeAckReceipt(ackResponse.GetReceipt(), ai, inner, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, expected, receipt.AckDigest)
	var phase string
	var ackDigest, recipientSignature, commit, welcome, tree []byte
	require.NoError(t, f.auth.pool.QueryRow(ctx, "SELECT phase,ack_digest,recipient_signature,commit_wire,welcome_wire,tree_wire FROM mls_pair_deliveries WHERE binding_id=$1", r.Binding[:]).Scan(&phase, &ackDigest, &recipientSignature, &commit, &welcome, &tree))
	require.Equal(t, "acknowledged", phase)
	require.Equal(t, expected[:], ackDigest)
	require.Equal(t, inner[:], recipientSignature)
	require.Equal(t, a.Commit, commit)
	require.Equal(t, a.Welcome, welcome)
	require.Equal(t, a.Tree, tree)
	observeStatus(pairdelivery.ManifestAcknowledged, &receipt)
	// No READ even before legal purge, and no repeat receipt on same nonce.
	require.Equal(t, http.StatusForbidden, post(gateway, ackPath, f.peerAccess, marshal(ackReq)).Code)
	no, e = client.Read(peerCtx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, no)
	_, e = client.IssueReadChallenge(peerCtx, readChallengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	badReceipt, e = client.Ack(peerCtx, ackReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, badReceipt)
	an, as = freshAck()
	ackReq.Nonce = an[:]
	ackReq.Signature = as
	ackResponse, e = client.Ack(peerCtx, ackReq)
	require.NoError(t, e)
	retry, e := pairdelivery.DecodeAckReceipt(ackResponse.GetReceipt(), ai, inner, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, receipt, retry)
	// Synthetic authorized storage purge after the actual committed signed
	// recipient receipt. Never rehydrate old owner bytes on exact ACK retry.
	_, e = f.auth.pool.Exec(ctx, "UPDATE mls_pair_deliveries SET commit_wire=NULL,welcome_wire=NULL,tree_wire=NULL,artifacts_purged_at=clock_timestamp() WHERE binding_id=$1", r.Binding[:])
	require.NoError(t, e)
	no, e = client.Read(peerCtx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, no)
	an, as = freshAck()
	ackReq.Nonce = an[:]
	ackReq.Signature = as
	ackResponse, e = client.Ack(peerCtx, ackReq)
	require.NoError(t, e)
	retry, e = pairdelivery.DecodeAckReceipt(ackResponse.GetReceipt(), ai, inner, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, receipt, retry)
	require.NoError(t, f.auth.pool.QueryRow(ctx, "SELECT commit_wire,welcome_wire,tree_wire FROM mls_pair_deliveries WHERE binding_id=$1", r.Binding[:]).Scan(&commit, &welcome, &tree))
	require.Nil(t, commit)
	require.Nil(t, welcome)
	require.Nil(t, tree)
	observeStatus(pairdelivery.ManifestAcknowledged, &receipt)
	pendingStatus := freshStatus()
	// Current device revocation also defeats an outstanding fresh ACK retry.
	an, as = freshAck()
	ackReq.Nonce = an[:]
	ackReq.Signature = as
	require.NoError(t, f.auth.repo.RevokeDevice(ctx, f.peerUser, f.fields.RecipientDeviceID.String()))
	deniedStatus, e := client.ObserveOwnerManifest(ownerCtx, pendingStatus)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, deniedStatus)
	badReceipt, e = client.Ack(peerCtx, ackReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	require.Nil(t, badReceipt)
	for i := 0; i < 3; i++ {
		_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
		require.NoError(t, e)
	}
	_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
	require.Error(t, e)
}
