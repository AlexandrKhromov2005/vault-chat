package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery/acceptance"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

func pairAcceptanceListener(t *testing.T, c *rpctls.Config, register func(*grpc.Server)) string {
	t.Helper()
	opt, e := acceptance.Options(c)
	require.NoError(t, e)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, e)
	s := grpc.NewServer(opt...)
	register(s)
	go func() { _ = s.Serve(l) }()
	t.Cleanup(s.Stop)
	return l.Addr().String()
}
func TestPairDeliveryNetworkActualMutualTLSAuthChatPG(t *testing.T) {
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
	gatewayConn := dial("gateway", "chat", chatPair)
	client := pb.NewPairDeliveryChatServiceClient(gatewayConn)
	ctx, cancel := context.WithTimeout(f.auth.ctx, 30*time.Second)
	defer cancel()
	bearer := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+f.access))
	challengeReq := &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)}
	authReq := &pb.PairDeliveryAuthServiceIssueTakeChallengeRequest{AccessToken: f.access, RoomId: f.roomID, PeerUserId: f.peerUser, Fields: pairdelivery.EncodeFields(f.fields)}
	_, e := pb.NewPairDeliveryAuthServiceClient(dial("gateway", "auth", authPair)).IssueTakeChallenge(ctx, authReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	_, e = pb.NewPairDeliveryChatServiceClient(dial("chat", "chat", chatPair)).IssueTakeChallenge(bearer, challengeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	e = gatewayConn.Invoke(bearer, "/pairdelivery.v1.PairDeliveryChatService/Unknown", challengeReq, &pb.PairDeliveryChatServiceIssueTakeChallengeResponse{})
	require.Equal(t, codes.Unimplemented, status.Code(e))
	// Even accidental registration on ordinary Auth listener must fail closed.
	defaultPair := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryAuthServiceServer(s, authhandler.NewPairDeliveryAcceptanceRPC(f.admission))
	})
	_, e = pb.NewPairDeliveryAuthServiceClient(dial("chat", "auth", defaultPair)).IssueTakeChallenge(ctx, authReq)
	require.Equal(t, codes.Unimplemented, status.Code(e))
	plain, e := grpc.NewClient(chatPair, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, e)
	t.Cleanup(func() { _ = plain.Close() })
	plainCtx, plainCancel := context.WithTimeout(bearer, time.Second)
	defer plainCancel()
	_, e = pb.NewPairDeliveryChatServiceClient(plain).IssueTakeChallenge(plainCtx, challengeReq)
	require.Error(t, e)
	_, outsider := f.auth.registerAndLogin("pairnetworkoutsider")
	outsiderCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+outsider.access))
	_, e = client.IssueTakeChallenge(outsiderCtx, challengeReq)
	require.Equal(t, codes.NotFound, status.Code(e))
	malformed := &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)}
	malformed.Fields.GroupId = "not-a-uuid"
	_, e = client.IssueTakeChallenge(bearer, malformed)
	require.Equal(t, codes.InvalidArgument, status.Code(e))
	// Unknown protobuf fields cannot smuggle an actor/peer or alternate operation.
	unknown := &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields)}
	unknown.ProtoReflect().SetUnknown([]byte{0x18, 0x01})
	_, e = client.IssueTakeChallenge(bearer, unknown)
	require.Equal(t, codes.InvalidArgument, status.Code(e))
	challenge, e := client.IssueTakeChallenge(bearer, challengeReq)
	require.NoError(t, e)
	c, e := pairdelivery.DecodeChallenge(challenge.GetChallenge(), uuid.MustParse(f.roomID), uuid.MustParse(f.actor), uuid.MustParse(f.peerUser))
	require.NoError(t, e)
	intent := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner, Deployment: c.Deployment, Family: c.Family, Room: c.RoomID, Group: f.fields.GroupID, OwnerUser: c.OwnerUserID, OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: c.RecipientUserID, RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 1}
	digest, e := validator.PairProofIntentDigest(intent)
	require.NoError(t, e)
	require.Equal(t, c.IntentDigest, digest)
	statement, e := validator.CanonicalPairProofStatement(intent, c.Nonce)
	require.NoError(t, e)
	sig := ed25519.Sign(f.key, statement)
	takeReq := &pb.PairDeliveryChatServiceTakeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields), Nonce: c.Nonce[:], Signature: sig}
	stale := &pb.PairDeliveryChatServiceTakeRequest{RoomId: f.roomID, Fields: pairdelivery.EncodeFields(f.fields), Nonce: c.Nonce[:], Signature: sig}
	stale.Fields.GroupId = uuid.NewString()
	_, e = client.Take(bearer, stale)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	res, e := client.Take(bearer, takeReq)
	require.NoError(t, e)
	r, e := pairdelivery.DecodeTake(res.GetResult(), pairdelivery.RoomScope{RoomID: c.RoomID, PeerUserID: c.RecipientUserID}, f.fields)
	require.NoError(t, e)
	require.Equal(t, kp.Wire, r.Wire)
	require.Equal(t, kp.Reference, r.Reference[:])
	require.Equal(t, sha256.Sum256(kp.Wire), r.WireDigest)
	_, e = client.Take(bearer, takeReq)
	require.Equal(t, codes.PermissionDenied, status.Code(e))
	wire, consumed, _ := keyPackageTombstoneState(t, f.auth.pool, f.peerUser, f.fields.RecipientDeviceID.String(), kp.Reference)
	require.Nil(t, wire)
	require.NotNil(t, consumed)
	// Stale+successful+replay each charged once; one final direct reservation
	// remains, proving challenge/malformed/outsider had no charge.
	_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
	require.NoError(t, e)
	_, e = f.chat.ReservePairRoomTake(ctx, f.actor, f.roomID)
	require.Error(t, e)
}
