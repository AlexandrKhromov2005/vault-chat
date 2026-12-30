package ownerwire

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

func TestOwnerReviewPrivateWireDescriptor(t *testing.T) {
	service := authv1.File_auth_v1_mcp_owner_review_proto.Services().ByName("MCPOwnerReviewService")
	require.NotNil(t, service)
	require.Equal(t, 4, service.Methods().Len())
	for _, name := range []protoreflect.Name{"PrepareOwnerReview", "ConfirmOwnerReview", "GetOwnerReviewStatus", "CancelOwnerReview"} {
		method := service.Methods().ByName(name)
		require.NotNil(t, method)
		require.False(t, method.IsStreamingClient())
		require.False(t, method.IsStreamingServer())
		fields := method.Output().Fields()
		for _, secret := range []protoreflect.Name{"access_token", "password", "nonce", "pending_nonce", "oauth_access_token", "refresh_token"} {
			require.Nil(t, fields.ByName(secret))
		}
	}
	confirm := service.Methods().ByName("ConfirmOwnerReview")
	require.Equal(t, 5, confirm.Input().Fields().Len())
	require.Nil(t, confirm.Input().Fields().ByName("snapshot"))
	require.Nil(t, confirm.Input().Fields().ByName("owner_id"))
	require.Nil(t, confirm.Input().Fields().ByName("session_id"))
	require.Equal(t, 2, confirm.Output().Fields().Len())
	require.NotNil(t, confirm.Output().Fields().ByName("state"))
	require.NotNil(t, confirm.Output().Fields().ByName("pending_id"))
}

func TestOwnerReviewSnapshotStrictWire(t *testing.T) {
	const agent = "11111111-1111-4111-8111-111111111111"
	const room = "22222222-2222-4222-8222-222222222222"
	const prior = "33333333-3333-4333-8333-333333333333"
	req := domain.MCPReviewRequest{Consent: domain.MCPConsentRequest{AgentID: agent, Principal: domain.MCPPrincipal{Issuer: "https://issuer.example.test", Subject: "synthetic", ClientID: "client", Resource: "https://mcp.example.test/mcp"}, RoomIDs: []string{room}, Scope: "mcp:read", GrantExpiresAt: time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour)}}
	snapshot := EncodeSnapshot(req)
	decoded, ok := DecodeSnapshot(snapshot)
	require.True(t, ok)
	require.Equal(t, req, decoded)
	req.Prior = domain.MCPConsentRenewal{PriorGrantID: prior, PriorEpoch: 9007199254740993, PriorVersion: 2}
	snapshot = EncodeSnapshot(req)
	decoded, ok = DecodeSnapshot(snapshot)
	require.True(t, ok)
	require.Equal(t, req, decoded)
	for _, edit := range []func(*authv1.MCPOwnerReviewSnapshot){
		func(s *authv1.MCPOwnerReviewSnapshot) { s.PriorVersion = 0 },
		func(s *authv1.MCPOwnerReviewSnapshot) { s.PriorEpoch = 0 },
		func(s *authv1.MCPOwnerReviewSnapshot) { s.RoomIds = append(s.RoomIds, s.RoomIds[0]) },
		func(s *authv1.MCPOwnerReviewSnapshot) { s.Scope = "other" },
		func(s *authv1.MCPOwnerReviewSnapshot) { s.GrantExpiresAt = &timestamppb.Timestamp{Seconds: 1 << 62} },
		func(s *authv1.MCPOwnerReviewSnapshot) {
			s.GrantExpiresAt.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
		},
		func(s *authv1.MCPOwnerReviewSnapshot) { s.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01}) },
	} {
		s := EncodeSnapshot(req)
		edit(s)
		_, ok = DecodeSnapshot(s)
		require.False(t, ok)
	}
	var nilSnapshot *authv1.MCPOwnerReviewSnapshot
	_, ok = DecodeSnapshot(nilSnapshot)
	require.False(t, ok)
	require.True(t, ValidStatus("pending", prior, true))
	require.False(t, ValidStatus("ready", prior, false))
	require.False(t, ValidStatus("ready", "", true))
}
