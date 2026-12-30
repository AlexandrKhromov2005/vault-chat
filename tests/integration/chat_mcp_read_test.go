package integration

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	authrpc "github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread/rpc"
	authrepo "github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	chatdomain "github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	chatrpc "github.com/AlexandrKhromov2005/vault-chat/internal/chat/mcpread/rpc"
	chatrepo "github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
)

type mcpRoomFixture struct {
	granted                                           []string
	channel, thirdChannel, direct, ungranted, thirdID string
}

func seedMCPGrantedRooms(t *testing.T, repo *chatrepo.RoomRepository, owner, agent string) mcpRoomFixture {
	t.Helper()
	ctx := t.Context()
	third := uuid.NewString()
	channel, err := repo.CreateChannel(ctx, owner, "allowed", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, channel.ID, owner, agent))
	thirdChannel, err := repo.CreateChannel(ctx, third, "both invited", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, thirdChannel.ID, third, owner))
	require.NoError(t, repo.AddChannelMember(ctx, thirdChannel.ID, third, agent))
	direct, err := repo.GetOrCreateDirect(ctx, owner, agent)
	require.NoError(t, err)
	ungranted, err := repo.CreateChannel(ctx, owner, "ungranted", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, ungranted.ID, owner, agent))
	ownerOnly, err := repo.CreateChannel(ctx, owner, "owner only", true)
	require.NoError(t, err)
	agentOnly, err := repo.CreateChannel(ctx, agent, "agent only", true)
	require.NoError(t, err)
	encrypted, err := repo.CreateEncryptedChannel(ctx, owner, "encrypted", true)
	require.NoError(t, err)
	require.NoError(t, repo.AddChannelMember(ctx, encrypted.ID, owner, agent))
	encryptedDirect, err := repo.GetOrCreateEncryptedDirect(ctx, owner, agent)
	require.NoError(t, err)
	foreignDirect, err := repo.GetOrCreateDirect(ctx, owner, third)
	require.NoError(t, err)
	return mcpRoomFixture{granted: []string{channel.ID, thirdChannel.ID, direct.ID, ownerOnly.ID, agentOnly.ID, encrypted.ID, encryptedDirect.ID, foreignDirect.ID, uuid.NewString()},
		channel: channel.ID, thirdChannel: thirdChannel.ID, direct: direct.ID, ungranted: ungranted.ID, thirdID: third}
}

func TestChatMCPGrantedRoomsQuery(t *testing.T) {
	pool := newChatPool(t)
	ctx := t.Context()
	repo := chatrepo.NewRoomRepository(pool)
	owner, agent := uuid.NewString(), uuid.NewString()
	f := seedMCPGrantedRooms(t, repo, owner, agent)
	grant := chatdomain.MCPRoomGrant{GrantID: uuid.NewString(), OwnerID: owner, AgentID: agent, RoomIDs: f.granted, Version: 1, ExpiresAt: time.Now().Add(9 * time.Second)}
	rows, err := repo.ListGrantedRooms(ctx, grant)
	require.NoError(t, err)
	ids := make([]string, 0, len(rows))
	for _, room := range rows {
		ids = append(ids, room.ID)
		require.Equal(t, chatdomain.Plain, room.EncryptionMode)
		if room.Kind == chatdomain.Direct {
			require.ElementsMatch(t, []string{owner, agent}, room.ParticipantIDs)
		} else {
			require.Empty(t, room.ParticipantIDs)
		}
	}
	require.ElementsMatch(t, []string{f.channel, f.thirdChannel, f.direct}, ids)
	// A corrupt extra member in another direct dialog must not grant access.
	foreignDirect, err := repo.GetOrCreateDirect(ctx, owner, f.thirdID)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO room_members(room_id,user_id) VALUES($1,$2)`, foreignDirect.ID, agent)
	require.NoError(t, err)
	rows, err = repo.ListGrantedRooms(ctx, grant)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.NoError(t, repo.RemoveChannelMember(ctx, f.thirdChannel, f.thirdID, owner))
	require.NoError(t, repo.RemoveChannelMember(ctx, f.channel, owner, agent))
	rows, err = repo.ListGrantedRooms(ctx, grant)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, f.direct, rows[0].ID)
	for _, ids := range [][]string{nil, {f.direct, f.direct}, {"*"}, make([]string, 33)} {
		invalid := grant
		invalid.RoomIDs = ids
		_, err := repo.ListGrantedRooms(ctx, invalid)
		require.ErrorIs(t, err, chatdomain.ErrForbidden)
	}
}

// A real private Auth capability broker and real Chat SQL are connected over
// synthetic loopback TLS. Only the external AS verifier is a synthetic fixture;
// no production account, certificate, listener, room or message is touched.
func TestChatMCPGrantedRoomsRealTLSAuthAndChatPostgres(t *testing.T) {
	authPool := newTestPool(t)
	chatPool := newChatPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	f := seedMCPGrant(t, authPool)
	rooms := chatrepo.NewRoomRepository(chatPool)
	rf := seedMCPGrantedRooms(t, rooms, f.owner, f.agent)
	f.request.RoomIDs = rf.granted
	grants := authrepo.NewMCPGrantRepository(authPool)
	g, err := grants.Create(ctx, f.owner, f.request)
	require.NoError(t, err)
	if delay := time.Until(g.CreatedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	iat := time.Now().Truncate(time.Second)
	verifier := &mcpSyntheticVerifier{claims: httpserver.Claims{Principal: httpserver.Principal{Issuer: f.principal.Issuer, Subject: f.principal.Subject, ClientID: f.principal.ClientID}, GrantID: g.ID, AgentID: g.AgentID, Audience: f.principal.Resource, Resource: f.principal.Resource, IssuedAt: iat, ExpiresAt: iat.Add(time.Minute), Scopes: []string{httpserver.ReadScope}}}
	broker, err := mcpread.NewBroker(verifier, authrepo.NewMCPCapabilityRepository(authPool), f.principal.Issuer, f.principal.Resource)
	require.NoError(t, err)
	authHandler, err := authrpc.NewHandler(broker)
	require.NoError(t, err)
	cfg := keyPackageRPCConfigs(t, "mcp")
	authAddr := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterMCPDelegationServiceServer(s, authHandler) })
	chatHandler, err := chatrpc.NewHandler(cfg["chat"], authAddr, rooms)
	require.NoError(t, err)
	t.Cleanup(func() { _ = chatHandler.Close() })
	chatAddr := keyPackageRPCListener(t, cfg["chat"], func(s *grpc.Server) { chatv1.RegisterMCPReadServiceServer(s, chatHandler) })
	authConn, err := cfg["mcp"].DialRequired(authAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = authConn.Close() })
	chatConn, err := cfg["mcp"].DialRequired(chatAddr, "chat")
	require.NoError(t, err)
	t.Cleanup(func() { _ = chatConn.Close() })
	wrongConn, err := cfg["gateway"].DialRequired(chatAddr, "chat")
	require.NoError(t, err)
	t.Cleanup(func() { _ = wrongConn.Close() })
	issuer := authv1.NewMCPDelegationServiceClient(authConn)
	reader := chatv1.NewMCPReadServiceClient(chatConn)
	wrong := chatv1.NewMCPReadServiceClient(wrongConn)
	mint := func(t *testing.T) string {
		t.Helper()
		resp, err := issuer.IssueReadCapability(ctx, &authv1.IssueReadCapabilityRequest{OauthAccessToken: "synthetic-oauth-only"})
		require.NoError(t, err)
		return resp.GetCapability()
	}
	capability := mint(t)
	// Wrong mTLS peer must not burn the capability; direct ordinary JWT input is
	// rejected before Auth consumption. The correct mcp caller then succeeds.
	_, err = wrong.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: capability})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = reader.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: "ordinary.jwt.token"})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	got, err := reader.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: capability})
	require.NoError(t, err)
	require.Equal(t, g.ID, got.GetGrantId())
	require.Equal(t, g.AgentID, got.GetAgentId())
	require.NotNil(t, got.GetExpiresAt())
	ids := make([]string, 0, len(got.GetRooms()))
	for _, room := range got.GetRooms() {
		ids = append(ids, room.GetRoomId())
	}
	require.ElementsMatch(t, []string{rf.channel, rf.thirdChannel, rf.direct}, ids)
	_, err = reader.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: capability})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.EqualValues(t, 1, verifier.calls.Load(), "Chat consume never forwards external OAuth bearer")
	capability = mint(t)
	require.NoError(t, rooms.RemoveChannelMember(ctx, rf.thirdChannel, rf.thirdID, f.owner))
	require.NoError(t, rooms.RemoveChannelMember(ctx, rf.channel, f.owner, f.agent))
	got, err = reader.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: capability})
	require.NoError(t, err)
	require.Len(t, got.GetRooms(), 1)
	require.Equal(t, rf.direct, got.GetRooms()[0].GetRoomId())
	capability = mint(t)
	require.NoError(t, grants.Revoke(ctx, f.owner, g.ID))
	_, err = reader.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: capability})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	var sessions int
	require.NoError(t, authPool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, f.agent).Scan(&sessions))
	require.Zero(t, sessions)
}
