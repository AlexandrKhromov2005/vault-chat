package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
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

// Observe test-only RPC boundary without logging any credential; the captured
// synthetic cap is used solely to prove the actual database rejects replay.
type observedMCPChat struct {
	chatv1.MCPReadServiceServer
	capabilities chan string
	revoke       func(context.Context) error
	revokeNext   atomic.Bool
}

func (s *observedMCPChat) ListGrantedRooms(ctx context.Context, r *chatv1.ListGrantedRoomsRequest) (*chatv1.ListGrantedRoomsResponse, error) {
	if len(metadata.ValueFromIncomingContext(ctx, "authorization")) != 0 || !strings.HasPrefix(r.GetCapability(), "mcp1.") || strings.Contains(r.GetCapability(), "synthetic-oauth-only") {
		return nil, status.Error(codes.InvalidArgument, "unexpected credential")
	}
	select {
	case s.capabilities <- r.GetCapability():
	default:
		return nil, status.Error(codes.Internal, "test observation overflow")
	}
	if s.revokeNext.CompareAndSwap(true, false) {
		if err := s.revoke(ctx); err != nil {
			return nil, status.Error(codes.Internal, "test revoke failed")
		}
	}
	return s.MCPReadServiceServer.ListGrantedRooms(ctx, r)
}

// sdkMCPBoundTransport is only a synthetic credential attachment for the
// official MCP SDK; the ephemeral TLS endpoint is exact, never a redirect or
// external authorization service. No agent model or message tool is invoked.
type sdkMCPBoundTransport struct {
	base     http.RoundTripper
	resource string
	calls    atomic.Int32
}

func (a *sdkMCPBoundTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || r.URL.String() != a.resource {
		return nil, errors.New("synthetic MCP client endpoint mismatch")
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer synthetic-oauth-only")
	a.calls.Add(1)
	return a.base.RoundTrip(r)
}

func TestMCPHTTPRealTLSAuthChatPostgres(t *testing.T) {
	authPool, chatPool := newTestPool(t), newChatPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	f := seedMCPGrant(t, authPool)
	// Bind this synthetic principal to the actual verified loopback HTTPS
	// origin; do not override Host or relax the MCP SDK DNS-rebinding guard.
	f.principal.Resource = "https://" + server.Listener.Addr().String() + "/mcp"
	f.request.Principal = f.principal
	_, err := authPool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, uuid.NewString(), f.owner, f.principal.Issuer, f.principal.Subject, f.principal.ClientID, f.principal.Resource)
	require.NoError(t, err)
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
	claims := httpserver.Claims{Principal: httpserver.Principal{Issuer: f.principal.Issuer, Subject: f.principal.Subject, ClientID: f.principal.ClientID}, GrantID: g.ID, AgentID: g.AgentID, Audience: f.principal.Resource, Resource: f.principal.Resource, IssuedAt: iat, ExpiresAt: iat.Add(time.Minute), Scopes: []string{httpserver.ReadScope}}
	ingressVerifier, authVerifier := &mcpSyntheticVerifier{claims: claims}, &mcpSyntheticVerifier{claims: claims}
	broker, err := mcpread.NewBroker(authVerifier, authrepo.NewMCPCapabilityRepository(authPool), f.principal.Issuer, f.principal.Resource)
	require.NoError(t, err)
	resolver, err := mcpread.NewResolver(ingressVerifier, grants, f.principal.Issuer, f.principal.Resource)
	require.NoError(t, err)
	ah, err := authrpc.NewHandlerWithResolver(broker, resolver)
	require.NoError(t, err)
	cfg := keyPackageRPCConfigs(t, "mcp")
	authAddr := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterMCPDelegationServiceServer(s, ah) })
	ch, err := chatrpc.NewHandler(cfg["chat"], authAddr, rooms)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	observed := &observedMCPChat{MCPReadServiceServer: ch, capabilities: make(chan string, 8), revoke: func(ctx context.Context) error { return grants.Revoke(ctx, f.owner, g.ID) }}
	chatAddr := keyPackageRPCListener(t, cfg["chat"], func(s *grpc.Server) { chatv1.RegisterMCPReadServiceServer(s, observed) })
	h, err := httpserver.NewHandler(httpserver.Config{Enabled: true, ResourceURL: f.principal.Resource, Issuer: f.principal.Issuer}, cfg["mcp"], authAddr, chatAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	server.Config.Handler = h
	server.StartTLS()
	call := func(body string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/mcp", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer synthetic-oauth-only")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		require.NoError(t, err)
		require.NotContains(t, string(wire), "synthetic-oauth-only")
		require.NotContains(t, string(wire), "mcp1.")
		return resp.StatusCode, string(wire)
	}
	code, wire := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"synthetic","version":"1"}}}`)
	require.Equal(t, 200, code, wire)
	code, wire = call(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	require.Equal(t, 200, code, wire)
	require.Contains(t, wire, "rooms_list")
	require.NotContains(t, wire, "messages_read")
	require.NotContains(t, wire, "message_send")
	_, _ = call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"messages_read","arguments":{}}}`)
	require.Zero(t, authVerifier.calls.Load())
	require.EqualValues(t, 3, ingressVerifier.calls.Load(), "Auth admission only for each discovery request")
	require.Empty(t, observed.capabilities)
	const list = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rooms_list","arguments":{}}}`
	code, wire = call(list)
	require.Equal(t, 200, code, wire)
	for _, id := range []string{rf.channel, rf.thirdChannel, rf.direct} {
		require.Contains(t, wire, id)
	}
	require.NotContains(t, wire, rf.ungranted)
	require.Exactly(t, int32(1), authVerifier.calls.Load())
	var capability string
	select {
	case capability = <-observed.capabilities:
	default:
		t.Fatal("no private capability observed")
	}
	digest := mcpDigest(t, capability)
	var consumed bool
	require.NoError(t, authPool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM mcp_read_capabilities WHERE digest=$1`, digest[:]).Scan(&consumed))
	require.True(t, consumed)
	// Test-only direct replay to real Chat; the same digest is already consumed.
	conn, err := cfg["mcp"].DialRequired(chatAddr, "chat")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = chatv1.NewMCPReadServiceClient(conn).ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: capability})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	<-observed.capabilities
	require.Exactly(t, int32(1), authVerifier.calls.Load())
	require.NoError(t, rooms.RemoveChannelMember(ctx, rf.thirdChannel, rf.thirdID, f.owner))
	require.NoError(t, rooms.RemoveChannelMember(ctx, rf.channel, f.owner, f.agent))
	code, wire = call(list)
	require.Equal(t, 200, code, wire)
	require.Contains(t, wire, rf.direct)
	require.NotContains(t, wire, rf.channel)
	require.NotContains(t, wire, rf.thirdChannel)
	require.Exactly(t, int32(2), authVerifier.calls.Load())
	<-observed.capabilities

	// The raw JSON-RPC regressions above exercise the complete real backend.
	// Now connect the pinned standard MCP SDK to that SAME actual TLS server,
	// using only the already verified synthetic read token and loopback trust.
	// Discovery must not mint a capability and the structured result must
	// reflect membership changes in PostgreSQL, not a local fake bridge.
	hc := *server.Client()
	sdkTransport := &sdkMCPBoundTransport{base: hc.Transport, resource: f.principal.Resource}
	hc.Transport = sdkTransport
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sdk := mcp.NewClient(&mcp.Implementation{Name: "vault-synthetic-sdk-acceptance", Version: "1"}, nil)
	sdkSession, err := sdk.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: f.principal.Resource, HTTPClient: &hc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sdkSession.Close() })
	tools, err := sdkSession.ListTools(ctx, nil)
	require.NoError(t, err)
	require.Len(t, tools.Tools, 1)
	require.Equal(t, "rooms_list", tools.Tools[0].Name)
	require.Exactly(t, int32(2), authVerifier.calls.Load(), "SDK initialize/discovery never mints")
	require.Empty(t, observed.capabilities)
	result, err := sdkSession.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	require.NoError(t, err)
	require.False(t, result.IsError)
	structured, err := json.Marshal(result.StructuredContent)
	require.NoError(t, err)
	require.NotContains(t, string(structured), "synthetic-oauth-only")
	require.NotContains(t, string(structured), "mcp1.")
	var output agentmcp.RoomsOutput
	require.NoError(t, json.Unmarshal(structured, &output))
	require.Len(t, output.Rooms, 1)
	require.Equal(t, rf.direct, output.Rooms[0].ID)
	require.ElementsMatch(t, []string{f.owner, f.agent}, output.Rooms[0].ParticipantIDs)
	require.Exactly(t, int32(3), authVerifier.calls.Load())
	select {
	case sdkCapability := <-observed.capabilities:
		digest := mcpDigest(t, sdkCapability)
		require.NoError(t, authPool.QueryRow(ctx, `SELECT consumed_at IS NOT NULL FROM mcp_read_capabilities WHERE digest=$1`, digest[:]).Scan(&consumed))
		require.True(t, consumed)
	default:
		t.Fatal("SDK tool produced no consumed private capability")
	}
	// Revoke between private mint and consumption; nothing is returned.
	observed.revokeNext.Store(true)
	code, wire = call(list)
	require.Equal(t, 200, code, wire)
	require.Contains(t, wire, "MCP read unavailable")
	require.NotContains(t, wire, rf.direct)
	require.Exactly(t, int32(4), authVerifier.calls.Load())
	code, _ = call(list)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Exactly(t, int32(4), authVerifier.calls.Load())
	beforeDenied, beforeCapabilities := sdkTransport.calls.Load(), len(observed.capabilities)
	_, err = sdkSession.ListTools(ctx, nil)
	require.Error(t, err, "revoked grant cannot discover tools in a previously connected SDK session")
	require.Equal(t, beforeDenied+1, sdkTransport.calls.Load(), "revocation is a terminal response, not retried")
	require.Len(t, observed.capabilities, beforeCapabilities)
	require.Exactly(t, int32(4), authVerifier.calls.Load())
	require.Equal(t, int32(7)+sdkTransport.calls.Load(), ingressVerifier.calls.Load(), "each raw and SDK HTTP request uses Auth admission; no positive cache")
	var sessions int
	require.NoError(t, authPool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, f.agent).Scan(&sessions))
	require.Zero(t, sessions)
}
