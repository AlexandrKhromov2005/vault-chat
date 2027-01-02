package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
)

const (
	resource    = "https://mcp.example.test/mcp"
	issuer      = "https://issuer.example.test"
	grantID     = "11111111-1111-4111-8111-111111111111"
	agentID     = "22222222-2222-4222-8222-222222222222"
	allowedRoom = "33333333-3333-4333-8333-333333333333"
	otherRoom   = "44444444-4444-4444-8444-444444444444"
	otherGrant  = "55555555-5555-4555-8555-555555555555"
	ownerID     = "77777777-7777-4777-8777-777777777777"
	capability  = "mcp1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	otherAgent  = "66666666-6666-4666-8666-666666666666"
	initialize  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"wire-test","version":"1.0"}}}`
	listTools   = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	listRooms   = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rooms_list","arguments":{}}}`
)

type fakeChat struct {
	admissions         atomic.Int32
	reads              atomic.Int32
	issues             atomic.Int32
	fail               bool
	grant, agent, room string
	issueExpiry        time.Time
	admit              func(context.Context, string) (*authv1.ResolveReadGrantResponse, error)
	mutateAdmission    func(*authv1.ResolveReadGrantResponse)
	beforeIssue        func(context.Context) error
	mutateIssue        func(*authv1.IssueReadCapabilityResponse)
	mutateResponse     func(*chatv1.ListGrantedRoomsResponse)
}

func (c *fakeChat) ResolveReadGrant(ctx context.Context, r *authv1.ResolveReadGrantRequest, _ ...grpc.CallOption) (*authv1.ResolveReadGrantResponse, error) {
	c.admissions.Add(1)
	if md, _ := metadata.FromOutgoingContext(ctx); len(md) != 0 {
		return nil, errors.New("unexpected metadata")
	}
	if c.admit == nil {
		return nil, status.Error(codes.Unavailable, "synthetic-secret")
	}
	response, err := c.admit(ctx, r.GetOauthAccessToken())
	if err == nil && response != nil && c.mutateAdmission != nil {
		c.mutateAdmission(response)
	}
	return response, err
}

func (c *fakeChat) IssueReadCapability(ctx context.Context, r *authv1.IssueReadCapabilityRequest, _ ...grpc.CallOption) (*authv1.IssueReadCapabilityResponse, error) {
	c.issues.Add(1)
	if c.beforeIssue != nil {
		if err := c.beforeIssue(ctx); err != nil {
			return nil, err
		}
	}
	if r.GetOauthAccessToken() != "synthetic-valid" && r.GetOauthAccessToken() != "synthetic-token" && r.GetOauthAccessToken() != "synthetic-second" {
		return nil, errors.New("synthetic-secret")
	}
	if md, _ := metadata.FromOutgoingContext(ctx); len(md) != 0 {
		return nil, errors.New("unexpected metadata")
	}
	expiry := time.Now().Add(5 * time.Second)
	if !c.issueExpiry.IsZero() {
		expiry = c.issueExpiry
	}
	response := &authv1.IssueReadCapabilityResponse{Capability: capability, ExpiresAt: timestamppb.New(expiry)}
	if c.mutateIssue != nil {
		c.mutateIssue(response)
	}
	return response, nil
}

func (c *fakeChat) ListGrantedRooms(ctx context.Context, r *chatv1.ListGrantedRoomsRequest, _ ...grpc.CallOption) (*chatv1.ListGrantedRoomsResponse, error) {
	c.reads.Add(1)
	if r.GetCapability() != capability || c.fail {
		return nil, errors.New("synthetic-secret should never cross the boundary")
	}
	if md, _ := metadata.FromOutgoingContext(ctx); len(md) != 0 {
		return nil, errors.New("unexpected metadata")
	}
	response := &chatv1.ListGrantedRoomsResponse{GrantId: c.grant, AgentId: c.agent, ExpiresAt: timestamppb.New(time.Now().Add(time.Second)), Rooms: []*chatv1.MCPGrantedRoom{{RoomId: c.room, Kind: chatv1.RoomKind_ROOM_KIND_CHANNEL, Name: "allowed"}}}
	if c.mutateResponse != nil {
		c.mutateResponse(response)
	}
	return response, nil
}

type fixture struct {
	config Config
	claims Claims
	grant  Grant
	bridge *roomBridge
	chat   *fakeChat

	verifyErr error
	grantErr  error
}

func newFixture(url string) *fixture {
	principal := Principal{Issuer: issuer, Subject: "synthetic-user", ClientID: "synthetic-client"}
	binding := Binding{Principal: principal, GrantID: grantID, AgentID: agentID}
	chat := &fakeChat{grant: grantID, agent: agentID, room: allowedRoom}
	now := time.Now().Truncate(time.Second)
	f := &fixture{config: Config{Enabled: true, ResourceURL: url, Issuer: issuer, AllowedOrigins: []string{"https://client.example.test"}},
		claims: Claims{Principal: principal, GrantID: grantID, AgentID: agentID, Audience: url, Resource: url, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), Scopes: []string{ReadScope}},
		grant:  Grant{Binding: binding, OwnerID: ownerID, RoomIDs: []string{allowedRoom}, ReadAllowed: true, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		bridge: &roomBridge{auth: chat, chat: chat}, chat: chat}
	chat.admit = f.admission
	return f
}

// Synthetic Auth boundary; the actual Auth resolver and binding checks are
// tested separately. The HTTP handler sees only the typed admission response.
func (f *fixture) admission(_ context.Context, bearer string) (*authv1.ResolveReadGrantResponse, error) {
	if f.verifyErr != nil || bearer != "synthetic-valid" || f.grantErr != nil || f.grant.Revoked || !f.grant.ReadAllowed ||
		f.grant.Binding.Principal != f.claims.Principal || f.grant.Binding.GrantID != f.claims.GrantID || f.grant.Binding.AgentID != f.claims.AgentID {
		return nil, status.Error(codes.PermissionDenied, "synthetic-secret")
	}
	return admissionResponse(f.claims, f.grant), nil
}
func admissionResponse(c Claims, g Grant) *authv1.ResolveReadGrantResponse {
	var scope string
	if len(c.Scopes) == 1 {
		scope = c.Scopes[0]
	}
	return &authv1.ResolveReadGrantResponse{Issuer: c.Principal.Issuer, Subject: c.Principal.Subject, ClientId: c.Principal.ClientID, Resource: c.Resource, Audience: c.Audience,
		GrantId: g.Binding.GrantID, AgentId: g.Binding.AgentID, OwnerId: g.OwnerID, RoomIds: append([]string(nil), g.RoomIDs...), Scope: scope, GrantVersion: 1,
		TokenIssuedAt: timestamppb.New(c.IssuedAt), TokenExpiresAt: timestamppb.New(c.ExpiresAt), GrantCreatedAt: timestamppb.New(g.CreatedAt), GrantExpiresAt: timestamppb.New(g.ExpiresAt)}
}

func (f *fixture) newHandler(t *testing.T) http.Handler {
	t.Helper()
	h, err := newHandler(f.config, f.bridge)
	require.NoError(t, err)
	return h
}

func rawRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, resource, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", "2025-06-18")
	r.Header.Set("Authorization", "Bearer synthetic-valid")
	return r
}

func rawResponse(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHandlerRequiresExplicitConfiguration(t *testing.T) {
	t.Parallel()
	f := newFixture(resource)
	h, err := NewHandler(f.config, nil, "auth:1", "chat:1")
	require.Error(t, err)
	require.Nil(t, h)
	for _, config := range []Config{
		{}, {Enabled: true, Issuer: issuer, ResourceURL: "http://mcp.example.test/mcp"},
		{Enabled: true, Issuer: issuer, ResourceURL: "https://mcp.example.test/other"},
		{Enabled: true, Issuer: issuer, ResourceURL: resource + "?secret=value"},
		{Enabled: true, Issuer: issuer, ResourceURL: resource, AllowedOrigins: []string{"https://*"}},
		{Enabled: true, Issuer: "http://issuer.example.test", ResourceURL: resource},
	} {
		h, err := newHandler(config, f.bridge)
		require.Error(t, err)
		require.Nil(t, h)
	}
	for _, bridge := range []*roomBridge{nil, {}, {auth: f.chat}, {chat: f.chat}} {
		h, err := newHandler(f.config, bridge)
		require.Error(t, err)
		require.Nil(t, h)
	}
}

func TestHTTPBoundaryRejectsUntrustedRequestsBeforeAuthAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"no TLS", func(r *http.Request) { r.TLS = nil; r.Header.Set("X-Forwarded-Proto", "https") }, 403},
		{"wrong host", func(r *http.Request) { r.Host = "attacker.example.test" }, 403},
		{"wrong path", func(r *http.Request) { r.URL.Path = "/other" }, 403},
		{"query", func(r *http.Request) { r.URL.RawQuery = "token=x" }, 403},
		{"bad origin", func(r *http.Request) { r.Header.Set("Origin", "https://attacker.example.test") }, 403},
		{"multiple origins", func(r *http.Request) {
			r.Header.Add("Origin", "https://client.example.test")
			r.Header.Add("Origin", "https://client.example.test")
		}, 403},
		{"session replay", func(r *http.Request) { r.Header.Set("Mcp-Session-Id", "stolen") }, 400},
		{"GET", func(r *http.Request) { r.Method = http.MethodGet }, 405},
		{"not JSON", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"body declared over limit", func(r *http.Request) { r.ContentLength = maxBodyBytes + 1 }, 413},
		{"missing authorization", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"multiple authorizations", func(r *http.Request) { r.Header.Add("Authorization", "Bearer another") }, 401},
		{"malformed authorization", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic valid") }, 401},
		{"oversized bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 4097)) }, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(resource)
			r := rawRequest(initialize)
			tc.mutate(r)
			w := rawResponse(f.newHandler(t), r)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			require.Zero(t, f.chat.admissions.Load())
			require.Zero(t, f.chat.issues.Load())
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		})
	}
	for _, body := range []string{strings.Repeat("x", maxBodyBytes+1), `[` + initialize + `]`} {
		f := newFixture(resource)
		r := rawRequest(body)
		r.ContentLength = -1
		w := rawResponse(f.newHandler(t), r)
		if len(body) > maxBodyBytes {
			require.Equal(t, 413, w.Code)
		} else {
			require.Equal(t, 400, w.Code)
		}
		require.Zero(t, f.chat.admissions.Load())
	}
}

func TestHandlerRejectsDeniedOrMalformedAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*fixture)
		code   int
	}{
		{"Auth denies token", func(f *fixture) { f.verifyErr = errors.New("synthetic-secret") }, 401},
		{"Auth denies grant", func(f *fixture) { f.grantErr = errors.New("synthetic-secret") }, 401},
		{"Auth revoked grant", func(f *fixture) { f.grant.Revoked = true }, 401},
		{"Auth denies read", func(f *fixture) { f.grant.ReadAllowed = false }, 401},
		{"Auth foreign principal", func(f *fixture) { f.grant.Binding.Principal.Subject = "other" }, 401},
		{"Auth foreign client", func(f *fixture) { f.grant.Binding.Principal.ClientID = "other" }, 401},
		{"Auth foreign grant", func(f *fixture) { f.grant.Binding.GrantID = otherGrant }, 401},
		{"Auth foreign agent", func(f *fixture) { f.grant.Binding.AgentID = otherAgent }, 401},
		{"Auth transport failure", func(f *fixture) {
			f.chat.admit = func(context.Context, string) (*authv1.ResolveReadGrantResponse, error) {
				return nil, status.Error(codes.Unavailable, "synthetic-secret")
			}
		}, 503},
		{"nil response", func(f *fixture) {
			f.chat.admit = func(context.Context, string) (*authv1.ResolveReadGrantResponse, error) { return nil, nil }
		}, 503},
		{"issuer mismatch", func(f *fixture) {
			f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.Issuer = "https://other.example.test" }
		}, 503},
		{"resource mismatch", func(f *fixture) { f.claims.Resource = "https://other.example.test/mcp" }, 503},
		{"audience mismatch", func(f *fixture) { f.claims.Audience = "https://other.example.test/mcp" }, 503},
		{"expired token", func(f *fixture) { f.claims.ExpiresAt = time.Now().Add(-time.Second) }, 503},
		{"token too long", func(f *fixture) { f.claims.ExpiresAt = f.claims.IssuedAt.Add(6 * time.Minute) }, 503},
		{"missing agent", func(f *fixture) { f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.AgentId = "" } }, 503},
		{"bad grant", func(f *fixture) {
			f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.GrantId = "*" }
		}, 503},
		{"missing issue time", func(f *fixture) {
			f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.TokenIssuedAt = nil }
		}, 503},
		{"future issue time", func(f *fixture) { f.claims.IssuedAt = time.Now().Add(time.Minute) }, 503},
		{"bad principal", func(f *fixture) { f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.Subject = "" } }, 503},
		{"wrong scope", func(f *fixture) { f.claims.Scopes = []string{"mcp:send"} }, 503},
		{"preview-only message scope", func(f *fixture) { f.claims.Scopes = []string{"mcp:messages:read"} }, 503},
		{"missing grant creation", func(f *fixture) {
			f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.GrantCreatedAt = nil }
		}, 503},
		{"pre-grant token", func(f *fixture) { f.grant.CreatedAt = f.claims.IssuedAt.Add(time.Second) }, 503},
		{"ambiguous same-second issue", func(f *fixture) { f.grant.CreatedAt = f.claims.IssuedAt.Add(time.Microsecond) }, 503},
		{"expired grant", func(f *fixture) { f.grant.ExpiresAt = time.Now().Add(-time.Second) }, 503},
		{"grant too long", func(f *fixture) { f.grant.ExpiresAt = f.grant.CreatedAt.Add(721 * time.Hour) }, 503},
		{"wildcard room", func(f *fixture) { f.grant.RoomIDs = []string{"*"} }, 503},
		{"empty rooms", func(f *fixture) { f.grant.RoomIDs = nil }, 503},
		{"duplicate rooms", func(f *fixture) { f.grant.RoomIDs = []string{allowedRoom, allowedRoom} }, 503},
		{"invalid owner", func(f *fixture) { f.grant.OwnerID = "*" }, 503},
		{"owner is agent", func(f *fixture) { f.grant.OwnerID = agentID }, 503},
		{"wrong version", func(f *fixture) {
			f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.GrantVersion = 2 }
		}, 503},
		{"unknown field", func(f *fixture) {
			f.chat.mutateAdmission = func(r *authv1.ResolveReadGrantResponse) { r.ProtoReflect().SetUnknown([]byte{0x78, 0x01}) }
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(resource)
			tc.change(f)
			r := rawRequest(initialize)
			r = r.WithContext(metadata.NewOutgoingContext(r.Context(), metadata.Pairs("authorization", "synthetic-secret")))
			w := rawResponse(f.newHandler(t), r)
			require.Equal(t, tc.code, w.Code, w.Body.String())
			require.NotContains(t, w.Body.String(), "synthetic-secret")
			require.EqualValues(t, 1, f.chat.admissions.Load())
			require.Zero(t, f.chat.issues.Load())
			require.Zero(t, f.chat.reads.Load())
		})
	}
}

func TestGrantIssueTimePrecision(t *testing.T) {
	t.Parallel()
	f := newFixture(resource)
	now := time.Now()
	// Use whole-second token iat and persisted microsecond grant timestamps.
	f.grant.CreatedAt = f.claims.IssuedAt
	require.True(t, validGrant(f.grant, f.claims, now))
	f.grant.CreatedAt = f.claims.IssuedAt.Add(time.Microsecond)
	require.False(t, validGrant(f.grant, f.claims, now), "do not round down creation time")
	f.claims.IssuedAt = f.claims.IssuedAt.Add(time.Second)
	require.True(t, validGrant(f.grant, f.claims, now), "next whole second is valid")
}

func TestStatelessGrantIsResolvedAgainAndBackendErrorsAreRedacted(t *testing.T) {
	t.Parallel()
	f := newFixture(resource)
	h := f.newHandler(t)
	r := rawRequest(listTools)
	r.Header.Set("Origin", "https://client.example.test")
	w := rawResponse(h, r)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "rooms_list")
	require.NotContains(t, w.Body.String(), "messages_read")
	require.NotContains(t, w.Body.String(), "message_send")
	require.Empty(t, w.Header().Get("Mcp-Session-Id"))
	f.chat.fail = true
	w = rawResponse(h, rawRequest(listRooms))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "MCP read unavailable")
	require.NotContains(t, w.Body.String(), "synthetic-secret")
	f.grant.Revoked = true
	w = rawResponse(h, rawRequest(listRooms))
	require.Equal(t, 401, w.Code, w.Body.String())
	require.EqualValues(t, 3, f.chat.admissions.Load())
	require.EqualValues(t, 1, f.chat.issues.Load())
	require.EqualValues(t, 1, f.chat.reads.Load())
}

type authTransport struct{ base http.RoundTripper }

func (a authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer synthetic-valid")
	return a.base.RoundTrip(r)
}

func TestOfficialSDKReadOnlyOverSyntheticTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	f := newFixture("https://" + server.Listener.Addr().String() + "/mcp")
	server.Config.Handler = f.newHandler(t)
	server.StartTLS()
	t.Cleanup(server.Close)
	hc := server.Client()
	hc.Transport = authTransport{base: hc.Transport}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-sdk-client", Version: "1.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: f.config.ResourceURL, HTTPClient: hc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	require.NoError(t, err)
	defer func() { _ = session.Close() }()
	tools, err := session.ListTools(ctx, nil)
	require.NoError(t, err)
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	require.ElementsMatch(t, []string{"rooms_list"}, names)
	require.Zero(t, f.chat.issues.Load())
	require.Zero(t, f.chat.reads.Load())
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	require.NoError(t, err)
	require.False(t, res.IsError)
	wire, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	var rooms agentmcp.RoomsOutput
	require.NoError(t, json.Unmarshal(wire, &rooms))
	require.Len(t, rooms.Rooms, 1)
	require.Equal(t, allowedRoom, rooms.Rooms[0].ID)
	require.EqualValues(t, 1, f.chat.issues.Load())
	res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "messages_read", Arguments: map[string]any{"room_id": allowedRoom}})
	if err == nil {
		require.True(t, res.IsError)
	}

	res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "message_send", Arguments: map[string]any{"room_id": allowedRoom, "text": "must not send", "idempotency_key": "synthetic"}})
	if err == nil {
		require.True(t, res.IsError)
	}
	require.EqualValues(t, 1, f.chat.reads.Load())
	require.EqualValues(t, 1, f.chat.issues.Load())
}

func TestSamePrincipalSeparateGrantsNeverReusePolicyOrCapability(t *testing.T) {
	t.Parallel()
	f := newFixture(resource)
	secondClaims := f.claims
	secondClaims.GrantID = otherGrant
	secondClaims.AgentID = otherAgent
	secondGrant := f.grant
	secondGrant.Binding.GrantID = otherGrant
	secondGrant.Binding.AgentID = otherAgent
	secondGrant.RoomIDs = []string{otherRoom}
	secondChat := &fakeChat{grant: otherGrant, agent: otherAgent, room: otherRoom}
	admit := func(_ context.Context, token string) (*authv1.ResolveReadGrantResponse, error) {
		switch token {
		case "synthetic-valid":
			return admissionResponse(f.claims, f.grant), nil
		case "synthetic-second":
			return admissionResponse(secondClaims, secondGrant), nil
		default:
			return nil, status.Error(codes.PermissionDenied, "invalid")
		}
	}
	f.chat.admit = admit
	secondChat.admit = admit
	h, err := newHandler(f.config, f.bridge)
	require.NoError(t, err)
	first := rawResponse(h, rawRequest(listRooms))
	require.Equal(t, 200, first.Code, first.Body.String())
	require.Contains(t, first.Body.String(), allowedRoom)
	require.NotContains(t, first.Body.String(), otherRoom)
	r := rawRequest(listRooms)
	r.Header.Set("Authorization", "Bearer synthetic-second")
	second := rawResponse(h, r)
	require.Contains(t, second.Body.String(), "MCP read unavailable")
	require.NotContains(t, second.Body.String(), allowedRoom)
	h, err = newHandler(f.config, &roomBridge{auth: secondChat, chat: secondChat})
	require.NoError(t, err)
	r = rawRequest(listRooms)
	r.Header.Set("Authorization", "Bearer synthetic-second")
	second = rawResponse(h, r)
	require.Equal(t, 200, second.Code, second.Body.String())
	require.Contains(t, second.Body.String(), otherRoom)
	require.NotContains(t, second.Body.String(), allowedRoom)
	require.EqualValues(t, 2, f.chat.reads.Load())
	require.EqualValues(t, 1, secondChat.reads.Load())
}

func TestPrincipalConcurrencyIsBoundedAfterAuthAdmission(t *testing.T) {
	f := newFixture(resource)
	entered := make(chan struct{}, maxPrincipalConcurrent)
	release := make(chan struct{})
	defer close(release)
	f.chat.beforeIssue = func(ctx context.Context) error {
		entered <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	h, err := newHandler(f.config, f.bridge)
	require.NoError(t, err)
	results := make(chan int, maxPrincipalConcurrent)
	for range maxPrincipalConcurrent {
		go func() { results <- rawResponse(h, rawRequest(listRooms)).Code }()
	}
	for range maxPrincipalConcurrent {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("requests did not enter Issue")
		}
	}
	w := rawResponse(h, rawRequest(listTools))
	require.Equal(t, 429, w.Code)
	require.EqualValues(t, 3, f.chat.admissions.Load())
	require.EqualValues(t, 2, f.chat.issues.Load())
	for range maxPrincipalConcurrent {
		select {
		case release <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("Issue did not release")
		}
	}
	for range maxPrincipalConcurrent {
		select {
		case code := <-results:
			require.Equal(t, 200, code)
		case <-time.After(5 * time.Second):
			t.Fatal("request did not finish")
		}
	}
}

func TestGlobalCapacityBoundsAdmissionBeforePrincipalKnown(t *testing.T) {
	f := newFixture(resource)
	entered := make(chan struct{}, maxConcurrent)
	release := make(chan struct{})
	defer close(release)
	f.chat.admit = func(ctx context.Context, token string) (*authv1.ResolveReadGrantResponse, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return f.admission(ctx, token)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	h, err := newHandler(f.config, f.bridge)
	require.NoError(t, err)
	results := make(chan int, maxConcurrent)
	for range maxConcurrent {
		go func() { results <- rawResponse(h, rawRequest(listTools)).Code }()
	}
	for range maxConcurrent {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("requests did not enter Auth")
		}
	}
	w := rawResponse(h, rawRequest(listTools))
	require.Equal(t, 429, w.Code)
	require.EqualValues(t, maxConcurrent, f.chat.admissions.Load())
	require.Zero(t, f.chat.issues.Load())
	for range maxConcurrent {
		select {
		case release <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("admission did not release")
		}
	}
	for range maxConcurrent {
		select {
		case code := <-results:
			require.Contains(t, []int{200, 429}, code)
		case <-time.After(5 * time.Second):
			t.Fatal("request did not finish")
		}
	}
	require.Zero(t, f.chat.issues.Load())
}

func TestC4BridgeRejectsMalformedCapabilityOrProjection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		issue    func(*authv1.IssueReadCapabilityResponse)
		response func(*chatv1.ListGrantedRoomsResponse)
	}{
		{name: "malformed capability", issue: func(r *authv1.IssueReadCapabilityResponse) { r.Capability = "synthetic-secret" }},
		{name: "cap expired", issue: func(r *authv1.IssueReadCapabilityResponse) {
			r.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}},
		{name: "cap too long", issue: func(r *authv1.IssueReadCapabilityResponse) {
			r.ExpiresAt = timestamppb.New(time.Now().Add(time.Minute))
		}},
		{name: "foreign grant", response: func(r *chatv1.ListGrantedRoomsResponse) { r.GrantId = otherGrant }},
		{name: "foreign agent", response: func(r *chatv1.ListGrantedRoomsResponse) { r.AgentId = otherAgent }},
		{name: "foreign room", response: func(r *chatv1.ListGrantedRoomsResponse) { r.Rooms[0].RoomId = otherRoom }},
		{name: "expired response", response: func(r *chatv1.ListGrantedRoomsResponse) { r.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second)) }},
		{name: "response exceeds cap expiry", response: func(r *chatv1.ListGrantedRoomsResponse) { r.ExpiresAt = timestamppb.New(time.Now().Add(time.Minute)) }},
		{name: "unknown kind", response: func(r *chatv1.ListGrantedRoomsResponse) { r.Rooms[0].Kind = chatv1.RoomKind_ROOM_KIND_UNSPECIFIED }},
		{name: "channel roster", response: func(r *chatv1.ListGrantedRoomsResponse) { r.Rooms[0].ParticipantIds = []string{otherAgent} }},
		{name: "wrong direct pair", response: func(r *chatv1.ListGrantedRoomsResponse) {
			r.Rooms[0].Kind = chatv1.RoomKind_ROOM_KIND_DIRECT
			r.Rooms[0].Name = ""
			r.Rooms[0].ParticipantIds = []string{agentID, otherAgent}
		}},
		{name: "duplicate room", response: func(r *chatv1.ListGrantedRoomsResponse) { r.Rooms = append(r.Rooms, r.Rooms[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(resource)
			f.chat.mutateIssue = tc.issue
			f.chat.mutateResponse = tc.response
			r := rawRequest(listRooms)
			r = r.WithContext(metadata.NewOutgoingContext(r.Context(), metadata.Pairs("authorization", "synthetic-secret")))
			w := rawResponse(f.newHandler(t), r)
			require.Equal(t, 200, w.Code)
			require.Contains(t, w.Body.String(), "MCP read unavailable")
			require.NotContains(t, w.Body.String(), "synthetic-secret")
			require.NotContains(t, w.Body.String(), allowedRoom)
			require.NotContains(t, w.Body.String(), capability)
			require.EqualValues(t, 1, f.chat.issues.Load())
			if tc.issue != nil {
				require.Zero(t, f.chat.reads.Load())
			} else {
				require.EqualValues(t, 1, f.chat.reads.Load())
			}
		})
	}
}
