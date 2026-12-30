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

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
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
	otherAgent  = "66666666-6666-4666-8666-666666666666"
	initialize  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"wire-test","version":"1.0"}}}`
	listTools   = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	listRooms   = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rooms_list","arguments":{}}}`
)

type fakeChat struct {
	identity string
	reads    atomic.Int32
	sends    atomic.Int32
	fail     bool
}

func (c *fakeChat) UserID() string { return c.identity }

func (c *fakeChat) ListRooms(context.Context) ([]agentconnector.Room, error) {
	c.reads.Add(1)
	if c.fail {
		return nil, errors.New("synthetic-secret should never cross the boundary")
	}
	return []agentconnector.Room{{ID: allowedRoom, Kind: "channel", Name: "allowed"}, {ID: otherRoom, Kind: "channel", Name: "other"}}, nil
}

func (c *fakeChat) Messages(_ context.Context, roomID, _ string, _ int) ([]agentconnector.Message, string, error) {
	c.reads.Add(1)
	return []agentconnector.Message{{ID: "synthetic-message", RoomID: roomID, SenderID: "synthetic-peer", Text: "synthetic hello", Sequence: 1}}, "", nil
}

func (*fakeChat) User(_ context.Context, id string) (agentconnector.UserProfile, error) {
	return agentconnector.UserProfile{UserID: id, Username: "syntheticpeer"}, nil
}

func (c *fakeChat) SendMessage(context.Context, string, string, string) (agentconnector.Message, error) {
	c.sends.Add(1)
	return agentconnector.Message{}, errors.New("must not be called")
}

type fixture struct {
	config        Config
	claims        Claims
	grant         Grant
	delegated     DelegatedClient
	chat          *fakeChat
	verifications atomic.Int32
	resolutions   atomic.Int32
	providers     atomic.Int32
	verifyErr     error
	grantErr      error
	providerErr   error
}

func newFixture(url string) *fixture {
	principal := Principal{Issuer: issuer, Subject: "synthetic-user", ClientID: "synthetic-client"}
	binding := Binding{Principal: principal, GrantID: grantID, AgentID: agentID}
	chat := &fakeChat{identity: agentID}
	now := time.Now().Truncate(time.Second)
	return &fixture{config: Config{Enabled: true, ResourceURL: url, Issuer: issuer, AllowedOrigins: []string{"https://client.example.test"}},
		claims:    Claims{Principal: principal, GrantID: grantID, AgentID: agentID, Audience: url, Resource: url, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Scopes: []string{ReadScope}},
		grant:     Grant{Binding: binding, RoomIDs: []string{allowedRoom}, ReadAllowed: true, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
		delegated: DelegatedClient{Binding: binding, Client: chat}, chat: chat}
}

func (f *fixture) deps() Dependencies {
	return Dependencies{
		VerifyToken: func(_ context.Context, token string) (Claims, error) {
			f.verifications.Add(1)
			if token != "synthetic-valid" {
				return Claims{}, errors.New("synthetic-secret")
			}
			return f.claims, f.verifyErr
		},
		ResolveGrant: func(_ context.Context, principal Principal, id string) (Grant, error) {
			f.resolutions.Add(1)
			if principal != f.claims.Principal || id != f.claims.GrantID {
				return Grant{}, errors.New("synthetic-secret")
			}
			return f.grant, f.grantErr
		},
		ClientForGrant: func(_ context.Context, binding Binding) (DelegatedClient, error) {
			f.providers.Add(1)
			if binding != f.grant.Binding {
				return DelegatedClient{}, errors.New("synthetic-secret")
			}
			return f.delegated, f.providerErr
		},
	}
}

func (f *fixture) newHandler(t *testing.T) http.Handler {
	t.Helper()
	h, err := NewHandler(f.config, f.deps())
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
	for _, config := range []Config{
		{}, {Enabled: true, Issuer: issuer, ResourceURL: "http://mcp.example.test/mcp"},
		{Enabled: true, Issuer: issuer, ResourceURL: "https://mcp.example.test/other"},
		{Enabled: true, Issuer: issuer, ResourceURL: resource + "?secret=value"},
		{Enabled: true, Issuer: issuer, ResourceURL: resource, AllowedOrigins: []string{"https://*"}},
		{Enabled: true, Issuer: "http://issuer.example.test", ResourceURL: resource},
	} {
		h, err := NewHandler(config, f.deps())
		require.Error(t, err)
		require.Nil(t, h)
	}
	for _, deps := range []Dependencies{{}, {VerifyToken: f.deps().VerifyToken}, {VerifyToken: f.deps().VerifyToken, ResolveGrant: f.deps().ResolveGrant}} {
		h, err := NewHandler(f.config, deps)
		require.Error(t, err)
		require.Nil(t, h)
	}
}

func TestHTTPBoundaryRejectsUntrustedRequestsBeforeDependencies(t *testing.T) {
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(resource)
			r := rawRequest(initialize)
			tc.mutate(r)
			w := rawResponse(f.newHandler(t), r)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			require.Zero(t, f.verifications.Load())
			require.Zero(t, f.resolutions.Load())
			require.Zero(t, f.providers.Load())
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
		require.Zero(t, f.verifications.Load())
	}
}

func TestHandlerRejectsInvalidTokenGrantAndDelegatedBinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*fixture)
		status int
	}{
		{"verifier error", func(f *fixture) { f.verifyErr = errors.New("synthetic-secret") }, 401},
		{"issuer mismatch", func(f *fixture) { f.claims.Principal.Issuer = "https://other.example.test" }, 401},
		{"audience mismatch", func(f *fixture) { f.claims.Audience = "https://other.example.test/mcp" }, 401},
		{"resource mismatch", func(f *fixture) { f.claims.Resource = "https://other.example.test/mcp" }, 401},
		{"expired token", func(f *fixture) { f.claims.ExpiresAt = time.Now().Add(-time.Second) }, 401},
		{"missing agent claim", func(f *fixture) { f.claims.AgentID = "" }, 401},
		{"invalid agent claim", func(f *fixture) { f.claims.AgentID = "*" }, 401},
		{"missing issue time", func(f *fixture) { f.claims.IssuedAt = time.Time{} }, 401},
		{"future issue time", func(f *fixture) { f.claims.IssuedAt = time.Now().Add(time.Minute) }, 401},
		{"missing principal", func(f *fixture) { f.claims.Principal.Subject = "" }, 401},
		{"missing scope", func(f *fixture) { f.claims.Scopes = []string{"mcp:send"} }, 403},
		{"grant resolver error", func(f *fixture) { f.grantErr = errors.New("synthetic-secret") }, 403},
		{"other principal", func(f *fixture) { f.grant.Binding.Principal.Subject = "other" }, 403},
		{"other client", func(f *fixture) { f.grant.Binding.Principal.ClientID = "other" }, 403},
		{"other grant same principal", func(f *fixture) { f.grant.Binding.GrantID = otherGrant }, 403},
		{"same grant and principal different agent", func(f *fixture) {
			f.grant.Binding.AgentID = otherAgent
			f.delegated.Binding = f.grant.Binding
			f.delegated.Client = &fakeChat{identity: otherAgent}
		}, 403},
		{"missing grant creation time", func(f *fixture) { f.grant.CreatedAt = time.Time{} }, 403},
		{"pre-grant token", func(f *fixture) { f.grant.CreatedAt = f.claims.IssuedAt.Add(time.Second) }, 403},
		{"ambiguous same-second issue", func(f *fixture) { f.grant.CreatedAt = f.claims.IssuedAt.Add(time.Microsecond) }, 403},
		{"revoked grant", func(f *fixture) { f.grant.Revoked = true }, 403},
		{"expired grant", func(f *fixture) { f.grant.ExpiresAt = time.Now().Add(-time.Second) }, 403},
		{"grant denies read", func(f *fixture) { f.grant.ReadAllowed = false }, 403},
		{"wildcard room", func(f *fixture) { f.grant.RoomIDs = []string{"*"} }, 403},
		{"empty rooms", func(f *fixture) { f.grant.RoomIDs = nil }, 403},
		{"delegated credentials unavailable", func(f *fixture) { f.providerErr = errors.New("synthetic-secret") }, 503},
		{"provider other grant", func(f *fixture) { f.delegated.Binding.GrantID = otherGrant }, 503},
		{"provider other agent", func(f *fixture) { f.delegated.Binding.AgentID = otherAgent }, 503},
		{"provider mismatched authenticated user", func(f *fixture) { f.delegated.Client = &fakeChat{identity: otherAgent} }, 503},
		{"provider other subject", func(f *fixture) { f.delegated.Binding.Principal.Subject = "other" }, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(resource)
			tc.mutate(f)
			w := rawResponse(f.newHandler(t), rawRequest(initialize))
			require.Equal(t, tc.status, w.Code, w.Body.String())
			require.NotContains(t, w.Body.String(), "synthetic-secret")
			require.Zero(t, f.chat.reads.Load())
			require.Zero(t, f.chat.sends.Load())
			if tc.status != http.StatusServiceUnavailable {
				require.Zero(t, f.providers.Load())
			}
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
	require.Contains(t, w.Body.String(), "messages_read")
	require.NotContains(t, w.Body.String(), "message_send")
	require.Empty(t, w.Header().Get("Mcp-Session-Id"))
	f.chat.fail = true
	w = rawResponse(h, rawRequest(listRooms))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "delegated Gateway operation failed")
	require.NotContains(t, w.Body.String(), "synthetic-secret")
	f.grant.Revoked = true
	w = rawResponse(h, rawRequest(listRooms))
	require.Equal(t, 403, w.Code, w.Body.String())
	require.EqualValues(t, 3, f.resolutions.Load())
	require.EqualValues(t, 2, f.providers.Load())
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
	require.ElementsMatch(t, []string{"rooms_list", "messages_read"}, names)
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	require.NoError(t, err)
	require.False(t, res.IsError)
	wire, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	var rooms agentmcp.RoomsOutput
	require.NoError(t, json.Unmarshal(wire, &rooms))
	require.Len(t, rooms.Rooms, 1)
	require.Equal(t, allowedRoom, rooms.Rooms[0].ID)
	res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "messages_read", Arguments: map[string]any{"room_id": allowedRoom}})
	require.NoError(t, err)
	require.False(t, res.IsError)
	wire, err = json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	var messages agentmcp.MessagesOutput
	require.NoError(t, json.Unmarshal(wire, &messages))
	require.Len(t, messages.Messages, 1)
	require.Equal(t, "synthetic hello", messages.Messages[0].Text)
	res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "messages_read", Arguments: map[string]any{"room_id": otherRoom}})
	require.NoError(t, err)
	require.True(t, res.IsError)
	res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "message_send", Arguments: map[string]any{"room_id": allowedRoom, "text": "must not send", "idempotency_key": "synthetic"}})
	if err == nil {
		require.True(t, res.IsError)
	}
	require.EqualValues(t, 2, f.chat.reads.Load())
	require.Zero(t, f.chat.sends.Load())
}

func TestSamePrincipalSeparateGrantsNeverReusePolicyOrClient(t *testing.T) {
	t.Parallel()
	f := newFixture(resource)
	secondClaims := f.claims
	secondClaims.GrantID = otherGrant
	secondClaims.AgentID = otherAgent
	secondGrant := f.grant
	secondGrant.Binding.GrantID = otherGrant
	secondGrant.Binding.AgentID = otherAgent
	secondGrant.RoomIDs = []string{otherRoom}
	secondChat := &fakeChat{identity: otherAgent}
	deps := Dependencies{
		VerifyToken: func(_ context.Context, token string) (Claims, error) {
			switch token {
			case "synthetic-valid":
				return f.claims, nil
			case "synthetic-second":
				return secondClaims, nil
			default:
				return Claims{}, errors.New("invalid")
			}
		},
		ResolveGrant: func(_ context.Context, principal Principal, id string) (Grant, error) {
			if principal != f.claims.Principal {
				return Grant{}, errors.New("invalid")
			}
			switch id {
			case grantID:
				return f.grant, nil
			case otherGrant:
				return secondGrant, nil
			default:
				return Grant{}, errors.New("invalid")
			}
		},
		ClientForGrant: func(_ context.Context, binding Binding) (DelegatedClient, error) {
			switch binding {
			case f.grant.Binding:
				return f.delegated, nil
			case secondGrant.Binding:
				return DelegatedClient{Binding: binding, Client: secondChat}, nil
			default:
				return DelegatedClient{}, errors.New("invalid")
			}
		},
	}
	h, err := NewHandler(f.config, deps)
	require.NoError(t, err)
	first := rawResponse(h, rawRequest(listRooms))
	require.Equal(t, 200, first.Code, first.Body.String())
	require.Contains(t, first.Body.String(), allowedRoom)
	require.NotContains(t, first.Body.String(), otherRoom)
	r := rawRequest(listRooms)
	r.Header.Set("Authorization", "Bearer synthetic-second")
	second := rawResponse(h, r)
	require.Equal(t, 200, second.Code, second.Body.String())
	require.Contains(t, second.Body.String(), otherRoom)
	require.NotContains(t, second.Body.String(), allowedRoom)
	require.EqualValues(t, 1, f.chat.reads.Load())
	require.EqualValues(t, 1, secondChat.reads.Load())
}

func TestPrincipalConcurrencyIsBounded(t *testing.T) {
	f := newFixture(resource)
	entered := make(chan struct{}, maxPrincipalConcurrent)
	release := make(chan struct{})
	defer close(release)
	deps := f.deps()
	deps.ResolveGrant = func(ctx context.Context, _ Principal, _ string) (Grant, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return f.grant, nil
		case <-ctx.Done():
			return Grant{}, ctx.Err()
		}
	}
	h, err := NewHandler(f.config, deps)
	require.NoError(t, err)
	results := make(chan int, maxPrincipalConcurrent)
	for range maxPrincipalConcurrent {
		go func() { results <- rawResponse(h, rawRequest(listTools)).Code }()
	}
	for range maxPrincipalConcurrent {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("requests did not enter resolver")
		}
	}
	w := rawResponse(h, rawRequest(listTools))
	require.Equal(t, 429, w.Code)
	// Let the previous requests complete without retaining their principal slots.
	for range maxPrincipalConcurrent {
		select {
		case release <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("resolver did not release")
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
