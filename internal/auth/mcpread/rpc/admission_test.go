package rpc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
)

type fakeAdmission struct {
	admitted *mcpread.Admission
	calls    int
	bearer   string
	deadline time.Time
	err      error
}

func (f *fakeAdmission) Resolve(ctx context.Context, bearer string) (*mcpread.Admission, error) {
	f.calls++
	f.bearer = bearer
	f.deadline, _ = ctx.Deadline()
	return f.admitted, f.err
}
func newFakeAdmission() *fakeAdmission {
	now := time.Now().Truncate(time.Second)
	p := httpserver.Principal{Issuer: "https://issuer.example.test", Subject: "synthetic-subject", ClientID: "synthetic-client"}
	resource := "https://mcp.example.test/mcp"
	return &fakeAdmission{admitted: &mcpread.Admission{
		Claims: httpserver.Claims{Principal: p, GrantID: syntheticGrant, AgentID: syntheticAgent, Audience: resource, Resource: resource, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), Scopes: []string{httpserver.ReadScope}},
		Grant:  domain.MCPGrant{ID: syntheticGrant, AgentID: syntheticAgent, OwnerID: syntheticOwner, Principal: domain.MCPPrincipal{Issuer: p.Issuer, Subject: p.Subject, ClientID: p.ClientID, Resource: resource}, RoomIDs: []string{syntheticRoom}, Scope: httpserver.ReadScope, Version: 1, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
	}}
}

func TestResolveReadGrantIndependentCallerAndNoMint(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
		code codes.Code
	}{
		{"mcp", tlsPeer(t, true, "spiffe://vault-chat/service/mcp"), codes.OK},
		{"chat", tlsPeer(t, true, "spiffe://vault-chat/service/chat"), codes.PermissionDenied},
		{"gateway", tlsPeer(t, true, "spiffe://vault-chat/service/gateway"), codes.PermissionDenied},
		{"auth", tlsPeer(t, true, "spiffe://vault-chat/service/auth"), codes.PermissionDenied},
		{"foreign", tlsPeer(t, true, "spiffe://evil/service/mcp"), codes.Unauthenticated},
		{"unverified", tlsPeer(t, false, "spiffe://vault-chat/service/mcp"), codes.Unauthenticated},
		{"plaintext", t.Context(), codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newFakeAdmission(), newFakeBroker()
			h := &Handler{broker: b, resolver: a}
			ctx := metadata.NewIncomingContext(tc.ctx, metadata.Pairs("x-service-identity", "mcp"))
			result, err := h.ResolveReadGrant(ctx, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
			require.Equal(t, tc.code, status.Code(err))
			require.Zero(t, b.issueCalls)
			require.Zero(t, b.consumeCalls)
			if tc.code != codes.OK {
				require.Nil(t, result)
				require.Zero(t, a.calls)
				return
			}
			require.Equal(t, 1, a.calls)
			require.Equal(t, syntheticBearer, a.bearer)
			require.False(t, a.deadline.IsZero())
			require.Equal(t, syntheticGrant, result.GetGrantId())
			require.Equal(t, syntheticOwner, result.GetOwnerId())
			require.Equal(t, syntheticAgent, result.GetAgentId())
			require.Equal(t, []string{syntheticRoom}, result.GetRoomIds())
			require.Equal(t, httpserver.ReadScope, result.GetScope())
			require.Equal(t, a.admitted.Claims.Resource, result.GetResource())
			require.Equal(t, a.admitted.Claims.Audience, result.GetAudience())
			require.True(t, result.GetTokenIssuedAt().AsTime().Equal(a.admitted.Claims.IssuedAt))
			require.True(t, result.GetGrantCreatedAt().AsTime().Equal(a.admitted.Grant.CreatedAt))
			wire, err := proto.Marshal(result)
			require.NoError(t, err)
			require.NotContains(t, string(wire), syntheticBearer)
		})
	}
}

func TestResolveReadGrantBoundsAndRedacts(t *testing.T) {
	f := newFakeAdmission()
	h := &Handler{resolver: f}
	ctx := tlsPeer(t, true, "spiffe://vault-chat/service/mcp")
	unknown := &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer}
	unknown.ProtoReflect().SetUnknown([]byte{0x10, 0x01})
	for _, req := range []*authv1.ResolveReadGrantRequest{nil, {}, unknown, {OauthAccessToken: strings.Repeat("x", 4097)}, {OauthAccessToken: "x y"}, {OauthAccessToken: "x\x00y"}, {OauthAccessToken: strings.Repeat("é", 2048)}} {
		got, err := h.ResolveReadGrant(ctx, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Nil(t, got)
	}
	withAuth := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer synthetic-secret"))
	result, err := h.ResolveReadGrant(withAuth, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Nil(t, result)
	require.Zero(t, f.calls)
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{{mcpread.ErrMCPReadDenied, codes.PermissionDenied}, {errors.New("synthetic-secret"), codes.Unavailable}} {
		f.err = tc.err
		result, err = h.ResolveReadGrant(ctx, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
		require.Equal(t, tc.code, status.Code(err))
		require.Nil(t, result)
		require.NotContains(t, err.Error(), "synthetic-secret")
	}
	f.err = nil
	f.admitted = nil
	result, err = h.ResolveReadGrant(ctx, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, result)
	absent := &Handler{}
	result, err = absent.ResolveReadGrant(ctx, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, result)
	_, err = NewHandlerWithResolver(nil, nil)
	require.Error(t, err)
}

func TestResolveReadGrantRejectsInvalidResponseEvidence(t *testing.T) {
	for _, change := range []func(*mcpread.Admission){
		func(a *mcpread.Admission) { a.Grant.AgentID = syntheticOwner },
		func(a *mcpread.Admission) { a.Grant.ID = "*" },
		func(a *mcpread.Admission) { a.Grant.Principal.Subject = "other" },
		func(a *mcpread.Admission) { a.Grant.RoomIDs = []string{syntheticRoom, syntheticRoom} },
		func(a *mcpread.Admission) { a.Grant.Version = 2 },
		func(a *mcpread.Admission) { a.Claims.ExpiresAt = time.Now().Add(-time.Second) },
		func(a *mcpread.Admission) { a.Grant.CreatedAt = a.Claims.IssuedAt.Add(time.Microsecond) },
	} {
		f := newFakeAdmission()
		change(f.admitted)
		h := &Handler{resolver: f}
		result, err := h.ResolveReadGrant(tlsPeer(t, true, "spiffe://vault-chat/service/mcp"), &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
		require.Nil(t, result)
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
}
