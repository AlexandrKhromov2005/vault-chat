package mcpread

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
)

const (
	admissionIssuer   = "https://issuer.example.test"
	admissionResource = "https://mcp.example.test/mcp"
	admissionGrant    = "11111111-1111-4111-8111-111111111111"
	admissionAgent    = "22222222-2222-4222-8222-222222222222"
	admissionOwner    = "33333333-3333-4333-8333-333333333333"
	admissionRoom     = "44444444-4444-4444-8444-444444444444"
	admissionForeign  = "55555555-5555-4555-8555-555555555555"
	admissionBearer   = "synthetic-external-only"
)

type admissionVerifier struct {
	claims httpserver.Claims
	calls  int
	err    error
}

func (v *admissionVerifier) Verify(_ context.Context, bearer string) (httpserver.Claims, error) {
	v.calls++
	if bearer != admissionBearer {
		return httpserver.Claims{}, errors.New("synthetic-secret")
	}
	return v.claims, v.err
}

type admissionStore struct {
	grant     domain.MCPGrant
	calls     int
	principal domain.MCPPrincipal
	id, scope string
	err       error
}

func (s *admissionStore) ResolveCurrent(_ context.Context, p domain.MCPPrincipal, id, scope string) (*domain.MCPGrant, error) {
	s.calls++
	s.principal, s.id, s.scope = p, id, scope
	return &s.grant, s.err
}
func admissionFixture() (*admissionVerifier, *admissionStore) {
	now := time.Now().Truncate(time.Second)
	p := httpserver.Principal{Issuer: admissionIssuer, Subject: "synthetic-subject", ClientID: "synthetic-client"}
	claims := httpserver.Claims{Principal: p, GrantID: admissionGrant, AgentID: admissionAgent, Audience: admissionResource, Resource: admissionResource, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), Scopes: []string{httpserver.ReadScope}}
	grant := domain.MCPGrant{ID: admissionGrant, AgentID: admissionAgent, OwnerID: admissionOwner, Principal: domain.MCPPrincipal{Issuer: p.Issuer, Subject: p.Subject, ClientID: p.ClientID, Resource: admissionResource}, RoomIDs: []string{admissionRoom}, Scope: httpserver.ReadScope, Version: 1, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	return &admissionVerifier{claims: claims}, &admissionStore{grant: grant}
}

func TestResolveReadAdmissionExactCurrentBinding(t *testing.T) {
	v, s := admissionFixture()
	r, err := NewResolver(v, s, admissionIssuer, admissionResource)
	require.NoError(t, err)
	result, err := r.Resolve(t.Context(), admissionBearer)
	require.NoError(t, err)
	require.True(t, result.Valid(time.Now()))
	require.Equal(t, v.claims, result.Claims)
	require.Equal(t, s.grant, result.Grant)
	require.Equal(t, s.grant.Principal, s.principal)
	require.Equal(t, admissionGrant, s.id)
	require.Equal(t, httpserver.ReadScope, s.scope)
	require.Equal(t, 1, v.calls)
	require.Equal(t, 1, s.calls)
	// Snapshot slices must not alias mutable store/verifier memory.
	v.claims.Scopes[0] = "mcp:send"
	s.grant.RoomIDs[0] = admissionForeign
	require.Equal(t, []string{httpserver.ReadScope}, result.Claims.Scopes)
	require.Equal(t, []string{admissionRoom}, result.Grant.RoomIDs)
	// No cached grant or positive verifier result exists.
	v.claims.Scopes[0] = httpserver.ReadScope
	s.err = repository.ErrMCPGrantDenied
	result, err = r.Resolve(t.Context(), admissionBearer)
	require.ErrorIs(t, err, ErrMCPReadDenied)
	require.Nil(t, result)
	require.Equal(t, 2, v.calls)
	require.Equal(t, 2, s.calls)
}

func TestResolveReadAdmissionRejectsInvalidClaimsBeforeStore(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*admissionVerifier)
	}{
		{"wrong issuer", func(v *admissionVerifier) { v.claims.Principal.Issuer = "https://other.example.test" }},
		{"wrong audience", func(v *admissionVerifier) { v.claims.Audience = "https://other.example.test/mcp" }},
		{"wrong resource", func(v *admissionVerifier) { v.claims.Resource = "https://other.example.test/mcp" }},
		{"missing subject", func(v *admissionVerifier) { v.claims.Principal.Subject = "" }},
		{"bad client", func(v *admissionVerifier) { v.claims.Principal.ClientID = "a b" }},
		{"missing grant", func(v *admissionVerifier) { v.claims.GrantID = "" }},
		{"missing agent", func(v *admissionVerifier) { v.claims.AgentID = "*" }},
		{"scope", func(v *admissionVerifier) { v.claims.Scopes = []string{"mcp:send"} }},
		{"extra scope", func(v *admissionVerifier) { v.claims.Scopes = append(v.claims.Scopes, "mcp:send") }},
		{"missing iat", func(v *admissionVerifier) { v.claims.IssuedAt = time.Time{} }},
		{"future iat", func(v *admissionVerifier) { v.claims.IssuedAt = time.Now().Add(time.Second) }},
		{"expired", func(v *admissionVerifier) { v.claims.ExpiresAt = time.Now().Add(-time.Second) }},
		{"too long", func(v *admissionVerifier) { v.claims.ExpiresAt = v.claims.IssuedAt.Add(6 * time.Minute) }},
		{"AS failure", func(v *admissionVerifier) { v.err = errors.New("synthetic-secret") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, s := admissionFixture()
			tc.change(v)
			r, err := NewResolver(v, s, admissionIssuer, admissionResource)
			require.NoError(t, err)
			result, err := r.Resolve(t.Context(), admissionBearer)
			require.ErrorIs(t, err, ErrMCPReadDenied)
			require.Nil(t, result)
			require.Zero(t, s.calls)
		})
	}
}

func TestResolveReadAdmissionRejectsForeignOrStaleGrant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*admissionStore)
	}{
		{"foreign principal", func(s *admissionStore) { s.grant.Principal.Subject = "other" }},
		{"foreign client", func(s *admissionStore) { s.grant.Principal.ClientID = "other" }},
		{"foreign resource", func(s *admissionStore) { s.grant.Principal.Resource = "https://other.example.test/mcp" }},
		{"foreign grant", func(s *admissionStore) { s.grant.ID = admissionForeign }},
		{"foreign agent", func(s *admissionStore) { s.grant.AgentID = admissionForeign }},
		{"invalid owner", func(s *admissionStore) { s.grant.OwnerID = "*" }},
		{"same owner agent", func(s *admissionStore) { s.grant.OwnerID = admissionAgent }},
		{"revoked", func(s *admissionStore) { s.err = repository.ErrMCPGrantDenied }},
		{"version", func(s *admissionStore) { s.grant.Version = 2 }},
		{"scope", func(s *admissionStore) { s.grant.Scope = "mcp:send" }},
		{"empty rooms", func(s *admissionStore) { s.grant.RoomIDs = nil }},
		{"duplicate rooms", func(s *admissionStore) { s.grant.RoomIDs = []string{admissionRoom, admissionRoom} }},
		{"bad room", func(s *admissionStore) { s.grant.RoomIDs = []string{"*"} }},
		{"expired", func(s *admissionStore) { s.grant.ExpiresAt = time.Now().Add(-time.Second) }},
		{"too long grant", func(s *admissionStore) { s.grant.ExpiresAt = s.grant.CreatedAt.Add(721 * time.Hour) }},
		{"missing created", func(s *admissionStore) { s.grant.CreatedAt = time.Time{} }},
		{"pre-grant token", func(s *admissionStore) { s.grant.CreatedAt = time.Now() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, s := admissionFixture()
			tc.change(s)
			r, err := NewResolver(v, s, admissionIssuer, admissionResource)
			require.NoError(t, err)
			result, err := r.Resolve(t.Context(), admissionBearer)
			require.ErrorIs(t, err, ErrMCPReadDenied)
			require.Nil(t, result)
			require.Equal(t, 1, s.calls)
		})
	}
}

func TestResolveReadAdmissionFailsClosedAndBoundsInput(t *testing.T) {
	v, s := admissionFixture()
	for _, tc := range []struct {
		v                Verifier
		s                CurrentGrantStore
		issuer, resource string
	}{
		{nil, s, admissionIssuer, admissionResource}, {v, nil, admissionIssuer, admissionResource},
		{v, s, "http://issuer.example.test", admissionResource}, {v, s, admissionIssuer, "https://mcp.example.test/other"},
	} {
		r, err := NewResolver(tc.v, tc.s, tc.issuer, tc.resource)
		require.Error(t, err)
		require.Nil(t, r)
	}
	r, err := NewResolver(v, s, admissionIssuer, admissionResource)
	require.NoError(t, err)
	for _, token := range []string{"", "x y", "x\x00y", "é"} {
		got, err := r.Resolve(t.Context(), token)
		require.ErrorIs(t, err, ErrMCPReadDenied)
		require.Nil(t, got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := r.Resolve(ctx, admissionBearer)
	require.ErrorIs(t, err, ErrMCPReadDenied)
	require.Nil(t, got)
	require.Zero(t, v.calls)
	s.err = errors.New("synthetic-secret")
	got, err = r.Resolve(t.Context(), admissionBearer)
	require.ErrorIs(t, err, ErrMCPReadUnavailable)
	require.Nil(t, got)
	require.NotContains(t, err.Error(), "synthetic-secret")
}
