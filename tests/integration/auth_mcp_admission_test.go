package integration

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	authrpc "github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread/rpc"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
)

// Atomic snapshot makes test-only AS evidence changes race-safe across
// loopback gRPC handler goroutines.
type mcpAdmissionVerifier struct {
	claims atomic.Pointer[httpserver.Claims]
	calls  atomic.Int32
}

func (v *mcpAdmissionVerifier) Verify(_ context.Context, bearer string) (httpserver.Claims, error) {
	v.calls.Add(1)
	if bearer != "synthetic-oauth-only" {
		return httpserver.Claims{}, errors.New("synthetic verifier denied")
	}
	return *v.claims.Load(), nil
}

// Real Auth PostgreSQL with independently verified private Auth workload
// boundary. Only the authoritative AS verifier is a synthetic fixture. No
// capability is minted by admission, no ordinary user session is created.
func TestMCPResolveReadGrantRealTLSCurrentStateNoMint(t *testing.T) {
	pool := newTestPool(t)
	f, g, fixtureVerifier, broker := mcpCapabilityFixture(t, pool)
	v := &mcpAdmissionVerifier{}
	original := fixtureVerifier.claims
	v.claims.Store(&original)
	grants := repository.NewMCPGrantRepository(pool)
	resolver, err := mcpread.NewResolver(v, grants, f.principal.Issuer, f.principal.Resource)
	require.NoError(t, err)
	handler, err := authrpc.NewHandlerWithResolver(broker, resolver)
	require.NoError(t, err)
	cfg := keyPackageRPCConfigs(t, "mcp")
	addr := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterMCPDelegationServiceServer(s, handler) })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := cfg["mcp"].DialRequired(addr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	wrongConn, err := cfg["gateway"].DialRequired(addr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = wrongConn.Close() })
	client := authv1.NewMCPDelegationServiceClient(conn)
	wrong := authv1.NewMCPDelegationServiceClient(wrongConn)
	req := &authv1.ResolveReadGrantRequest{OauthAccessToken: "synthetic-oauth-only"}
	response, err := wrong.ResolveReadGrant(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, response)
	require.Zero(t, v.calls.Load())
	response, err = client.ResolveReadGrant(ctx, req)
	require.NoError(t, err)
	require.Equal(t, g.ID, response.GetGrantId())
	require.Equal(t, g.AgentID, response.GetAgentId())
	require.Equal(t, g.OwnerID, response.GetOwnerId())
	require.Equal(t, g.RoomIDs, response.GetRoomIds())
	require.Equal(t, f.principal.Subject, response.GetSubject())
	require.Equal(t, f.principal.ClientID, response.GetClientId())
	require.Equal(t, f.principal.Issuer, response.GetIssuer())
	require.Equal(t, f.principal.Resource, response.GetResource())
	require.Equal(t, f.principal.Resource, response.GetAudience())
	require.Equal(t, g.Scope, response.GetScope())
	require.Equal(t, g.Version, response.GetGrantVersion())
	require.True(t, g.CreatedAt.Equal(response.GetGrantCreatedAt().AsTime()))
	require.True(t, g.ExpiresAt.Equal(response.GetGrantExpiresAt().AsTime()))
	require.EqualValues(t, 1, v.calls.Load())
	// Foreign/stale AS evidence is rejected by Auth even for valid mTLS.
	foreign := original
	foreign.AgentID = f.owner
	v.claims.Store(&foreign)
	response, err = client.ResolveReadGrant(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, response)
	expired := original
	expired.ExpiresAt = time.Now().Add(-time.Second)
	v.claims.Store(&expired)
	response, err = client.ResolveReadGrant(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, response)
	v.claims.Store(&original)
	require.NoError(t, grants.Revoke(ctx, f.owner, g.ID))
	response, err = client.ResolveReadGrant(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, response)
	require.EqualValues(t, 4, v.calls.Load(), "admission never caches positive authorization")
	var capabilities, sessions int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM mcp_read_capabilities WHERE grant_id=$1`, g.ID).Scan(&capabilities))
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, f.agent).Scan(&sessions))
	require.Zero(t, capabilities)
	require.Zero(t, sessions)
}
