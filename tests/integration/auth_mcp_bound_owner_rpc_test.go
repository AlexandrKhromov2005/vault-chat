package integration

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent/ownerrpc"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ownerreview"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/migration"
)

// Test-only private Gateway->Auth mTLS. No HTTP owner UI, external AS,
// terminal redemption or token issuer is registered.
func TestMCPASStartBoundOwnerRPCActual(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	require.NoError(t, migration.ProvisionRuntime(ctx, pool, "auth_app", "test-runtime-password"))
	runtime := budgetRuntime(t, pool)
	private, public := generateRSAKeys(t)
	tokens, err := jwt.NewManager(private, public, time.Minute, time.Hour)
	require.NoError(t, err)
	users, sessions := repository.NewUserRepository(runtime), repository.NewSessionRepository(runtime)
	hasher := service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	store := newReviewStore(t, runtime)
	budget := repository.NewPasswordBudget(runtime)
	svc, err := service.NewService(users, sessions, hasher, tokens, slog.New(slog.NewTextHandler(io.Discard, nil)), service.WithMCPReviewStore(store), service.WithPasswordBudget(budget))
	require.NoError(t, err)
	endpoint, err := service.NewMCPReviewOwnerEndpoint(ctx, svc)
	require.NoError(t, err)
	handler, err := ownerrpc.NewHandler(endpoint)
	require.NoError(t, err)
	configs := keyPackageRPCConfigs(t, "mcp")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var drop atomic.Bool
	var committed atomic.Int32
	server := grpc.NewServer(configs["auth"].ServerOption(), grpc.ChainUnaryInterceptor(configs["auth"].Unary(), func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		out, callErr := next(ctx, req)
		if info.FullMethod == authv1.MCPOwnerReviewService_ConfirmBoundOwnerReview_FullMethodName && callErr == nil && drop.CompareAndSwap(true, false) {
			committed.Add(1)
			return nil, status.Error(codes.Unavailable, "synthetic response lost after handler commit")
		}
		return out, callErr
	}))
	authv1.RegisterMCPOwnerReviewServiceServer(server, handler)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	addr := listener.Addr().String()
	backend, err := ownerreview.NewRPCBackend(configs["gateway"], addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	conn, err := configs["gateway"].DialRequired(addr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	direct := authv1.NewMCPOwnerReviewServiceClient(conn)
	const password = "synthetic-bound-private-owner-password"
	seed := func(t *testing.T, nearExpiry bool) (pendingConsentFixture, string, domain.MCPBoundReviewRequest) {
		t.Helper()
		f := seedPendingConsent(t, pool)
		hash, err := hasher.Hash(password)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "UPDATE users SET password_hash=$2 WHERE id=$1::uuid", f.owner.owner, hash)
		require.NoError(t, err)
		u, err := users.GetByID(ctx, f.owner.owner)
		require.NoError(t, err)
		access, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, f.session)
		require.NoError(t, err)
		id := uuid.NewString()
		digest := sha256.Sum256([]byte(id))
		if nearExpiry {
			_, err = pool.Exec(ctx, `WITH ts AS MATERIALIZED(SELECT clock_timestamp() AS now)
INSERT INTO mcp_as_transactions(id,handle_digest,owner_user_id,principal_link_id,principal_digest,owner_credential_version,scope,created_at,expires_at)
SELECT $1::uuid,$2,$3::uuid,$4::uuid,mcp_agent_principal_digest($5,$6,$7,$8),3,'mcp:read',ts.now-interval '4 minutes 58 seconds',ts.now+interval '2 seconds' FROM ts`, id, digest[:], f.owner.owner, f.owner.link, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource)
			require.NoError(t, err)
		} else {
			var n int
			require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM mcp_start_as_transaction($1::uuid,$2,$3,$4,$5,$6)`, id, digest[:], f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource).Scan(&n))
			require.Equal(t, 1, n)
		}
		return f, access, domain.MCPBoundReviewRequest{TransactionID: id, AgentID: f.owner.agent, RoomIDs: f.request.RoomIDs, GrantExpiresAt: f.request.GrantExpiresAt}
	}
	assertEffects := func(t *testing.T, f pendingConsentFixture, decision domain.MCPBoundReviewRequest, pending, grants int) {
		t.Helper()
		var actualPending, actualGrants, agentSessions, capabilities, replays int
		require.NoError(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_pending_consents WHERE as_transaction_id=$1::uuid),(SELECT count(*) FROM mcp_grants WHERE agent_user_id=$2::uuid),(SELECT count(*) FROM sessions WHERE user_id=$2::uuid),(SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$2::uuid),(SELECT count(*) FROM mcp_consent_assertion_replays WHERE as_transaction_id=$1::uuid)`, decision.TransactionID, f.owner.agent).Scan(&actualPending, &actualGrants, &agentSessions, &capabilities, &replays))
		require.Equal(t, pending, actualPending)
		require.Equal(t, grants, actualGrants)
		require.Zero(t, agentSessions)
		require.Zero(t, capabilities)
		require.Zero(t, replays)
	}
	f, access, proposal := seed(t, false)
	_, otherAccess, _ := seed(t, false)
	wire := &authv1.PrepareBoundOwnerReviewRequest{AccessToken: access, Origin: reviewTestOrigin, TransactionId: proposal.TransactionID, AgentId: proposal.AgentID, RoomIds: proposal.RoomIDs, GrantExpiresAt: timestamppb.New(proposal.GrantExpiresAt)}
	for _, role := range []string{"chat", "mcp"} {
		wrong, err := configs[role].DialRequired(addr, "auth")
		require.NoError(t, err)
		client := authv1.NewMCPOwnerReviewServiceClient(wrong)
		_, err = client.PrepareBoundOwnerReview(ctx, wire)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		_, err = client.ConfirmBoundOwnerReview(ctx, &authv1.ConfirmBoundOwnerReviewRequest{})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		_, err = client.GetBoundOwnerReviewStatus(ctx, &authv1.GetBoundOwnerReviewStatusRequest{})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.NoError(t, wrong.Close())
	}
	// Independent handler guard without the interceptor, including plaintext.
	plainListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	plainServer := grpc.NewServer()
	authv1.RegisterMCPOwnerReviewServiceServer(plainServer, handler)
	go func() { _ = plainServer.Serve(plainListener) }()
	t.Cleanup(plainServer.Stop)
	plainConn, err := grpc.NewClient(plainListener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = plainConn.Close() })
	plain := authv1.NewMCPOwnerReviewServiceClient(plainConn)
	_, err = plain.PrepareBoundOwnerReview(ctx, wire)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = plain.ConfirmBoundOwnerReview(ctx, &authv1.ConfirmBoundOwnerReviewRequest{})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = plain.GetBoundOwnerReviewStatus(ctx, &authv1.GetBoundOwnerReviewStatusRequest{})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = direct.PrepareBoundOwnerReview(metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "synthetic-metadata")), wire)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	unknown := proto.CloneOf(wire)
	unknown.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
	_, err = direct.PrepareBoundOwnerReview(ctx, unknown)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	_, _, err = backend.PrepareMCPBoundInitialReview(ctx, otherAccess, reviewTestOrigin, proposal)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, _, err = backend.PrepareMCPBoundInitialReview(ctx, access, "https://foreign.example.test", proposal)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	wrongProposal := proposal
	wrongProposal.TransactionID = uuid.NewString()
	_, _, err = backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, wrongProposal)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	var reviews int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_owner_reviews WHERE as_transaction_id=$1::uuid", proposal.TransactionID).Scan(&reviews))
	require.Zero(t, reviews)
	review, challenge, err := backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, proposal)
	require.NoError(t, err)
	require.Equal(t, proposal.TransactionID, review.ASTransactionID)
	require.Equal(t, f.owner.principal, review.Request.Consent.Principal)
	require.Equal(t, proposal.RoomIDs, review.Request.Consent.RoomIDs)
	require.Equal(t, "mcp:read", review.Request.Consent.Scope)
	require.True(t, review.Request.Consent.GrantExpiresAt.Equal(proposal.GrantExpiresAt.Truncate(time.Microsecond)))
	assertEffects(t, f, proposal, 0, 0)
	_, err = backend.ConfirmMCPReviewForOwner(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = backend.MCPReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = backend.ConfirmMCPBoundInitialReview(ctx, otherAccess, password, reviewTestOrigin, review.ID, challenge)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = backend.MCPBoundInitialReviewStatus(ctx, otherAccess, reviewTestOrigin, review.ID)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, "https://foreign.example.test", review.ID, challenge)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	// Same owner, different login family is not the original consent session.
	alternative := uuid.NewString()
	require.NoError(t, sessions.Create(ctx, &domain.Session{ID: alternative, UserID: f.owner.owner, CredentialVersion: 3, ExpiresAt: time.Now().Add(time.Hour)}))
	u, err := users.GetByID(ctx, f.owner.owner)
	require.NoError(t, err)
	switched, _, err := tokens.IssueAccessToken(u.ID, u.Email, u.Username, alternative)
	require.NoError(t, err)
	_, err = backend.ConfirmMCPBoundInitialReview(ctx, switched, password, reviewTestOrigin, review.ID, challenge)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = backend.MCPBoundInitialReviewStatus(ctx, switched, reviewTestOrigin, review.ID)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	ready, err := backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "ready", ready.State)
	require.Empty(t, ready.PendingID)
	drop.Store(true)
	_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.EqualValues(t, 1, committed.Load())
	recovered, err := backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", recovered.State)
	require.NotEmpty(t, recovered.PendingID)
	_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, reviewTestOrigin, review.ID, challenge)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	again, err := backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, review.ID)
	require.NoError(t, err)
	require.Equal(t, recovered, again)
	require.Equal(t, codes.PermissionDenied, status.Code(backend.CancelMCPReview(ctx, access, reviewTestOrigin, review.ID)))
	assertEffects(t, f, proposal, 1, 0)
	t.Run("explicit_cancel", func(t *testing.T) {
		f, access, p := seed(t, false)
		r, c, err := backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, p)
		require.NoError(t, err)
		require.NoError(t, backend.CancelMCPReview(ctx, access, reviewTestOrigin, r.ID))
		s, err := backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, r.ID)
		require.NoError(t, err)
		require.Equal(t, "cancelled", s.State)
		require.Empty(t, s.PendingID)
		_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, reviewTestOrigin, r.ID, c)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		assertEffects(t, f, p, 0, 0)
	})
	t.Run("renewal_initial_boundary", func(t *testing.T) {
		f, access, p := seed(t, false)
		g := repository.NewMCPGrantRepository(runtime)
		old, err := g.Create(ctx, f.owner.owner, f.owner.request)
		require.NoError(t, err)
		require.NoError(t, g.Revoke(ctx, old.OwnerID, old.ID))
		p.Prior = renewalRequestForFixture(f, 2).Prior
		p.RoomIDs = p.RoomIDs[:1]
		_, _, err = backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, p)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		initial := p
		initial.Prior = domain.MCPConsentRenewal{}
		_, _, err = backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, initial)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		r, c, err := svc.PrepareMCPBoundReview(ctx, access, reviewTestOrigin, p)
		require.NoError(t, err)
		_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, reviewTestOrigin, r.ID, c)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		_, err = backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, r.ID)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		s, err := svc.MCPBoundReviewStatus(ctx, access, reviewTestOrigin, r.ID)
		require.NoError(t, err)
		require.Equal(t, "ready", s.State)
		require.Empty(t, s.PendingID)
		var claimed, verified *time.Time
		require.NoError(t, pool.QueryRow(ctx, "SELECT bound_claimed_at,bound_password_verified_at FROM mcp_as_transactions WHERE id=$1::uuid", p.TransactionID).Scan(&claimed, &verified))
		require.Nil(t, claimed)
		require.Nil(t, verified)
		assertEffects(t, f, p, 0, 1)
	})
	t.Run("shared_budget", func(t *testing.T) {
		f, access, p := seed(t, false)
		r, c, err := backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, p)
		require.NoError(t, err)
		u, err := users.GetByID(ctx, f.owner.owner)
		require.NoError(t, err)
		account := sha256.Sum256([]byte(strings.ToLower(u.Email)))
		for range 5 {
			allowed, err := budget.Consume(ctx, account)
			require.NoError(t, err)
			require.True(t, allowed)
		}
		_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, reviewTestOrigin, r.ID, c)
		require.Equal(t, codes.ResourceExhausted, status.Code(err))
		s, err := backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, r.ID)
		require.NoError(t, err)
		require.Equal(t, "claimed", s.State)
		assertEffects(t, f, p, 0, 0)
	})
	t.Run("expiry", func(t *testing.T) {
		f, access, p := seed(t, true)
		r, c, err := backend.PrepareMCPBoundInitialReview(ctx, access, reviewTestOrigin, p)
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			var expired bool
			queryErr := pool.QueryRow(ctx, "SELECT expires_at<=clock_timestamp() FROM mcp_as_transactions WHERE id=$1::uuid", p.TransactionID).Scan(&expired)
			return queryErr == nil && expired
		}, 3*time.Second, 20*time.Millisecond)
		s, err := backend.MCPBoundInitialReviewStatus(ctx, access, reviewTestOrigin, r.ID)
		require.NoError(t, err)
		require.Equal(t, "expired", s.State)
		_, err = backend.ConfirmMCPBoundInitialReview(ctx, access, password, reviewTestOrigin, r.ID, c)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		assertEffects(t, f, p, 0, 0)
	})
}
