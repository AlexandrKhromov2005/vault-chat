package handler

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

const pairHandlerActor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const pairHandlerPeer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
const pairHandlerRoom = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
const pairHandlerToken = "synthetic-test-token"

type pairBoundaryIdentity struct {
	IdentityClient
	calls int
	valid bool
	token string
}

func (c *pairBoundaryIdentity) ValidateToken(_ context.Context, req *authv1.ValidateTokenRequest, _ ...grpc.CallOption) (*authv1.ValidateTokenResponse, error) {
	c.calls++
	c.token = req.GetToken()
	return &authv1.ValidateTokenResponse{Valid: c.valid, UserId: pairHandlerActor}, nil
}

type pairBoundaryRooms struct {
	RoomService
	reads, reserves     int
	actor, room         string
	readErr, reserveErr error
	mutate              func(*service.PairRoomAuthorization)
}

func (r *pairBoundaryRooms) projection(actor, room string, p service.PairRoomPurpose, role service.PairRoomRole) service.PairRoomAuthorization {
	r.actor = actor
	r.room = room
	a := service.PairRoomAuthorization{RoomID: room, ActorUserID: actor, PeerUserID: pairHandlerPeer, OwnerUserID: actor, RecipientUserID: pairHandlerPeer, Purpose: p, Role: role}
	if role == service.PairRoomRecipient {
		a.OwnerUserID, a.RecipientUserID = a.RecipientUserID, a.OwnerUserID
	}
	if r.mutate != nil {
		r.mutate(&a)
	}
	return a
}
func (r *pairBoundaryRooms) AuthorizePairRoom(_ context.Context, actor, room string, p service.PairRoomPurpose, role service.PairRoomRole) (service.PairRoomAuthorization, error) {
	r.reads++
	return r.projection(actor, room, p, role), r.readErr
}
func (r *pairBoundaryRooms) ReservePairRoomTake(_ context.Context, actor, room string) (service.PairRoomAuthorization, error) {
	r.reserves++
	return r.projection(actor, room, service.PairRoomTake, service.PairRoomOwner), r.reserveErr
}
func pairBoundaryTestContext(t *testing.T, caller string, bearer bool) context.Context {
	t.Helper()
	ctx := context.Background()
	if caller != "" {
		uri, err := url.Parse("spiffe://vault-chat/service/" + caller)
		require.NoError(t, err)
		cert := &x509.Certificate{URIs: []*url.URL{uri}}
		ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
	}
	if bearer {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+pairHandlerToken, "actor-id", pairHandlerPeer))
	}
	return ctx
}
func newPairBoundaryHandler() (h *GRPCHandler, r *pairBoundaryRooms, id *pairBoundaryIdentity) {
	r = &pairBoundaryRooms{}
	id = &pairBoundaryIdentity{valid: true}
	return NewGRPCHandler(r, nil, id, slog.New(slog.NewTextHandler(io.Discard, nil))), r, id
}
func TestPairRoomGatewayBoundaryVerifiedActorAndDistinctTake(t *testing.T) {
	h, r, id := newPairBoundaryHandler()
	ctx := pairBoundaryTestContext(t, "gateway", true)
	out, err := h.authorizePairRoomFromGateway(ctx, pairHandlerRoom, service.PairRoomRead, service.PairRoomRecipient)
	require.NoError(t, err)
	require.Equal(t, pairHandlerActor, out.room.ActorUserID)
	require.Equal(t, pairHandlerPeer, out.room.OwnerUserID)
	require.Equal(t, pairHandlerToken, out.accessToken)
	require.Equal(t, pairHandlerActor, r.actor)
	require.Equal(t, pairHandlerRoom, r.room)
	require.Equal(t, pairHandlerToken, id.token)
	require.Equal(t, 1, r.reads)
	require.Zero(t, r.reserves)
	out, err = h.reservePairRoomTakeFromGateway(ctx, pairHandlerRoom)
	require.NoError(t, err)
	require.Equal(t, pairHandlerActor, out.room.OwnerUserID)
	require.Equal(t, pairHandlerPeer, out.room.RecipientUserID)
	require.Equal(t, pairHandlerToken, out.accessToken)
	require.Equal(t, 1, r.reads)
	require.Equal(t, 1, r.reserves)
	require.Equal(t, 2, id.calls)
}
func TestPairRoomGatewayBoundaryRejectsUnverifiedCallerAndIdentity(t *testing.T) {
	for _, tc := range []struct {
		caller string
		bearer bool
		code   codes.Code
	}{{"", true, codes.Unauthenticated}, {"chat", true, codes.PermissionDenied}, {"gateway", false, codes.Unauthenticated}} {
		h, r, id := newPairBoundaryHandler()
		ctx := pairBoundaryTestContext(t, tc.caller, tc.bearer)
		out, err := h.authorizePairRoomFromGateway(ctx, pairHandlerRoom, service.PairRoomRead, service.PairRoomRecipient)
		require.Equal(t, tc.code, status.Code(err))
		require.Equal(t, pairRoomCallScope{}, out)
		out, err = h.reservePairRoomTakeFromGateway(ctx, pairHandlerRoom)
		require.Equal(t, tc.code, status.Code(err))
		require.Equal(t, pairRoomCallScope{}, out)
		require.Zero(t, id.calls)
		require.Zero(t, r.reads)
		require.Zero(t, r.reserves)
	}
	h, r, id := newPairBoundaryHandler()
	ctx := pairBoundaryTestContext(t, "gateway", true)
	id.valid = false
	out, err := h.reservePairRoomTakeFromGateway(ctx, pairHandlerRoom)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Equal(t, pairRoomCallScope{}, out)
	require.Zero(t, r.reserves)
	id.valid = true
	out, err = h.reservePairRoomTakeFromGateway(ctx, strings.ToUpper(pairHandlerRoom))
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, pairRoomCallScope{}, out)
	require.Zero(t, r.reserves)
}
func TestPairRoomGatewayBoundaryRejectsMalformedScopeAndNoRetry(t *testing.T) {
	h, r, _ := newPairBoundaryHandler()
	ctx := pairBoundaryTestContext(t, "gateway", true)
	for _, mutate := range []func(*service.PairRoomAuthorization){func(a *service.PairRoomAuthorization) { a.ActorUserID = pairHandlerPeer }, func(a *service.PairRoomAuthorization) { a.RoomID = pairHandlerActor }, func(a *service.PairRoomAuthorization) { a.PeerUserID = pairHandlerActor }, func(a *service.PairRoomAuthorization) { a.OwnerUserID = pairHandlerPeer }, func(a *service.PairRoomAuthorization) { a.Role = service.PairRoomRecipient }} {
		r.mutate = mutate
		out, err := h.reservePairRoomTakeFromGateway(ctx, pairHandlerRoom)
		require.Equal(t, codes.Internal, status.Code(err))
		require.Equal(t, pairRoomCallScope{}, out)
	}
	r.mutate = nil
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{{service.ErrRoomKeyPackageIneligible, codes.NotFound}, {domain.ErrKeyPackageTakeBudget, codes.ResourceExhausted}, {errors.New("uncertain commit"), codes.Internal}} {
		r.reserveErr = tc.err
		out, err := h.reservePairRoomTakeFromGateway(ctx, pairHandlerRoom)
		require.Equal(t, tc.code, status.Code(err))
		require.Equal(t, pairRoomCallScope{}, out)
	}
	require.Equal(t, 8, r.reserves)
	require.Zero(t, r.reads)
}
