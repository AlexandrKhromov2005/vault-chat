package rpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

var _ chatv1.MCPReadServiceServer = (*Handler)(nil)

const (
	grantID   = "11111111-1111-4111-8111-111111111111"
	agentID   = "22222222-2222-4222-8222-222222222222"
	ownerID   = "33333333-3333-4333-8333-333333333333"
	roomID    = "44444444-4444-4444-8444-444444444444"
	directID  = "55555555-5555-4555-8555-555555555555"
	foreignID = "66666666-6666-4666-8666-666666666666"
)

func testCapability() string { return "mcp1." + strings.Repeat("A", 43) }

type fakeConsumer struct {
	response *authv1.ConsumeReadCapabilityResponse
	err      error
	calls    int
	request  *authv1.ConsumeReadCapabilityRequest
	outgoing metadata.MD
}

func (f *fakeConsumer) ConsumeReadCapability(ctx context.Context, req *authv1.ConsumeReadCapabilityRequest, _ ...grpc.CallOption) (*authv1.ConsumeReadCapabilityResponse, error) {
	f.calls++
	f.request = req
	f.outgoing, _ = metadata.FromOutgoingContext(ctx)
	return f.response, f.err
}

type fakeRooms struct {
	rows       []domain.MCPGrantedRoom
	err        error
	calls      int
	grant      domain.MCPRoomGrant
	deadline   time.Time
	mutate     bool
	waitExpiry bool
}

func (f *fakeRooms) ListGrantedRooms(ctx context.Context, grant domain.MCPRoomGrant) ([]domain.MCPGrantedRoom, error) {
	f.calls++
	f.grant = grant
	f.deadline, _ = ctx.Deadline()
	if f.mutate {
		grant.RoomIDs[0] = foreignID
	}
	if f.waitExpiry {
		<-ctx.Done()
	}
	return f.rows, f.err
}

func fixture() (Handler, *fakeConsumer, *fakeRooms) {
	now := time.Now()
	auth := &fakeConsumer{response: &authv1.ConsumeReadCapabilityResponse{GrantId: grantID, AgentId: agentID, OwnerId: ownerID, RoomIds: []string{roomID, directID}, GrantVersion: 1, ExpiresAt: timestamppb.New(now.Add(2 * time.Second))}}
	rooms := &fakeRooms{rows: []domain.MCPGrantedRoom{
		{ID: roomID, Kind: domain.Channel, EncryptionMode: domain.Plain, Name: "synthetic channel", LastMessageAt: &now},
		{ID: directID, Kind: domain.Direct, EncryptionMode: domain.Plain, ParticipantIDs: []string{agentID, ownerID}},
	}}
	return Handler{auth: auth, rooms: rooms}, auth, rooms
}

func testPeer(t *testing.T, verified bool, uris ...string) context.Context {
	t.Helper()
	cert := &x509.Certificate{}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		cert.URIs = append(cert.URIs, u)
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if verified {
		state.VerifiedChains = [][]*x509.Certificate{{cert}}
	}
	return peer.NewContext(t.Context(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: state}})
}

func TestMCPListGrantedRoomsIndependentPeerGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want codes.Code
	}{
		{"missing peer", t.Context(), codes.Unauthenticated},
		{"unverified", testPeer(t, false, "spiffe://vault-chat/service/mcp"), codes.Unauthenticated},
		{"foreign URI", testPeer(t, true, "spiffe://evil/service/mcp"), codes.Unauthenticated},
		{"multiple URI", testPeer(t, true, "spiffe://vault-chat/service/mcp", "spiffe://vault-chat/service/chat"), codes.Unauthenticated},
		{"gateway", testPeer(t, true, "spiffe://vault-chat/service/gateway"), codes.PermissionDenied},
		{"chat", testPeer(t, true, "spiffe://vault-chat/service/chat"), codes.PermissionDenied},
		{"auth", testPeer(t, true, "spiffe://vault-chat/service/auth"), codes.PermissionDenied},
		{"media", testPeer(t, true, "spiffe://vault-chat/service/media"), codes.PermissionDenied},
		{"calls", testPeer(t, true, "spiffe://vault-chat/service/calls"), codes.PermissionDenied},
		{"preview", testPeer(t, true, "spiffe://vault-chat/service/preview"), codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, auth, rooms := fixture()
			ctx := metadata.NewIncomingContext(tc.ctx, metadata.Pairs("x-service-identity", "mcp"))
			got, err := h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
			require.Nil(t, got)
			require.Equal(t, tc.want, status.Code(err))
			require.Zero(t, auth.calls)
			require.Zero(t, rooms.calls)
		})
	}
}

func TestMCPListGrantedRoomsUsesOnlyCapabilityAndImmutableAuthBinding(t *testing.T) {
	h, auth, rooms := fixture()
	ctx := testPeer(t, true, "spiffe://vault-chat/service/mcp")
	// Deliberately attach unrelated outgoing metadata to the incoming handler
	// context. It must not reach the private Auth consumer.
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer ordinary-secret", "x-user-id", foreignID))
	got, err := h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, 1, auth.calls)
	require.Equal(t, testCapability(), auth.request.GetCapability())
	require.Empty(t, auth.outgoing)
	require.Equal(t, 1, rooms.calls)
	require.Equal(t, grantID, rooms.grant.GrantID)
	require.Equal(t, agentID, rooms.grant.AgentID)
	require.Equal(t, ownerID, rooms.grant.OwnerID)
	require.Equal(t, []string{roomID, directID}, rooms.grant.RoomIDs)
	require.False(t, rooms.deadline.After(auth.response.GetExpiresAt().AsTime()))
	require.Equal(t, grantID, got.GetGrantId())
	require.Equal(t, agentID, got.GetAgentId())
	require.True(t, got.GetExpiresAt().AsTime().Equal(auth.response.GetExpiresAt().AsTime()))
	require.Len(t, got.GetRooms(), 2)
	require.Equal(t, roomID, got.GetRooms()[0].GetRoomId())
	require.Equal(t, chatv1.RoomKind_ROOM_KIND_CHANNEL, got.GetRooms()[0].GetKind())
	require.Empty(t, got.GetRooms()[0].GetParticipantIds())
	require.NotNil(t, got.GetRooms()[0].GetLastMessageAt())
	require.Equal(t, directID, got.GetRooms()[1].GetRoomId())
	require.Equal(t, chatv1.RoomKind_ROOM_KIND_DIRECT, got.GetRooms()[1].GetKind())
	require.Equal(t, []string{agentID, ownerID}, got.GetRooms()[1].GetParticipantIds())
	// Repository mutation of its own copy cannot widen the projection policy.
	h, auth, rooms = fixture()
	rooms.mutate = true
	rooms.rows = []domain.MCPGrantedRoom{{ID: foreignID, Kind: domain.Channel, EncryptionMode: domain.Plain, Name: "foreign"}}
	got, err = h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
	require.Nil(t, got)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, []string{roomID, directID}, auth.response.RoomIds)
}

func TestMCPListGrantedRoomsRejectsGenericCredentialAndInvalidAuthResponse(t *testing.T) {
	ctx := testPeer(t, true, "spiffe://vault-chat/service/mcp")
	h, auth, rooms := fixture()
	invalid := []*chatv1.ListGrantedRoomsRequest{nil, {}, {Capability: "external.oauth.token"}, {Capability: testCapability() + "="}, {Capability: "mcp1." + strings.Repeat("A", 42) + "B"}}
	unknown := &chatv1.ListGrantedRoomsRequest{Capability: testCapability()}
	unknown.ProtoReflect().SetUnknown([]byte{0x78, 0x01})
	invalid = append(invalid, unknown)
	for _, req := range invalid {
		_, err := h.ListGrantedRooms(ctx, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	_, err := h.ListGrantedRooms(metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer ordinary.jwt.token")), &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, auth.calls)
	require.Zero(t, rooms.calls)
	for _, change := range []func(*fakeConsumer){
		func(a *fakeConsumer) { a.response = nil },
		func(a *fakeConsumer) { a.response.GrantId = "*" },
		func(a *fakeConsumer) { a.response.AgentId = ownerID },
		func(a *fakeConsumer) { a.response.GrantVersion = 2 },
		func(a *fakeConsumer) { a.response.RoomIds = nil },
		func(a *fakeConsumer) { a.response.RoomIds = []string{roomID, roomID} },
		func(a *fakeConsumer) { a.response.RoomIds = []string{"*"} },
		func(a *fakeConsumer) { a.response.RoomIds = make([]string, 33) },
		func(a *fakeConsumer) { a.response.ExpiresAt = nil },
		func(a *fakeConsumer) { a.response.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second)) },
		func(a *fakeConsumer) { a.response.ExpiresAt = timestamppb.New(time.Now().Add(time.Minute)) },
	} {
		h, a, r := fixture()
		change(a)
		got, err := h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
		require.Nil(t, got)
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.Zero(t, r.calls)
	}
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument, codes.Unavailable} {
		h, a, r := fixture()
		a.err = status.Error(code, "synthetic-secret")
		got, err := h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
		require.Nil(t, got)
		require.NotContains(t, err.Error(), "synthetic-secret")
		require.Zero(t, r.calls)
		if code == codes.Unavailable {
			require.Equal(t, codes.Unavailable, status.Code(err))
		} else {
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		}
	}
}

func TestMCPListGrantedRoomsRejectsUnsafeProjectionAndExpiredRead(t *testing.T) {
	ctx := testPeer(t, true, "spiffe://vault-chat/service/mcp")
	for _, change := range []func(*fakeRooms){
		func(r *fakeRooms) { r.rows[0].ID = foreignID },
		func(r *fakeRooms) { r.rows[0].EncryptionMode = domain.E2EEV1 },
		func(r *fakeRooms) { r.rows[0].EncryptionMode = "" },
		func(r *fakeRooms) { r.rows[0].ParticipantIDs = []string{foreignID} },
		func(r *fakeRooms) { r.rows[0].Name = "" },
		func(r *fakeRooms) { r.rows[1].ParticipantIDs = []string{agentID, foreignID} },
		func(r *fakeRooms) { r.rows[1].Kind = "unknown" },
		func(r *fakeRooms) { r.rows = append(r.rows, r.rows[0]) },
		func(r *fakeRooms) { r.rows[1].ID = r.rows[0].ID },
		func(r *fakeRooms) { r.err = errors.New("synthetic-secret") },
	} {
		h, _, r := fixture()
		change(r)
		got, err := h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
		require.Nil(t, got)
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.NotContains(t, err.Error(), "synthetic-secret")
	}
	h, a, r := fixture()
	a.response.ExpiresAt = timestamppb.New(time.Now().Add(50 * time.Millisecond))
	r.waitExpiry = true
	got, err := h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
	require.Nil(t, got)
	require.Equal(t, codes.Unavailable, status.Code(err))
	h, _, r = fixture()
	r.rows = nil
	got, err = h.ListGrantedRooms(ctx, &chatv1.ListGrantedRoomsRequest{Capability: testCapability()})
	require.NoError(t, err)
	require.Empty(t, got.GetRooms())
}

func TestMCPListGrantedRoomsConstructorRejectsPlaintextAuth(t *testing.T) {
	t.Setenv("RPC_TLS_MODE", "plaintext")
	t.Setenv("RPC_TLS_DIR", "")
	cfg, err := rpctls.Load("chat")
	require.NoError(t, err)
	_, err = NewHandler(cfg, "127.0.0.1:1", &repository.RoomRepository{})
	require.Error(t, err)
	_, err = NewHandler(nil, "127.0.0.1:1", &repository.RoomRepository{})
	require.Error(t, err)
}
