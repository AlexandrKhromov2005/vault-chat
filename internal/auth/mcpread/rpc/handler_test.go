package rpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

const (
	syntheticBearer = "synthetic-external-only"
	syntheticGrant  = "11111111-1111-4111-8111-111111111111"
	syntheticAgent  = "22222222-2222-4222-8222-222222222222"
	syntheticOwner  = "33333333-3333-4333-8333-333333333333"
	syntheticRoom   = "44444444-4444-4444-8444-444444444444"
)

func syntheticCapability() string { return "mcp1." + strings.Repeat("A", 43) }

type fakeBroker struct {
	issueCalls, consumeCalls   int
	input, operation, audience string
	deadline                   time.Time
	capability                 string
	expiry                     time.Time
	authorization              *domain.MCPAuthorizedRead
	err                        error
}

func (b *fakeBroker) Issue(ctx context.Context, input, operation string) (string, time.Time, error) {
	b.issueCalls++
	b.input, b.operation = input, operation
	b.deadline, _ = ctx.Deadline()
	return b.capability, b.expiry, b.err
}

func (b *fakeBroker) Consume(ctx context.Context, input, operation, audience string) (*domain.MCPAuthorizedRead, error) {
	b.consumeCalls++
	b.input, b.operation, b.audience = input, operation, audience
	b.deadline, _ = ctx.Deadline()
	return b.authorization, b.err
}

func newFakeBroker() *fakeBroker {
	expiry := time.Now().Add(2 * time.Second)
	return &fakeBroker{capability: syntheticCapability(), expiry: expiry, authorization: &domain.MCPAuthorizedRead{
		GrantID: syntheticGrant, AgentID: syntheticAgent, OwnerID: syntheticOwner, RoomIDs: []string{syntheticRoom}, GrantVersion: 1, Operation: domain.MCPRoomsList, Audience: domain.MCPReadAudience, ExpiresAt: expiry}}
}

func tlsPeer(t *testing.T, verified bool, uris ...string) context.Context {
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

func TestMCPDelegationHandlerIndependentWorkloadGuards(t *testing.T) {
	ctxs := []struct {
		name           string
		ctx            context.Context
		issue, consume codes.Code
	}{
		{"missing peer", t.Context(), codes.Unauthenticated, codes.Unauthenticated},
		{"mcp", tlsPeer(t, true, "spiffe://vault-chat/service/mcp"), codes.OK, codes.PermissionDenied},
		{"chat", tlsPeer(t, true, "spiffe://vault-chat/service/chat"), codes.PermissionDenied, codes.OK},
		{"gateway", tlsPeer(t, true, "spiffe://vault-chat/service/gateway"), codes.PermissionDenied, codes.PermissionDenied},
		{"auth", tlsPeer(t, true, "spiffe://vault-chat/service/auth"), codes.PermissionDenied, codes.PermissionDenied},
		{"media", tlsPeer(t, true, "spiffe://vault-chat/service/media"), codes.PermissionDenied, codes.PermissionDenied},
		{"calls", tlsPeer(t, true, "spiffe://vault-chat/service/calls"), codes.PermissionDenied, codes.PermissionDenied},
		{"preview", tlsPeer(t, true, "spiffe://vault-chat/service/preview"), codes.PermissionDenied, codes.PermissionDenied},
		{"unverified mcp", tlsPeer(t, false, "spiffe://vault-chat/service/mcp"), codes.Unauthenticated, codes.Unauthenticated},
		{"foreign URI", tlsPeer(t, true, "spiffe://evil/service/mcp"), codes.Unauthenticated, codes.Unauthenticated},
		{"multiple URIs", tlsPeer(t, true, "spiffe://vault-chat/service/mcp", "spiffe://vault-chat/service/chat"), codes.Unauthenticated, codes.Unauthenticated},
	}
	for _, tc := range ctxs {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBroker()
			h := &Handler{broker: b}
			// Deliberately spoof both service identities via metadata. Only the peer
			// certificate may select the authorized workload.
			ctx := metadata.NewIncomingContext(tc.ctx, metadata.Pairs("x-service-identity", "mcp", "x-spiffe-id", "spiffe://vault-chat/service/chat"))
			_, err := h.IssueReadCapability(ctx, &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
			require.Equal(t, tc.issue, status.Code(err))
			_, err = h.ConsumeReadCapability(ctx, &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
			require.Equal(t, tc.consume, status.Code(err))
			expectedIssue, expectedConsume := 0, 0
			if tc.issue == codes.OK {
				expectedIssue = 1
			}
			if tc.consume == codes.OK {
				expectedConsume = 1
			}
			require.Equal(t, expectedIssue, b.issueCalls)
			require.Equal(t, expectedConsume, b.consumeCalls)
		})
	}
}

func TestMCPDelegationHandlerOnlyFixedInputsAndOutputs(t *testing.T) {
	b := newFakeBroker()
	h := &Handler{broker: b}
	mcp := tlsPeer(t, true, "spiffe://vault-chat/service/mcp")
	chat := tlsPeer(t, true, "spiffe://vault-chat/service/chat")
	issue, err := h.IssueReadCapability(mcp, &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
	require.NoError(t, err)
	require.Equal(t, syntheticCapability(), issue.GetCapability())
	require.True(t, issue.GetExpiresAt().AsTime().Equal(b.expiry))
	require.Equal(t, syntheticBearer, b.input)
	require.Equal(t, domain.MCPRoomsList, b.operation)
	require.False(t, b.deadline.IsZero())
	read, err := h.ConsumeReadCapability(chat, &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
	require.NoError(t, err)
	require.Equal(t, syntheticCapability(), b.input)
	require.Equal(t, domain.MCPRoomsList, b.operation)
	require.Equal(t, domain.MCPReadAudience, b.audience)
	require.Equal(t, syntheticGrant, read.GetGrantId())
	require.Equal(t, syntheticOwner, read.GetOwnerId())
	require.Equal(t, syntheticAgent, read.GetAgentId())
	require.Equal(t, []string{syntheticRoom}, read.GetRoomIds())
	require.EqualValues(t, 1, read.GetGrantVersion())
	require.True(t, read.GetExpiresAt().AsTime().Equal(b.expiry))
	b.authorization.RoomIDs[0] = "changed"
	require.Equal(t, []string{syntheticRoom}, read.GetRoomIds(), "response may not alias mutable broker memory")
}

func TestMCPDelegationHandlerRejectsAmbiguousCredentials(t *testing.T) {
	b := newFakeBroker()
	h := &Handler{broker: b}
	mcp := tlsPeer(t, true, "spiffe://vault-chat/service/mcp")
	chat := tlsPeer(t, true, "spiffe://vault-chat/service/chat")
	invalidIssue := []*authv1.IssueReadCapabilityRequest{nil, {}, {OauthAccessToken: "has whitespace"}, {OauthAccessToken: strings.Repeat("a", 4097)}}
	unknownIssue := &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer}
	unknownIssue.ProtoReflect().SetUnknown([]byte{0x78, 0x01})
	invalidIssue = append(invalidIssue, unknownIssue)
	for _, req := range invalidIssue {
		_, err := h.IssueReadCapability(mcp, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	invalidConsume := []*authv1.ConsumeReadCapabilityRequest{nil, {}, {Capability: "ordinary.jwt.token"}, {Capability: syntheticCapability() + "="}, {Capability: "mcp1." + strings.Repeat("A", 42) + "B"}}
	unknownConsume := &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()}
	unknownConsume.ProtoReflect().SetUnknown([]byte{0x78, 0x01})
	invalidConsume = append(invalidConsume, unknownConsume)
	for _, req := range invalidConsume {
		_, err := h.ConsumeReadCapability(chat, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	_, err := h.IssueReadCapability(metadata.NewIncomingContext(mcp, metadata.Pairs("authorization", "Bearer ordinary.jwt.token")), &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = h.ConsumeReadCapability(metadata.NewIncomingContext(chat, metadata.Pairs("authorization", "Bearer ordinary.jwt.token")), &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, b.issueCalls)
	require.Zero(t, b.consumeCalls)
}

func TestMCPDelegationHandlerRedactsBrokerErrorsAndRejectsBadResponses(t *testing.T) {
	mcp := tlsPeer(t, true, "spiffe://vault-chat/service/mcp")
	chat := tlsPeer(t, true, "spiffe://vault-chat/service/chat")
	for _, tc := range []struct {
		err  error
		code codes.Code
	}{
		{mcpread.ErrMCPReadDenied, codes.PermissionDenied},
		{mcpread.ErrMCPReadUnavailable, codes.Unavailable},
		{errors.New("synthetic-secret should never cross the boundary"), codes.Unavailable},
	} {
		b := newFakeBroker()
		b.err = tc.err
		h := &Handler{broker: b}
		response, err := h.IssueReadCapability(mcp, &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
		require.Nil(t, response)
		require.Equal(t, tc.code, status.Code(err))
		require.NotContains(t, err.Error(), "synthetic-secret")
		read, err := h.ConsumeReadCapability(chat, &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
		require.Nil(t, read)
		require.Equal(t, tc.code, status.Code(err))
		require.NotContains(t, err.Error(), "synthetic-secret")
	}
	for _, change := range []func(*fakeBroker){
		func(b *fakeBroker) { b.capability = "ordinary.jwt.token" },
		func(b *fakeBroker) { b.expiry = time.Now().Add(-time.Second) },
		func(b *fakeBroker) { b.expiry = time.Now().Add(time.Minute) },
	} {
		b := newFakeBroker()
		change(b)
		h := &Handler{broker: b}
		response, err := h.IssueReadCapability(mcp, &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
		require.Nil(t, response)
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	for _, change := range []func(*fakeBroker){
		func(b *fakeBroker) { b.authorization = nil },
		func(b *fakeBroker) { b.authorization.GrantID = "*" },
		func(b *fakeBroker) { b.authorization.OwnerID = b.authorization.AgentID },
		func(b *fakeBroker) { b.authorization.GrantVersion = 2 },
		func(b *fakeBroker) { b.authorization.RoomIDs = nil },
		func(b *fakeBroker) { b.authorization.RoomIDs = []string{syntheticRoom, syntheticRoom} },
		func(b *fakeBroker) { b.authorization.RoomIDs = []string{"*"} },
		func(b *fakeBroker) { b.authorization.Operation = "messages_read" },
		func(b *fakeBroker) { b.authorization.Audience = "ordinary" },
		func(b *fakeBroker) { b.authorization.ExpiresAt = time.Now().Add(-time.Second) },
	} {
		b := newFakeBroker()
		change(b)
		h := &Handler{broker: b}
		response, err := h.ConsumeReadCapability(chat, &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
		require.Nil(t, response)
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	_, err := NewHandler(nil)
	require.Error(t, err)
}

var _ authv1.MCPDelegationServiceServer = (*Handler)(nil)

func TestPrivateMCPWireContract(t *testing.T) {
	require.Equal(t, "/auth.v1.MCPDelegationService/ResolveReadGrant", authv1.MCPDelegationService_ResolveReadGrant_FullMethodName)
	require.Equal(t, "/auth.v1.MCPDelegationService/IssueReadCapability", authv1.MCPDelegationService_IssueReadCapability_FullMethodName)
	require.Equal(t, "/auth.v1.MCPDelegationService/ConsumeReadCapability", authv1.MCPDelegationService_ConsumeReadCapability_FullMethodName)
	require.Equal(t, "/chat.v1.MCPReadService/ListGrantedRooms", chatv1.MCPReadService_ListGrantedRooms_FullMethodName)
	require.Len(t, authv1.MCPDelegationService_ServiceDesc.Methods, 3)
	require.Empty(t, authv1.MCPDelegationService_ServiceDesc.Streams)
	require.Len(t, chatv1.MCPReadService_ServiceDesc.Methods, 1)
	require.Empty(t, chatv1.MCPReadService_ServiceDesc.Streams)
	for _, tc := range []struct {
		message proto.Message
		field   string
	}{
		{&authv1.ResolveReadGrantRequest{}, "oauth_access_token"},
		{&authv1.IssueReadCapabilityRequest{}, "oauth_access_token"},
		{&authv1.ConsumeReadCapabilityRequest{}, "capability"},
		{&chatv1.ListGrantedRoomsRequest{}, "capability"},
	} {
		fields := tc.message.ProtoReflect().Descriptor().Fields()
		require.Equal(t, 1, fields.Len())
		require.Equal(t, tc.field, string(fields.Get(0).Name()))
	}
	admissionFields := (&authv1.ResolveReadGrantResponse{}).ProtoReflect().Descriptor().Fields()
	require.Equal(t, 15, admissionFields.Len())
	for i, want := range []string{"issuer", "subject", "client_id", "resource", "audience", "grant_id", "owner_id", "agent_id", "room_ids", "scope", "grant_version", "token_issued_at", "token_expires_at", "grant_created_at", "grant_expires_at"} {
		require.Equal(t, want, string(admissionFields.Get(i).Name()))
	}
	for _, method := range authv1.AuthService_ServiceDesc.Methods {
		require.NotEqual(t, "ResolveReadGrant", method.MethodName)
		require.NotEqual(t, "IssueReadCapability", method.MethodName)
		require.NotEqual(t, "ConsumeReadCapability", method.MethodName)
	}
	for _, method := range chatv1.ChatService_ServiceDesc.Methods {
		require.NotEqual(t, "ListGrantedRooms", method.MethodName)
	}
}

// Synthetic certificates are generated exclusively for the loopback test. No
// deployment leaf, secret, configuration or listener is used by production.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic MCP CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})}
}

func (ca testCA) load(t *testing.T, role string, serial int64) *rpctls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse("spiffe://vault-chat/service/" + role)
	require.NoError(t, err)
	usages := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if role == "auth" {
		usages = append(usages, x509.ExtKeyUsageServerAuth)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: role}, NotBefore: ca.cert.NotBefore, NotAfter: ca.cert.NotAfter, DNSNames: []string{role + ".vault.internal"}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"ca.pem": ca.pem, "tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
	}
	t.Setenv("RPC_TLS_MODE", "mtls")
	t.Setenv("RPC_TLS_DIR", dir)
	config, err := rpctls.Load(role)
	require.NoError(t, err)
	return config
}

type transportBroker struct{ resolved, issued, consumed atomic.Int32 }

func (b *transportBroker) Resolve(_ context.Context, bearer string) (*mcpread.Admission, error) {
	if bearer != syntheticBearer {
		return nil, mcpread.ErrMCPReadDenied
	}
	b.resolved.Add(1)
	return newFakeAdmission().admitted, nil
}

func (b *transportBroker) Issue(_ context.Context, bearer, operation string) (string, time.Time, error) {
	if bearer != syntheticBearer || operation != domain.MCPRoomsList {
		return "", time.Time{}, mcpread.ErrMCPReadDenied
	}
	b.issued.Add(1)
	return syntheticCapability(), time.Now().Add(2 * time.Second), nil
}
func (b *transportBroker) Consume(_ context.Context, capability, operation, audience string) (*domain.MCPAuthorizedRead, error) {
	if capability != syntheticCapability() || operation != domain.MCPRoomsList || audience != domain.MCPReadAudience {
		return nil, mcpread.ErrMCPReadDenied
	}
	b.consumed.Add(1)
	g := newFakeBroker().authorization
	return g, nil
}

func startTestDelegation(t *testing.T, b *transportBroker, options ...grpc.ServerOption) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(options...)
	authv1.RegisterMCPDelegationServiceServer(server, &Handler{broker: b, resolver: b})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

func TestMCPDelegationRPCOverActualSyntheticTLS(t *testing.T) {
	ca := newTestCA(t)
	auth := ca.load(t, "auth", 2)
	clients := map[string]*rpctls.Config{"mcp": ca.load(t, "mcp", 3), "chat": ca.load(t, "chat", 4), "gateway": ca.load(t, "gateway", 5)}
	for _, withInterceptor := range []bool{true, false} {
		name := "interceptor"
		if !withInterceptor {
			name = "handler-only"
		}
		t.Run(name, func(t *testing.T) {
			b := &transportBroker{}
			options := []grpc.ServerOption{auth.ServerOption()}
			if withInterceptor {
				options = append(options, grpc.UnaryInterceptor(auth.Unary()))
			}
			addr := startTestDelegation(t, b, options...)
			for _, role := range []string{"mcp", "chat", "gateway"} {
				t.Run(role, func(t *testing.T) {
					conn, err := clients[role].DialRequired(addr, "auth")
					require.NoError(t, err)
					defer conn.Close()
					client := authv1.NewMCPDelegationServiceClient(conn)
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					// A real TLS peer still cannot gain authority by spoofing metadata.
					ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("x-service-identity", "mcp", "x-spiffe-id", "spiffe://vault-chat/service/chat"))
					resolved, err := client.ResolveReadGrant(ctx, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
					if role == "mcp" {
						require.NoError(t, err)
						require.Equal(t, syntheticGrant, resolved.GetGrantId())
						require.Equal(t, syntheticAgent, resolved.GetAgentId())
						require.Equal(t, syntheticOwner, resolved.GetOwnerId())
					} else {
						require.Equal(t, codes.PermissionDenied, status.Code(err))
					}
					issue, err := client.IssueReadCapability(ctx, &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
					if role == "mcp" {
						require.NoError(t, err)
						require.Equal(t, syntheticCapability(), issue.GetCapability())
					} else {
						require.Equal(t, codes.PermissionDenied, status.Code(err))
					}
					consume, err := client.ConsumeReadCapability(ctx, &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
					if role == "chat" {
						require.NoError(t, err)
						require.Equal(t, syntheticAgent, consume.GetAgentId())
						require.Equal(t, []string{syntheticRoom}, consume.GetRoomIds())
					} else {
						require.Equal(t, codes.PermissionDenied, status.Code(err))
					}
				})
			}
			require.EqualValues(t, 1, b.resolved.Load())
			require.EqualValues(t, 1, b.issued.Load())
			require.EqualValues(t, 1, b.consumed.Load())
		})
	}
}

func TestMCPDelegationRPCRejectsPlaintextWithoutInterceptor(t *testing.T) {
	b := &transportBroker{}
	addr := startTestDelegation(t, b)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	client := authv1.NewMCPDelegationServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("x-service-identity", "mcp", "x-spiffe-id", "spiffe://vault-chat/service/chat"))
	_, err = client.ResolveReadGrant(ctx, &authv1.ResolveReadGrantRequest{OauthAccessToken: syntheticBearer})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Zero(t, b.resolved.Load())
	_, err = client.IssueReadCapability(ctx, &authv1.IssueReadCapabilityRequest{OauthAccessToken: syntheticBearer})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	_, err = client.ConsumeReadCapability(ctx, &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Zero(t, b.issued.Load())
	require.Zero(t, b.consumed.Load())
}

func TestPrivateMCPWireSizeBounds(t *testing.T) {
	b := newFakeBroker()
	h := &Handler{broker: b}
	mcp := tlsPeer(t, true, "spiffe://vault-chat/service/mcp")
	chat := tlsPeer(t, true, "spiffe://vault-chat/service/chat")
	// One length-delimited field, one-byte tag and two-byte varint for 4096.
	maxRequest := &authv1.IssueReadCapabilityRequest{OauthAccessToken: strings.Repeat("a", 4096)}
	require.Equal(t, 4099, proto.Size(maxRequest))
	require.Equal(t, 4099, proto.Size(&authv1.ResolveReadGrantRequest{OauthAccessToken: maxRequest.GetOauthAccessToken()}))
	_, err := h.IssueReadCapability(mcp, maxRequest)
	require.NoError(t, err)
	require.Equal(t, 4096, len(b.input))
	for _, value := range []string{strings.Repeat("a", 4097), strings.Repeat("é", 2049), "a\x00b"} {
		_, err = h.IssueReadCapability(mcp, &authv1.IssueReadCapabilityRequest{OauthAccessToken: value})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	require.Equal(t, 1, b.issueCalls)
	capRequest := &authv1.ConsumeReadCapabilityRequest{Capability: syntheticCapability()}
	require.Equal(t, 48, len(capRequest.GetCapability()))
	require.Equal(t, 50, proto.Size(capRequest))
	require.Equal(t, 50, proto.Size(&chatv1.ListGrantedRoomsRequest{Capability: syntheticCapability()}))
	_, err = h.ConsumeReadCapability(chat, capRequest)
	require.NoError(t, err)
	for _, value := range []string{syntheticCapability()[:47], syntheticCapability() + "A"} {
		_, err = h.ConsumeReadCapability(chat, &authv1.ConsumeReadCapabilityRequest{Capability: value})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	require.Equal(t, 1, b.consumeCalls)
}
