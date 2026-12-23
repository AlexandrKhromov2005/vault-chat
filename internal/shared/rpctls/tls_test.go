package rpctls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthority(t *testing.T) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	return authority{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}
func (a authority) issue(t *testing.T, service string, expired bool) string {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse("spiffe://vault-chat/service/" + service)
	require.NoError(t, err)
	end := time.Now().Add(time.Hour)
	if expired {
		end = time.Now().Add(-time.Minute)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: end, DNSNames: []string{service + ".vault.internal"}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, a.cert, &key.PublicKey, a.key)
	require.NoError(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	for name, data := range map[string][]byte{"ca.pem": a.pem, "tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
	}
	return dir
}
func loadTest(t *testing.T, service, dir string) *Config {
	t.Helper()
	t.Setenv("RPC_TLS_MODE", "mtls")
	t.Setenv("RPC_TLS_DIR", dir)
	c, err := Load(service)
	require.NoError(t, err)
	return c
}
func TestMutualTLSOverTCP(t *testing.T) {
	a := newAuthority(t)
	serverConfig := loadTest(t, "auth", a.issue(t, "auth", false))
	gateway := loadTest(t, "gateway", a.issue(t, "gateway", false))
	foreign := loadTest(t, "gateway", newAuthority(t).issue(t, "gateway", false))
	foreign.tls.RootCAs = gateway.tls.RootCAs
	unknown := loadTest(t, "gateway", a.issue(t, "gateway", false))
	dir := a.issue(t, "intruder", false)
	pair, e := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	require.NoError(t, e)
	unknown.tls.Certificates = []tls.Certificate{pair}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(serverConfig.ServerOption(), grpc.ChainUnaryInterceptor(serverConfig.Unary()), grpc.ChainStreamInterceptor(serverConfig.Stream()))
	healthpb.RegisterHealthServer(server, health.NewServer())
	go func() { _ = server.Serve(l) }()
	t.Cleanup(server.Stop)
	for _, tt := range []struct {
		name, target string
		cfg          *Config
		ok           bool
	}{{"valid", "auth", gateway, true}, {"wrong server identity", "chat", gateway, false}, {"foreign client CA", "auth", foreign, false}, {"unknown signed identity", "auth", unknown, false}, {"expired client", "auth", loadTest(t, "gateway", a.issue(t, "gateway", true)), false}} {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := tt.cfg.Dial(l.Addr().String(), tt.target)
			require.NoError(t, err)
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
			if tt.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	// A CA-trusting client without its own certificate must still be rejected.
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(a.pem))
	conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "auth.vault.internal"})))
	require.NoError(t, err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	require.Error(t, err)
}
func TestFailClosedConfiguration(t *testing.T) {
	t.Setenv("RPC_TLS_MODE", "mtls")
	t.Setenv("RPC_TLS_DIR", t.TempDir())
	_, err := Load("auth")
	require.Error(t, err)
	t.Setenv("RPC_TLS_MODE", "typo")
	_, err = Load("auth")
	require.Error(t, err)
	t.Setenv("RPC_TLS_MODE", "plaintext")
	_, err = Load("auth")
	require.Error(t, err, "TLS files must not be silently ignored")
	a := newAuthority(t)
	t.Setenv("RPC_TLS_MODE", "mtls")
	t.Setenv("RPC_TLS_DIR", a.issue(t, "chat", false))
	_, err = Load("auth")
	require.Error(t, err, "local identity must match service")
}
func TestRPCPermissions(t *testing.T) {
	a := newAuthority(t)
	c := loadTest(t, "auth", a.issue(t, "auth", false))
	for _, tt := range []struct {
		service, method string
		ok              bool
	}{{"gateway", "/auth.v1.AuthService/Login", true}, {"chat", "/auth.v1.AuthService/ValidateToken", true}, {"chat", "/auth.v1.AuthService/Login", false}, {"media", "/chat.v1.ChatService/GetRoom", false}, {"auth", "/auth.v1.AuthService/Login", false}} {
		dir := a.issue(t, tt.service, false)
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		require.NoError(t, err)
		ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
		called := false
		_, err = c.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: tt.method}, func(context.Context, any) (any, error) { called = true; return nil, nil })
		require.Equal(t, tt.ok, called)
		if !tt.ok {
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		}
	}
	_, err := c.Unary()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/auth.v1.AuthService/Login"}, func(context.Context, any) (any, error) { t.Fatal("missing identity passed"); return nil, nil })
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

type takeACLTestServer struct {
	authv1.UnimplementedAuthServiceServer
}

func (takeACLTestServer) TakeKeyPackageForRoom(ctx context.Context, _ *authv1.TakeKeyPackageForRoomRequest) (*authv1.TakeKeyPackageForRoomResponse, error) {
	if err := RequireVerifiedCaller(ctx, "chat"); err != nil {
		return nil, err
	}
	return &authv1.TakeKeyPackageForRoomResponse{RoomId: "allowed"}, nil
}

func TestTakeKeyPackageForRoomOverMutualTLS(t *testing.T) {
	a := newAuthority(t)
	serverConfig := loadTest(t, "auth", a.issue(t, "auth", false))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(serverConfig.ServerOption(), grpc.UnaryInterceptor(serverConfig.Unary()))
	authv1.RegisterAuthServiceServer(server, takeACLTestServer{})
	go func() { _ = server.Serve(l) }()
	t.Cleanup(server.Stop)
	for _, role := range []string{"chat", "gateway", "media", "calls", "auth", "preview"} {
		t.Run(role, func(t *testing.T) {
			client := loadTest(t, role, a.issue(t, role, false))
			conn, err := client.Dial(l.Addr().String(), "auth")
			require.NoError(t, err)
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("x-service-identity", "chat"))
			got, err := authv1.NewAuthServiceClient(conn).TakeKeyPackageForRoom(ctx, &authv1.TakeKeyPackageForRoomRequest{})
			if role == "chat" {
				require.NoError(t, err)
				require.Equal(t, "allowed", got.GetRoomId())
			} else {
				require.Equal(t, codes.PermissionDenied, status.Code(err))
			}
		})
	}
}

type chatTakeACLTestServer struct {
	chatv1.UnimplementedChatServiceServer
}

func (chatTakeACLTestServer) TakeKeyPackageForRoom(ctx context.Context, _ *chatv1.TakeKeyPackageForRoomRequest) (*chatv1.TakeKeyPackageForRoomResponse, error) {
	if err := RequireVerifiedCaller(ctx, "gateway"); err != nil {
		return nil, err
	}
	return &chatv1.TakeKeyPackageForRoomResponse{RoomId: "allowed"}, nil
}

func TestChatTakeKeyPackageForRoomOverMutualTLS(t *testing.T) {
	a := newAuthority(t)
	serverConfig := loadTest(t, "chat", a.issue(t, "chat", false))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(serverConfig.ServerOption(), grpc.UnaryInterceptor(serverConfig.Unary()))
	chatv1.RegisterChatServiceServer(server, chatTakeACLTestServer{})
	go func() { _ = server.Serve(l) }()
	t.Cleanup(server.Stop)
	for _, role := range []string{"chat", "gateway", "media", "calls", "auth", "preview"} {
		t.Run(role, func(t *testing.T) {
			client := loadTest(t, role, a.issue(t, role, false))
			conn, err := client.Dial(l.Addr().String(), "chat")
			require.NoError(t, err)
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("x-service-identity", "gateway"))
			got, err := chatv1.NewChatServiceClient(conn).TakeKeyPackageForRoom(ctx, &chatv1.TakeKeyPackageForRoomRequest{})
			if role == "gateway" {
				require.NoError(t, err)
				require.Equal(t, "allowed", got.GetRoomId())
			} else {
				require.Equal(t, codes.PermissionDenied, status.Code(err))
			}
		})
	}
	_, err = (&Config{service: "chat"}).Unary()(context.Background(), nil,
		&grpc.UnaryServerInfo{FullMethod: chatTakeKeyPackageForRoom},
		func(context.Context, any) (any, error) { t.Fatal("plaintext handler reached"); return nil, nil })
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestTakeKeyPackageForRoomRoleACL(t *testing.T) {
	a := newAuthority(t)
	authConfig := loadTest(t, "auth", a.issue(t, "auth", false))
	peerContext := func(service string) context.Context {
		dir := a.issue(t, service, false)
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		require.NoError(t, err)
		return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains:   [][]*x509.Certificate{{cert}},
			PeerCertificates: []*x509.Certificate{cert},
		}}})
	}
	invoke := func(c *Config, ctx context.Context) (bool, error) {
		called := false
		_, err := c.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: takeKeyPackageForRoom}, func(context.Context, any) (any, error) {
			called = true
			return nil, nil
		})
		return called, err
	}

	t.Run("verified chat caller is allowed on auth", func(t *testing.T) {
		called, err := invoke(authConfig, peerContext("chat"))
		require.NoError(t, err)
		require.True(t, called)
	})

	for _, caller := range []string{"gateway", "media", "calls", "auth", "preview"} {
		t.Run("denies "+caller+" caller", func(t *testing.T) {
			called, err := invoke(authConfig, peerContext(caller))
			require.False(t, called)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Equal(t, "RPC not permitted for this service", status.Convert(err).Message())
		})
	}

	t.Run("denies chat caller on non-auth service", func(t *testing.T) {
		chatConfig := loadTest(t, "chat", a.issue(t, "chat", false))
		called, err := invoke(chatConfig, peerContext("chat"))
		require.False(t, called)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Equal(t, "RPC not permitted for this service", status.Convert(err).Message())
	})

	t.Run("denies when TLS is disabled", func(t *testing.T) {
		called, err := invoke(&Config{service: "auth"}, peerContext("chat"))
		require.False(t, called)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Equal(t, "RPC TLS required", status.Convert(err).Message())
	})

	t.Run("denies missing peer certificate", func(t *testing.T) {
		called, err := invoke(authConfig, context.Background())
		require.False(t, called)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Equal(t, "RPC peer certificate required", status.Convert(err).Message())
	})

	t.Run("denies unverified peer certificate", func(t *testing.T) {
		dir := a.issue(t, "chat", false)
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		require.NoError(t, err)
		ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}}})
		called, err := invoke(authConfig, ctx)
		require.False(t, called)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Equal(t, "verified RPC certificate required", status.Convert(err).Message())
	})

	t.Run("denies spoofed identity headers", func(t *testing.T) {
		headers := metadata.Pairs(
			"x-service-identity", "chat",
			"x-forwarded-service", "chat",
			"x-spiffe-id", "spiffe://vault-chat/service/chat",
		)
		called, err := invoke(authConfig, metadata.NewIncomingContext(peerContext("gateway"), headers))
		require.False(t, called)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Equal(t, "RPC not permitted for this service", status.Convert(err).Message())

		called, err = invoke(authConfig, metadata.NewIncomingContext(context.Background(), headers))
		require.False(t, called)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Equal(t, "RPC peer certificate required", status.Convert(err).Message())
	})
}

func FuzzIdentity(f *testing.F) {
	for _, s := range []string{"spiffe://vault-chat/service/auth", "spiffe://vault-chat/service/preview", "spiffe://evil/service/auth", "", "spiffe://vault-chat/service/auth?admin=1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		name := identity(&x509.Certificate{URIs: []*url.URL{u}})
		if name != "" {
			require.Contains(t, []string{"auth", "chat", "media", "gateway", "calls", "preview"}, name)
			require.Equal(t, "spiffe://vault-chat/service/"+name, u.String())
		}
	})
}

type testStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s testStream) Context() context.Context { return s.ctx }
func TestServiceMethodMatrixAndStreams(t *testing.T) {
	for _, tt := range []struct {
		server, caller, method string
		ok                     bool
	}{
		{"media", "gateway", "/media.v1.MediaService/Upload", true},
		{"media", "gateway", "/media.v1.MediaService/Download", true},
		{"media", "chat", "/media.v1.MediaService/GetFile", true},
		{"media", "chat", "/media.v1.MediaService/Download", false},
		{"chat", "media", "/chat.v1.ChatService/GetRoom", true},
		{"chat", "media", "/chat.v1.ChatService/SendMessage", false},
		{"auth", "media", "/auth.v1.AuthService/ValidateToken", true},
		{"auth", "media", "/auth.v1.AuthService/GetUser", false},
		{"auth", "calls", "/auth.v1.AuthService/ValidateToken", true},
		{"auth", "calls", "/auth.v1.AuthService/ValidateSession", true},
		{"auth", "calls", "/auth.v1.AuthService/GetUser", false},
		{"chat", "calls", "/chat.v1.ChatService/GetRoom", true},
		{"chat", "calls", "/chat.v1.ChatService/CheckMembership", true},
		{"chat", "media", "/chat.v1.ChatService/CheckMembership", false},
		{"chat", "calls", "/chat.v1.ChatService/SendMessage", false},
		{"auth", "gateway", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", false},
		{"preview", "media", "/preview.v1.PreviewService/Decode", true},
		{"preview", "gateway", "/preview.v1.PreviewService/Decode", false},
		{"preview", "media", "/preview.v1.PreviewService/Other", false},
		{"calls", "gateway", "/calls.v1.CallsService/Create", true},
		{"calls", "chat", "/calls.v1.CallsService/Create", false},
		{"chat", "chat", "/grpc.health.v1.Health/Check", true},
	} {
		t.Run(tt.server+tt.caller+tt.method, func(t *testing.T) {
			u, err := url.Parse("spiffe://vault-chat/service/" + tt.caller)
			require.NoError(t, err)
			cert := &x509.Certificate{URIs: []*url.URL{u}}
			ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
			c := &Config{service: tt.server, tls: &tls.Config{MinVersion: tls.VersionTLS13}}
			called := false
			err = c.Stream()(nil, testStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: tt.method}, func(any, grpc.ServerStream) error { called = true; return nil })
			require.Equal(t, tt.ok, called)
			if tt.ok {
				require.NoError(t, err)
			} else {
				require.Equal(t, codes.PermissionDenied, status.Code(err))
			}
		})
	}
}

// A client of the NATS broker accepts only the broker's certificate from the
// deployment CA: another service's leaf or a foreign CA is refused, and
// without mTLS there is no configuration at all.
func TestClientTLSVerifiesTheExactServerIdentity(t *testing.T) {
	a := newAuthority(t)
	chat := loadTest(t, "chat", a.issue(t, "chat", false))
	handshake := func(serverDir string) error {
		pair, err := tls.LoadX509KeyPair(filepath.Join(serverDir, "tls.crt"), filepath.Join(serverDir, "tls.key"))
		require.NoError(t, err)
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})
		require.NoError(t, err)
		defer func() { _ = listener.Close() }()
		go func() {
			if conn, err := listener.Accept(); err == nil {
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}
		}()
		cfg, err := chat.ClientTLS("nats")
		require.NoError(t, err)
		conn, err := tls.Dial("tcp", listener.Addr().String(), cfg)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	require.NoError(t, handshake(a.issue(t, "nats", false)))
	require.ErrorContains(t, handshake(a.issue(t, "auth", false)), "certificate")
	require.Error(t, handshake(newAuthority(t).issue(t, "nats", false)))

	_, err := chat.ClientTLS("redis")
	require.Error(t, err)
	t.Setenv("RPC_TLS_MODE", "")
	t.Setenv("RPC_TLS_DIR", "")
	plaintext, err := Load("chat")
	require.NoError(t, err)
	_, err = plaintext.ClientTLS("nats")
	require.ErrorContains(t, err, "disabled")
}

// silentPeer takes TCP connections and never writes to them, like the address
// of a stopped container that a client still holds: Docker's DNS no longer
// answers for the name, so gRPC keeps the old address, and nothing there
// replies.
func silentPeer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	return l.Addr().String()
}

// An RPC to a peer that never answers fails as unavailable within the connect
// timeout instead of waiting out the caller's whole deadline: the Gateway gives
// a request 10 s and answered a stopped Chat with 503 only after 8 s.
func TestDialGivesUpOnAPeerThatNeverAnswers(t *testing.T) {
	a := newAuthority(t)
	for name, cfg := range map[string]*Config{
		"plaintext": {service: "gateway"},
		"mtls":      loadTest(t, "gateway", a.issue(t, "gateway", false)),
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := cfg.Dial(silentPeer(t), "chat")
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			started := time.Now()
			_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
			elapsed := time.Since(started)
			require.Equal(t, codes.Unavailable, status.Code(err), "error %v after %v", err, elapsed)
			require.Less(t, elapsed, connectTimeout+time.Second)
		})
	}
}

// A client keeps trying a peer that is down at least every MaxDelay (plus
// jitter), so it finds the peer within seconds of its return. With gRPC's
// default backoff the gap after half a minute of failures is already over
// 10 s and grows to 120 s.
func TestDialRetriesADownPeerOftenEnough(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	attempts := make(chan time.Time, 100)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			// Closed before the server preface: the attempt fails.
			_ = conn.Close()
			attempts <- time.Now()
		}
	}()
	conn, err := (&Config{service: "gateway"}).Dial(l.Addr().String(), "chat")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	started := time.Now()
	window := 30 * time.Second
	for time.Since(started) < window {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
		cancel()
		require.Error(t, err)
		time.Sleep(200 * time.Millisecond)
	}
	ended := time.Now()
	limit := time.Duration(float64(reconnectBackoff.MaxDelay)*(1+reconnectBackoff.Jitter)) + time.Second
	last, gap := started, time.Duration(0)
	for len(attempts) > 0 {
		at := <-attempts
		gap = max(gap, at.Sub(last))
		last = at
	}
	gap = max(gap, ended.Sub(last))
	require.LessOrEqual(t, gap, limit, "longest wait between attempts")
}
