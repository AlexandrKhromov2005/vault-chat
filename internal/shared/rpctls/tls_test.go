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
	return newAuthorityLifetime(t, time.Hour)
}

func newAuthorityLifetime(t *testing.T, lifetime time.Duration) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(lifetime), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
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
	end := a.cert.NotAfter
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

func cloneConfig(c *Config) *Config {
	return &Config{service: c.service, tls: c.tls.Clone(), expiry: c.expiry}
}

func loadLeafPair(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	require.NoError(t, err)
	return pair
}

func readLeafCertificate(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(loadLeafPair(t, dir).Certificate[0])
	require.NoError(t, err)
	return cert
}

func backupLeafDirectory(t *testing.T, source string) string {
	t.Helper()
	destination := t.TempDir()
	for _, name := range []string{"ca.pem", "tls.crt", "tls.key"} {
		data, err := os.ReadFile(filepath.Join(source, name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(destination, name), data, 0600))
	}
	return destination
}

func startHealthServer(t *testing.T, cfg *Config) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(cfg.ServerOption(), grpc.ChainUnaryInterceptor(cfg.Unary()), grpc.ChainStreamInterceptor(cfg.Stream()))
	healthpb.RegisterHealthServer(server, health.NewServer())
	go func() { _ = server.Serve(listener) }()
	var once sync.Once
	stop := func() { once.Do(server.Stop) }
	t.Cleanup(stop)
	return listener.Addr().String(), stop
}

// requireUnknownClientCA checks on the side of the server why it refuses a
// client. The client cannot tell reliably: in TLS 1.3 its handshake ends
// before the server has checked its certificate, so the next write may meet
// the closed connection ("broken pipe") before the alert is read.
func requireUnknownClientCA(t *testing.T, server, client *Config) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	clientTLS := client.tls.Clone()
	clientTLS.ServerName = server.service + ".vault.internal"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		dialer := tls.Dialer{Config: clientTLS}
		if conn, err := dialer.DialContext(ctx, "tcp", listener.Addr().String()); err == nil {
			<-ctx.Done()
			_ = conn.Close()
		}
	}()
	require.NoError(t, listener.(*net.TCPListener).SetDeadline(time.Now().Add(5*time.Second)))
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()
	err = tls.Server(conn, server.tls.Clone()).HandshakeContext(ctx)
	var verification *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verification)
	var unknown x509.UnknownAuthorityError
	require.ErrorAs(t, err, &unknown)
}

func healthCheck(conn *grpc.ClientConn, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	return err
}

// TestMutualTLSCARotationLeafRotationAndRollback is the real local TCP/gRPC
// acceptance test for same-CA leaf rotation, coordinated CA rotation and
// explicit rollback. It exercises production Dial/ServerOption and the real
// health RPC without test-only bypasses.
func TestMutualTLSCARotationLeafRotationAndRollback(t *testing.T) {
	oldCA := newAuthority(t)
	oldAuthDir := oldCA.issue(t, "auth", false)
	oldGatewayDir := oldCA.issue(t, "gateway", false)
	backupAuthDir := backupLeafDirectory(t, oldAuthDir)
	backupGatewayDir := backupLeafDirectory(t, oldGatewayDir)

	oldAuth := loadTest(t, "auth", oldAuthDir)
	oldGateway := loadTest(t, "gateway", oldGatewayDir)
	oldAddr, stopOld := startHealthServer(t, oldAuth)
	oldConn, err := oldGateway.Dial(oldAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = oldConn.Close() })
	require.NoError(t, healthCheck(oldConn, 2*time.Second), "old CA with old auth/gateway pair must pass real health RPC")

	oldAuthCert := readLeafCertificate(t, oldAuthDir)
	oldGatewayCert := readLeafCertificate(t, oldGatewayDir)

	// Same-CA leaf rotation: issue a new gateway leaf without changing the CA.
	rotatedGatewayDir := oldCA.issue(t, "gateway", false)
	rotatedGatewayCert := readLeafCertificate(t, rotatedGatewayDir)
	require.NotEqual(t, 0, oldGatewayCert.SerialNumber.Cmp(rotatedGatewayCert.SerialNumber))
	rotatedGateway := loadTest(t, "gateway", rotatedGatewayDir)
	rotatedConn, err := rotatedGateway.Dial(oldAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rotatedConn.Close() })
	require.NoError(t, healthCheck(rotatedConn, 2*time.Second), "new leaf under the same CA must work")
	require.NoError(t, healthCheck(oldConn, 2*time.Second), "old leaf remains trusted after issuing a new leaf under the same CA (no CRL/OCSP)")

	// Stopping the old server must fail the existing old connection.
	stopOld()
	err = healthCheck(oldConn, 5*time.Second)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err), "old connection after stopping old server")

	// Use explicitly different synthetic validity periods; never sleep for expiry.
	newCA := newAuthorityLifetime(t, 2*time.Hour)
	newAuthDir := newCA.issue(t, "auth", false)
	newGatewayDir := newCA.issue(t, "gateway", false)
	newAuth := loadTest(t, "auth", newAuthDir)
	newGateway := loadTest(t, "gateway", newGatewayDir)
	newAuthCert := readLeafCertificate(t, newAuthDir)
	newGatewayCert := readLeafCertificate(t, newGatewayDir)
	now := time.Now()
	require.True(t, newAuthCert.NotBefore.Before(now) && newAuthCert.NotAfter.After(now), "new auth leaf must be valid now")
	require.True(t, newGatewayCert.NotBefore.Before(now) && newGatewayCert.NotAfter.After(now), "new gateway leaf must be valid now")
	require.NotEqual(t, 0, oldAuthCert.SerialNumber.Cmp(newAuthCert.SerialNumber))
	require.NotEqual(t, 0, oldGatewayCert.SerialNumber.Cmp(newGatewayCert.SerialNumber))
	require.True(t, newAuthCert.NotAfter.After(oldAuthCert.NotAfter), "new auth leaf expiry must differ from old phase")
	require.True(t, newGatewayCert.NotAfter.After(oldGatewayCert.NotAfter), "new gateway leaf expiry must differ from old phase")
	require.True(t, newGatewayCert.NotAfter.After(rotatedGatewayCert.NotAfter), "new gateway leaf expiry must differ from rotated old-CA leaf")

	newAddr, stopNew := startHealthServer(t, newAuth)
	newConn, err := newGateway.Dial(newAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = newConn.Close() })
	require.NoError(t, healthCheck(newConn, 2*time.Second), "new CA with all new leaves must pass real health RPC")

	// Old client certificate with new trust roots: the new server rejects the old CA.
	oldClientNewTrust := cloneConfig(newGateway)
	oldClientNewTrust.tls.Certificates = []tls.Certificate{loadLeafPair(t, oldGatewayDir)}
	oldClientConn, err := oldClientNewTrust.Dial(newAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = oldClientConn.Close() })
	err = healthCheck(oldClientConn, 5*time.Second)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err), "old client cert with new trust roots")
	requireUnknownClientCA(t, newAuth, oldClientNewTrust)

	// Old trust bundle with the correct new leaf: the client rejects the new server.
	oldTrustNewLeaf := cloneConfig(oldGateway)
	oldTrustNewLeaf.tls.Certificates = []tls.Certificate{loadLeafPair(t, newGatewayDir)}
	oldTrustConn, err := oldTrustNewLeaf.Dial(newAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = oldTrustConn.Close() })
	err = healthCheck(oldTrustConn, 5*time.Second)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err), "old trust bundle with correct new leaf")
	require.ErrorContains(t, err, "certificate signed by unknown authority")

	// Explicit rollback only from the synthetic uncompromised backup restores
	// the old CA+pair trust. Stop the new phase first.
	stopNew()
	require.Equal(t, 0, oldGatewayCert.SerialNumber.Cmp(readLeafCertificate(t, backupGatewayDir).SerialNumber))
	rollbackAuth := loadTest(t, "auth", backupAuthDir)
	rollbackGateway := loadTest(t, "gateway", backupGatewayDir)
	rollbackAddr, _ := startHealthServer(t, rollbackAuth)
	rollbackConn, err := rollbackGateway.Dial(rollbackAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rollbackConn.Close() })
	require.NoError(t, healthCheck(rollbackConn, 2*time.Second), "explicit rollback to old CA+pair backup must pass real health RPC")

	// New credentials are rejected by the old trust after rollback.
	newCredentialOnOldTrust := cloneConfig(rollbackGateway)
	newCredentialOnOldTrust.tls.Certificates = []tls.Certificate{loadLeafPair(t, newGatewayDir)}
	newOnOldConn, err := newCredentialOnOldTrust.Dial(rollbackAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = newOnOldConn.Close() })
	err = healthCheck(newOnOldConn, 5*time.Second)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err), "new credentials on old trust after rollback")
	requireUnknownClientCA(t, rollbackAuth, newCredentialOnOldTrust)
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
	for _, role := range []string{"chat", "gateway", "media", "calls", "auth", "preview", mcpServiceIdentity} {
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
	for _, role := range []string{"chat", "gateway", "media", "calls", "auth", "preview", mcpServiceIdentity} {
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
	for _, s := range []string{"spiffe://vault-chat/service/auth", "spiffe://vault-chat/service/preview", "spiffe://vault-chat/service/mcp", "spiffe://evil/service/auth", "", "spiffe://vault-chat/service/auth?admin=1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		name := identity(&x509.Certificate{URIs: []*url.URL{u}})
		if name != "" {
			require.Contains(t, []string{"auth", "chat", "media", "gateway", "calls", "preview", mcpServiceIdentity}, name)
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

// Exercise both interceptors using exact method names before any service is
// registered. This also covers a potential future unknown method in any
// private service namespace, including the plaintext development setting.
func TestMCPPrivateMethodMatrix(t *testing.T) {
	roles := []string{"auth", "chat", "media", "gateway", "calls", "preview", mcpServiceIdentity}
	methods := []struct{ name, server, caller string }{
		{mcpIssueCapability, "auth", mcpServiceIdentity},
		{mcpResolveReadGrant, "auth", mcpServiceIdentity},
		{mcpConsumeCapability, "auth", "chat"},
		{mcpListGrantedRooms, "chat", mcpServiceIdentity},
		{mcpDelegationService + "/FutureMethod", "", ""},
		{mcpReadService + "/FutureMethod", "", ""},
		{mcpPrepareOwnerReview, "auth", "gateway"},
		{mcpConfirmOwnerReview, "auth", "gateway"},
		{mcpGetOwnerReviewStatus, "auth", "gateway"},
		{mcpCancelOwnerReview, "auth", "gateway"},
		{mcpPrepareBoundOwnerReview, "auth", "gateway"},
		{mcpConfirmBoundOwnerReview, "auth", "gateway"},
		{mcpGetBoundOwnerReviewStatus, "auth", "gateway"},
		{mcpOwnerReviewService + "/FutureMethod", "", ""},
	}
	peerContext := func(uri string, verified bool) context.Context {
		u, err := url.Parse(uri)
		require.NoError(t, err)
		cert := &x509.Certificate{URIs: []*url.URL{u}}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		if verified {
			state.VerifiedChains = [][]*x509.Certificate{{cert}}
		}
		return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: state}})
	}
	invoke := func(t *testing.T, c *Config, ctx context.Context, method string, want codes.Code) {
		t.Helper()
		called := false
		_, err := c.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) { called = true; return nil, nil })
		require.Equal(t, want, status.Code(err))
		require.Equal(t, want == codes.OK, called)
		called = false
		err = c.Stream()(nil, testStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: method}, func(any, grpc.ServerStream) error { called = true; return nil })
		require.Equal(t, want, status.Code(err))
		require.Equal(t, want == codes.OK, called)
	}
	for _, method := range methods {
		for _, server := range roles {
			for _, caller := range roles {
				t.Run(server+"/"+caller+method.name, func(t *testing.T) {
					ctx := peerContext("spiffe://vault-chat/service/"+caller, true)
					// A spoofed service header must never affect the result.
					ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("x-service-identity", mcpServiceIdentity, "x-spiffe-id", "spiffe://vault-chat/service/mcp"))
					want := codes.PermissionDenied
					if server == method.server && caller == method.caller {
						want = codes.OK
					}
					invoke(t, &Config{service: server, tls: &tls.Config{MinVersion: tls.VersionTLS13}}, ctx, method.name, want)
					invoke(t, &Config{service: server}, ctx, method.name, codes.Unauthenticated)
				})
			}
		}
		t.Run("unverified"+method.name, func(t *testing.T) {
			server := &Config{service: "auth", tls: &tls.Config{MinVersion: tls.VersionTLS13}}
			invoke(t, server, context.Background(), method.name, codes.Unauthenticated)
			invoke(t, server, peerContext("spiffe://vault-chat/service/mcp", false), method.name, codes.Unauthenticated)
			invoke(t, server, peerContext("spiffe://evil/service/mcp", true), method.name, codes.Unauthenticated)
		})
	}
	// Once recognized as a TLS client, MCP must still have no old RPC ability,
	// including the generic health exception and ordinary Gateway-like methods.
	mcp := peerContext("spiffe://vault-chat/service/mcp", true)
	for _, method := range []struct{ server, name string }{
		{"auth", "/auth.v1.AuthService/Login"},
		{"auth", "/auth.v1.AuthService/RefreshToken"},
		{"auth", "/auth.v1.AuthService/ValidateToken"},
		{"auth", "/auth.v1.AuthService/GetUser"},
		{"auth", takeKeyPackageForRoom},
		{"chat", "/chat.v1.ChatService/ListRooms"},
		{"chat", "/chat.v1.ChatService/SendMessage"},
		{"chat", chatTakeKeyPackageForRoom},
		{"media", "/media.v1.MediaService/GetFile"},
		{"calls", "/calls.v1.CallsService/Create"},
		{"preview", "/preview.v1.PreviewService/Decode"},
		{"chat", "/grpc.health.v1.Health/Check"},
		{"auth", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
	} {
		invoke(t, &Config{service: method.server, tls: &tls.Config{MinVersion: tls.VersionTLS13}}, mcp, method.name, codes.PermissionDenied)
	}
	// Old local-development behavior is unchanged for real existing services;
	// only the new private namespace is always TLS-gated.
	invoke(t, &Config{service: "auth"}, context.Background(), "/auth.v1.AuthService/Login", codes.OK)
	invoke(t, &Config{service: mcpServiceIdentity}, context.Background(), "/grpc.health.v1.Health/Check", codes.PermissionDenied)
}

func TestMCPWorkloadRequiresTLSAndRejectsLegacyHealth(t *testing.T) {
	t.Setenv("RPC_TLS_MODE", "")
	t.Setenv("RPC_TLS_DIR", "")
	_, err := Load(mcpServiceIdentity)
	require.Error(t, err)
	t.Setenv("RPC_TLS_MODE", "plaintext")
	_, err = Load(mcpServiceIdentity)
	require.Error(t, err)
	_, err = (&Config{service: mcpServiceIdentity}).Dial("127.0.0.1:1", "auth")
	require.Error(t, err)
	_, err = (&Config{service: "chat"}).DialRequired("127.0.0.1:1", "auth")
	require.Error(t, err)
	a := newAuthority(t)
	auth := loadTest(t, "auth", a.issue(t, "auth", false))
	mcp := loadTest(t, mcpServiceIdentity, a.issue(t, mcpServiceIdentity, false))
	// A valid dedicated leaf is recognized, but no server/Dial target for MCP
	// is enrolled and no legacy health permission follows from a handshake.
	require.True(t, mcp.Enabled())
	_, err = mcp.DialRequired("127.0.0.1:1", mcpServiceIdentity)
	require.Error(t, err)
	addr, _ := startHealthServer(t, auth)
	conn, err := mcp.DialRequired(addr, "auth")
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, codes.PermissionDenied, status.Code(healthCheck(conn, 2*time.Second)))
	chat := loadTest(t, "chat", a.issue(t, "chat", false))
	ordinary, err := chat.DialRequired(addr, "auth")
	require.NoError(t, err)
	defer ordinary.Close()
	require.NoError(t, healthCheck(ordinary, 2*time.Second))
}

func TestMCPIdentityRejectsMultipleServiceURIs(t *testing.T) {
	mcp, err := url.Parse("spiffe://vault-chat/service/mcp")
	require.NoError(t, err)
	gateway, err := url.Parse("spiffe://vault-chat/service/gateway")
	require.NoError(t, err)
	require.Empty(t, identity(&x509.Certificate{URIs: []*url.URL{mcp, gateway}}))
	require.Equal(t, mcpServiceIdentity, identity(&x509.Certificate{URIs: []*url.URL{mcp}}))
}
