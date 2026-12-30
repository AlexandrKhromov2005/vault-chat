package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	chatrepo "github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	chatservice "github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// keyPackageRPCConfigs generates an isolated CA and short-lived synthetic
// service leaves. No production trust material is used.
func keyPackageRPCConfigs(t *testing.T, extraRoles ...string) map[string]*rpctls.Config {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	configs := make(map[string]*rpctls.Config)
	for i, role := range append([]string{"auth", "chat", "gateway"}, extraRoles...) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		uri, err := url.Parse("spiffe://vault-chat/service/" + role)
		require.NoError(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{role + ".vault.internal"}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		require.NoError(t, err)
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		dir := t.TempDir()
		for name, block := range map[string]*pem.Block{"ca.pem": {Type: "CERTIFICATE", Bytes: caDER}, "tls.crt": {Type: "CERTIFICATE", Bytes: der}, "tls.key": {Type: "PRIVATE KEY", Bytes: raw}} {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600))
		}
		t.Setenv("RPC_TLS_MODE", "mtls")
		t.Setenv("RPC_TLS_DIR", dir)
		configs[role], err = rpctls.Load(role)
		require.NoError(t, err)
	}
	return configs
}

func keyPackageRPCListener(t *testing.T, cfg *rpctls.Config, register func(*grpc.Server)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(cfg.ServerOption(), grpc.UnaryInterceptor(cfg.Unary()))
	register(server)
	go func() { _ = server.Serve(l) }()
	t.Cleanup(server.Stop)
	return l.Addr().String()
}

func TestChatKeyPackageTakeRPC_RealTLSAuthAndChatPostgres(t *testing.T) {
	f := newKeyPackageAPI(t)
	pool := newKeyPackageTakeBudgetPool(t)
	actor, actorTokens := f.registerAndLogin("actor")
	peer, peerTokens := f.registerAndLogin("peer")
	_, outsiderTokens := f.registerAndLogin("outsider")
	device := uuid.NewString()
	login := newLogin(t, f.repo, peer)
	enrollDevice(t, f.repo, peer, login.ID, device, newDeviceBytes(t))
	publishTrustVersion(t, f.repo, peer, 1)
	kp := newKeyPackageFor(t, peer, device, 1)
	mustPublishKeyPackage(t, f.repo, kp)
	spare := newKeyPackageFor(t, peer, device, 1)
	// Do not publish the spare until after one-time consumption is verified.
	rooms := chatrepo.NewRoomRepository(pool)
	encrypted, err := rooms.GetOrCreateEncryptedDirect(f.ctx, actor, peer)
	require.NoError(t, err)
	plain, err := rooms.GetOrCreateDirect(f.ctx, actor, peer)
	require.NoError(t, err)
	cfg := keyPackageRPCConfigs(t)
	authAddr := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) {
		authv1.RegisterAuthServiceServer(s, authhandler.NewAuthGRPCHandler(f.svc))
	})
	authConn, err := cfg["chat"].Dial(authAddr, "auth")
	require.NoError(t, err)
	t.Cleanup(func() { _ = authConn.Close() })
	chatAddr := keyPackageRPCListener(t, cfg["chat"], func(s *grpc.Server) {
		chatv1.RegisterChatServiceServer(s, chathandler.NewGRPCHandler(chatservice.NewService(rooms), chatservice.NewMessageService(rooms), authv1.NewAuthServiceClient(authConn), slog.New(slog.NewJSONHandler(io.Discard, nil))))
	})
	chatConn, err := cfg["gateway"].Dial(chatAddr, "chat")
	require.NoError(t, err)
	t.Cleanup(func() { _ = chatConn.Close() })
	client := chatv1.NewChatServiceClient(chatConn)
	take := func(token, roomID string, version uint64) (*chatv1.TakeKeyPackageForRoomResponse, error) {
		ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
		defer cancel()
		ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
		return client.TakeKeyPackageForRoom(ctx, &chatv1.TakeKeyPackageForRoomRequest{RoomId: roomID, PeerDeviceId: device, PeerTrustVersion: version})
	}
	rows := func() int {
		var n int
		require.NoError(t, pool.QueryRow(f.ctx, "SELECT count(*) FROM key_package_take_reservations").Scan(&n))
		return n
	}
	_, err = take(outsiderTokens.access, encrypted.ID, 1)
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = take(actorTokens.access, plain.ID, 1)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Zero(t, rows())
	wire, consumed, _ := keyPackageTombstoneState(t, f.pool, peer, device, kp.Reference)
	require.Equal(t, kp.Wire, wire)
	require.Nil(t, consumed)
	// The actual authenticated peer, rather than a user-supplied ID, owns device.
	got, err := take(actorTokens.access, encrypted.ID, 1)
	require.NoError(t, err)
	require.Equal(t, encrypted.ID, got.GetRoomId())
	require.Equal(t, peer, got.GetUserId())
	require.Equal(t, device, got.GetDeviceId())
	require.Equal(t, kp.Reference, got.GetReference())
	require.Equal(t, kp.Wire, got.GetWire())
	require.Equal(t, sha256Sum(kp.Wire), got.GetWireDigest())
	require.Equal(t, 1, rows())
	wire, consumed, _ = keyPackageTombstoneState(t, f.pool, peer, device, kp.Reference)
	require.Empty(t, wire)
	require.NotNil(t, consumed)
	// A second take cannot return the consumed wire. It still charges the budget.
	_, err = take(actorTokens.access, encrypted.ID, 1)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, 2, rows())
	_, err = take(actorTokens.access, encrypted.ID, 2)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, 3, rows())
	// Stale attempt, absent package and actual consumption all use same actor-pair budget.
	_, err = take(actorTokens.access, encrypted.ID, 1)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, 4, rows())
	mustPublishKeyPackage(t, f.repo, spare)
	_, err = take(actorTokens.access, encrypted.ID, 1)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.Equal(t, 4, rows())
	wire, consumed, _ = keyPackageTombstoneState(t, f.pool, peer, device, spare.Reference)
	require.Equal(t, spare.Wire, wire)
	require.Nil(t, consumed)
	// Reverse direction cannot obtain the original peer's device; peer is derived.
	_, err = take(peerTokens.access, encrypted.ID, 1)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, 5, rows())
}
