package acceptance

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
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// Construct a real immutable rpctls config, keeping disabled and each
// authenticated local role in the unchanged ACL matrix.
func testConfig(t *testing.T, service string, enabled bool) *rpctls.Config {
	t.Helper()
	if !enabled {
		t.Setenv("RPC_TLS_MODE", "plaintext")
		t.Setenv("RPC_TLS_DIR", "")
		c, err := rpctls.Load(service)
		require.NoError(t, err)
		return c
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic pair acceptance CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse("spiffe://vault-chat/service/" + service)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{service + ".vault.internal"}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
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
	c, err := rpctls.Load(service)
	require.NoError(t, err)
	return c
}

func TestPairDeliveryAcceptanceExactACL(t *testing.T) {
	_, nilErr := Options(nil)
	require.Error(t, nilErr)
	methods := []string{pb.PairDeliveryAuthService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryAuthService_Take_FullMethodName, pb.PairDeliveryAuthService_IssuePublishChallenge_FullMethodName, pb.PairDeliveryAuthService_Publish_FullMethodName, pb.PairDeliveryAuthService_IssueReadChallenge_FullMethodName, pb.PairDeliveryAuthService_Read_FullMethodName, pb.PairDeliveryAuthService_IssueAckChallenge_FullMethodName, pb.PairDeliveryAuthService_Ack_FullMethodName, pb.PairDeliveryChatService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryChatService_Take_FullMethodName, pb.PairDeliveryChatService_IssuePublishChallenge_FullMethodName, pb.PairDeliveryChatService_Publish_FullMethodName, pb.PairDeliveryChatService_IssueReadChallenge_FullMethodName, pb.PairDeliveryChatService_Read_FullMethodName, pb.PairDeliveryChatService_IssueAckChallenge_FullMethodName, pb.PairDeliveryChatService_Ack_FullMethodName, "/pairdelivery.v1.PairDeliveryChatService/Unknown", "/auth.v1.AuthService/ValidateToken", "/grpc.health.v1.Health/Check"}
	for _, server := range []string{"auth", "chat", "gateway"} {
		for _, enabled := range []bool{false, true} {
			c := testConfig(t, server, enabled)
			_, err := Options(c)
			if enabled && server != "gateway" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			for _, caller := range []string{"", "auth", "chat", "gateway", "media", "calls", "preview"} {
				ctx := context.Background()
				if caller != "" {
					uri, e := url.Parse("spiffe://vault-chat/service/" + caller)
					require.NoError(t, e)
					cert := &x509.Certificate{URIs: []*url.URL{uri}}
					ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
				}
				for i, m := range methods {
					called := false
					next := func(context.Context, any) (any, error) { called = true; return nil, nil }
					_, e := unary(c)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: m}, next)
					allowed := enabled && ((i < 8 && server == "auth" && caller == "chat") || (i >= 8 && i < 16 && server == "chat" && caller == "gateway"))
					if allowed {
						require.NoError(t, e)
						require.True(t, called)
					} else {
						require.Error(t, e)
						require.False(t, called)
					}
					if i < 17 {
						called = false
						_, e = c.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: m}, next)
						require.Equal(t, codes.Unimplemented, status.Code(e))
						require.False(t, called)
					}
				}
			}
		}
	}
}

func TestPairDeliveryAcceptanceMethodBytes(t *testing.T) {
	uri, e := url.Parse("spiffe://vault-chat/service/chat")
	require.NoError(t, e)
	cert := &x509.Certificate{URIs: []*url.URL{uri}}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
	c := testConfig(t, "auth", true)
	calls := 0
	next := func(context.Context, any) (any, error) { calls++; return nil, nil }
	oversizedTake := &pb.PairDeliveryAuthServiceTakeRequest{AccessToken: string(make([]byte, 25*1024))}
	_, e = unary(c)(ctx, oversizedTake, &grpc.UnaryServerInfo{FullMethod: pb.PairDeliveryAuthService_Take_FullMethodName}, next)
	require.Equal(t, codes.ResourceExhausted, status.Code(e))
	require.Zero(t, calls)
	publish := &pb.PairDeliveryAuthServicePublishRequest{Artifacts: &pb.PublishArtifacts{Commit: make([]byte, 128*1024), Welcome: make([]byte, 64*1024), Tree: make([]byte, 128*1024)}}
	_, e = unary(c)(ctx, publish, &grpc.UnaryServerInfo{FullMethod: pb.PairDeliveryAuthService_Publish_FullMethodName}, next)
	require.NoError(t, e)
	require.Equal(t, 1, calls)
	publish.Artifacts.Tree = make([]byte, 192*1024)
	_, e = unary(c)(ctx, publish, &grpc.UnaryServerInfo{FullMethod: pb.PairDeliveryAuthService_Publish_FullMethodName}, next)
	require.Equal(t, codes.ResourceExhausted, status.Code(e))
	require.Equal(t, 1, calls)
}

func TestPairDeliveryAcceptanceReadResponseBytes(t *testing.T) {
	uri, e := url.Parse("spiffe://vault-chat/service/chat")
	require.NoError(t, e)
	cert := &x509.Certificate{URIs: []*url.URL{uri}}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
	c := testConfig(t, "auth", true)
	result := &pb.PairDeliveryAuthServiceReadResponse{Result: &pb.ReadResult{Artifacts: &pb.PublishArtifacts{Commit: make([]byte, 128*1024), Welcome: make([]byte, 64*1024), Tree: make([]byte, 128*1024)}}}
	next := func(context.Context, any) (any, error) { return result, nil }
	out, e := unary(c)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.PairDeliveryAuthService_Read_FullMethodName}, next)
	require.NoError(t, e)
	require.Same(t, result, out)
	out, e = unary(c)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.PairDeliveryAuthService_Take_FullMethodName}, next)
	require.Equal(t, codes.Internal, status.Code(e))
	require.Nil(t, out)
	result.Result.Artifacts.Tree = make([]byte, 192*1024)
	out, e = unary(c)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: pb.PairDeliveryAuthService_Read_FullMethodName}, next)
	require.Equal(t, codes.Internal, status.Code(e))
	require.Nil(t, out)
}
