package rpctls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestPairDeliveryReservedRPCNamespaceRemainsDisabled(t *testing.T) {
	// The private adapter exists only off-network; even verified roles cannot
	// accidentally reach a future method via the old generic Gateway grant.
	for _, server := range []string{"auth", "chat"} {
		for _, enabled := range []bool{false, true} {
			cfg := &Config{service: server}
			if enabled {
				cfg.tls = &tls.Config{}
			}
			for _, caller := range []string{"", "gateway", "chat", "media", "auth"} {
				ctx := context.Background()
				if caller != "" {
					uri, err := url.Parse("spiffe://vault-chat/service/" + caller)
					require.NoError(t, err)
					cert := &x509.Certificate{URIs: []*url.URL{uri}}
					ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}}})
				}
				for _, method := range []string{"/auth.v1.AuthService/PairDeliveryIssueChallenge", "/auth.v1.AuthService/PairDeliveryTake", "/auth.v1.AuthService/PairDeliveryPublish", "/auth.v1.AuthService/PairDeliveryAck", "/auth.v1.AuthService/PairDeliveryRead", "/auth.v1.AuthService/PairDeliveryStatus", "/auth.v1.AuthService/PairDeliveryDiscover", "/chat.v1.ChatService/PairDeliveryTake", "/chat.v1.ChatService/PairDeliveryIssueChallenge", "/chat.v1.ChatService/PairDeliveryFuture"} {
					called := false
					_, err := cfg.Unary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) { called = true; return nil, nil })
					require.Equal(t, codes.Unimplemented, status.Code(err))
					require.False(t, called)
				}
			}
		}
	}
}
