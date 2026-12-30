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

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
)

func TestPairDeliveryAcceptanceExactACL(t *testing.T) {
	methods := []string{pb.PairDeliveryAuthService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryAuthService_Take_FullMethodName, pb.PairDeliveryChatService_IssueTakeChallenge_FullMethodName, pb.PairDeliveryChatService_Take_FullMethodName, "/pairdelivery.v1.PairDeliveryChatService/Unknown", "/auth.v1.AuthService/ValidateToken", "/grpc.health.v1.Health/Check"}
	for _, server := range []string{"auth", "chat", "gateway"} {
		for _, enabled := range []bool{false, true} {
			c := &Config{service: server}
			if enabled {
				c.tls = &tls.Config{}
			}
			_, err := c.PairDeliveryAcceptanceOptions()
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
					_, e := c.pairAcceptanceUnary()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: m}, next)
					allowed := enabled && ((i < 2 && server == "auth" && caller == "chat") || (i >= 2 && i < 4 && server == "chat" && caller == "gateway"))
					if allowed {
						require.NoError(t, e)
						require.True(t, called)
					} else {
						require.Error(t, e)
						require.False(t, called)
					}
					if i < 5 {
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
