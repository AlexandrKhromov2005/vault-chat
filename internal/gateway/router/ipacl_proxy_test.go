package router_test

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/proxyproto"
)

// Real TCP connections traverse the same trusted PROXY v2 listener as
// production. Forwarded HTTP headers cannot override the validated address.
func TestRouter_IPACLTrustedProxyV2(t *testing.T) {
	f := newFixture(t, withIPACL(t, "deny", "203.0.113.7", "203.0.113.8"))
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	listener := proxyproto.NewListener(inner, proxyproto.Config{
		Trusted:       []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		HeaderTimeout: time.Second,
	})
	server := &http.Server{Handler: f.handler, ReadHeaderTimeout: 3 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	send := func(src, forwarded, target string) int {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", inner.Addr().String(), 2*time.Second)
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		addr := netip.MustParseAddr(src).As4()
		header := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0, 12}
		header = append(header, addr[:]...)
		header = append(header, 192, 0, 2, 1, 0x30, 0x39, 0x01, 0xbb)
		_, err = conn.Write(header)
		require.NoError(t, err)
		_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: gateway\r\nX-Forwarded-For: %s\r\nForwarded: for=%s\r\nX-Real-IP: %s\r\nConnection: close\r\n\r\n", target, forwarded, forwarded, forwarded)
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, send("203.0.113.7", "203.0.113.8", "/"))
	require.Equal(t, http.StatusForbidden, send("203.0.113.8", "203.0.113.7", "/"))
	require.Equal(t, http.StatusForbidden, send("203.0.113.8", "203.0.113.7", "/api/v1/ws"))
	require.Equal(t, http.StatusOK, send("203.0.113.8", "203.0.113.7", "/health"))
}
