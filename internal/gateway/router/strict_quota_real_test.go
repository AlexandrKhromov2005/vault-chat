package router_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/proxyproto"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
)

type strictAuditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *strictAuditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *strictAuditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Two real HTTP listeners use the production trusted PROXY v2 wrapper and
// complete Gateway routing/Coraza middleware, sharing a disposable real Redis.
func TestRouter_StrictQuotaRealProxyRedis(t *testing.T) {
	addr := os.Getenv("VAULT_STRICT_QUOTA_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("dedicated disposable Redis fixture not configured")
	}
	host, _, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	password := os.Getenv("VAULT_STRICT_QUOTA_TEST_REDIS_PASSWORD")
	require.NotEmpty(t, password)
	var logs strictAuditBuffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var listeners []net.Listener
	for range 2 {
		client := ratelimit.NewRedisClient(addr, password)
		t.Cleanup(func() { _ = client.Close() })
		require.NoError(t, waf.ValidateStrictQuotaRedis(context.Background(), client))
		quota, err := waf.NewStrictQuota(client, logger)
		require.NoError(t, err)
		firewall, err := waf.New(waf.Block, logger)
		require.NoError(t, err)
		f := newFixture(t, func(d *router.Deps) { d.StrictQuota = quota; d.WAF = firewall })
		inner, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		listener := proxyproto.NewListener(inner, proxyproto.Config{
			Trusted:       []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			HeaderTimeout: time.Second,
		})
		server := &http.Server{Handler: f.handler, ReadHeaderTimeout: 3 * time.Second}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close() })
		listeners = append(listeners, inner)
	}
	send := func(index int, local, source, target, forwarded, agent string) (int, string, error) {
		dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
		conn, err := dialer.Dial("tcp4", listeners[index].Addr().String())
		if err != nil {
			return 0, "", err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return 0, "", err
		}
		src := netip.MustParseAddr(source).As4()
		header := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0, 12}
		header = append(header, src[:]...)
		header = append(header, 192, 0, 2, 1, 0x30, 0x39, 0x01, 0xbb)
		if _, err := conn.Write(header); err != nil {
			return 0, "", err
		}
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: gateway\r\nUser-Agent: %s\r\nAccept: */*\r\nX-Forwarded-For: %s\r\nForwarded: for=%s\r\nConnection: close\r\n\r\n", target, agent, forwarded, forwarded); err != nil {
			return 0, "", err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), err
	}
	const legitimate = "okhttp/4.12.0"
	request := func(index int, source, target, forged, agent string, want int) string {
		t.Helper()
		status, body, err := send(index, "127.0.0.1", source, target, forged, agent)
		require.NoError(t, err)
		require.Equal(t, want, status, body)
		return body
	}
	for i := range 10 {
		request(i%2, "203.0.113.201", "/", "198.51.100.10", legitimate, 200)
	}
	request(1, "203.0.113.201", "/", "198.51.100.11", legitimate, 429)
	request(0, "203.0.113.201", "/health", "198.51.100.11", legitimate, 200)
	request(0, "203.0.113.202", "/", "203.0.113.201", legitimate, 200)
	request(0, "203.0.113.203", "/api/v1/rooms", "198.51.100.12", scanner, 403)
	request(1, "203.0.113.203", "/api/v1/calls/5c3e9f20-aaaa-4bbb-8ccc-0123456789ab/signals?after=../../../../etc/passwd", "198.51.100.12", legitimate, 403)
	require.Contains(t, logs.String(), "913100")
	require.Contains(t, logs.String(), "930100")
	require.Contains(t, logs.String(), "waf strict quota denied")
	_, _, err = send(0, "127.0.0.2", "203.0.113.204", "/", "198.51.100.12", legitimate)
	require.Error(t, err, "untrusted TCP peer cannot select a client identity")
}
