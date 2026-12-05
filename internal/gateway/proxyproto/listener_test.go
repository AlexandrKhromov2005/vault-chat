package proxyproto_test

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/proxyproto"
)

// The headers are built here from the specification, independently of the
// implementation.
var signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	cmdLocal = 0x20
	cmdProxy = 0x21
	tcp4     = 0x11
	tcp6     = 0x21
)

func header(verCmd, family byte, body []byte) []byte {
	h := append([]byte{}, signature...)
	h = append(h, verCmd, family, byte(len(body)>>8), byte(len(body)))
	return append(h, body...)
}

// ports are the client's 12345 and the destination's 443.
var ports = []byte{0x30, 0x39, 0x01, 0xBB}

func inet4(src string) []byte {
	s, d := netip.MustParseAddr(src).As4(), [4]byte{10, 0, 0, 2}
	return append(append(s[:], d[:]...), ports...)
}

func inet6(src string) []byte {
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr("fd00::2").As16()
	return append(append(s[:], d[:]...), ports...)
}

func proxyV4(src string) []byte { return header(cmdProxy, tcp4, inet4(src)) }
func proxyV6(src string) []byte { return header(cmdProxy, tcp6, inet6(src)) }

// request forges every forwarding header a client might try.
const request = "GET / HTTP/1.1\r\nHost: gateway\r\n" +
	"X-Forwarded-For: 192.0.2.66\r\nForwarded: for=192.0.2.67\r\nX-Real-IP: 192.0.2.68\r\n" +
	"Connection: close\r\n\r\n"

type harness struct {
	addr     string
	listener *proxyproto.Listener
	served   atomic.Int64
}

func (h *harness) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.served.Add(1)
		_, _ = fmt.Fprintf(w, "%s %s", r.RemoteAddr, middleware.ByClientIP(r))
	})
}

func start(t *testing.T, timeout time.Duration, trusted ...string) *harness {
	t.Helper()
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	cfg := proxyproto.Config{HeaderTimeout: timeout}
	for _, prefix := range trusted {
		cfg.Trusted = append(cfg.Trusted, netip.MustParsePrefix(prefix))
	}
	h := &harness{addr: inner.Addr().String(), listener: proxyproto.NewListener(inner, cfg)}
	server := &http.Server{Handler: h.handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(h.listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return h
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// exchange sends prefix, then the request, and returns the response body. A
// connection closed without a response is an error.
func (h *harness) exchange(t *testing.T, prefix []byte) (string, error) {
	t.Helper()
	conn := dial(t, h.addr)
	if _, err := conn.Write(append(append([]byte{}, prefix...), request...)); err != nil {
		return "", err
	}
	return readBody(conn)
}

func readBody(conn net.Conn) (string, error) {
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func TestTrustedHeaderNamesTheClient(t *testing.T) {
	h := start(t, time.Second, "127.0.0.1/32")
	for _, tc := range []struct {
		name   string
		header []byte
		want   string
	}{
		{"IPv4", proxyV4("203.0.113.7"), "203.0.113.7:12345 ip:203.0.113.7"},
		{"IPv6 by /64", proxyV6("2001:db8:1:2::7"), "[2001:db8:1:2::7]:12345 ip:2001:db8:1:2::/64"},
		{"IPv4-mapped IPv6", proxyV6("::ffff:203.0.113.9"), "203.0.113.9:12345 ip:203.0.113.9"},
		{"extensions skipped", header(cmdProxy, tcp4, append(inet4("203.0.113.8"), 0x04, 0x00, 0x00)), "203.0.113.8:12345 ip:203.0.113.8"},
		{"longest accepted", header(cmdProxy, tcp4, append(inet4("203.0.113.10"), make([]byte, 500)...)), "203.0.113.10:12345 ip:203.0.113.10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := h.exchange(t, tc.header)
			require.NoError(t, err)
			require.Equal(t, tc.want, body, "forwarding headers must not change the address")
		})
	}
}

func TestLocalCommandKeepsThePeer(t *testing.T) {
	h := start(t, time.Second, "127.0.0.1/32")
	body, err := h.exchange(t, header(cmdLocal, 0x00, nil))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(body, "127.0.0.1:"), body)
	require.True(t, strings.HasSuffix(body, " ip:127.0.0.1"), body)
}

func TestUntrustedPeerIsRefused(t *testing.T) {
	h := start(t, time.Second, "192.0.2.1/32")
	_, err := h.exchange(t, proxyV4("203.0.113.7"))
	require.Error(t, err, "a client bypassing the balancer must not be served")
	require.Zero(t, h.served.Load())
	require.Eventually(t, func() bool { u, _, _ := h.listener.Rejected(); return u == 1 }, time.Second, 10*time.Millisecond)
}

func TestTrustedPeerWithoutHeaderIsRefused(t *testing.T) {
	h := start(t, time.Second, "127.0.0.1/32")
	for name, prefix := range map[string][]byte{
		"plain HTTP":    nil,
		"TLS handshake": append([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xFC, 0x03, 0x03}, make([]byte, 32)...),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h.exchange(t, prefix)
			require.Error(t, err)
		})
	}
	require.Zero(t, h.served.Load())
	_, invalid, _ := h.listener.Rejected()
	require.Equal(t, uint64(2), invalid)
}

func TestMalformedHeadersAreRefused(t *testing.T) {
	h := start(t, time.Second, "127.0.0.1/32")
	badSignature := proxyV4("203.0.113.7")
	badSignature[11] = 0x0B
	cases := map[string][]byte{
		"text version 1":       []byte("PROXY TCP4 203.0.113.7 10.0.0.2 12345 443\r\n"),
		"bad signature":        badSignature,
		"version 3":            header(0x31, tcp4, inet4("203.0.113.7")),
		"unknown command":      header(0x22, tcp4, inet4("203.0.113.7")),
		"PROXY without family": header(cmdProxy, 0x00, nil),
		"UDP":                  header(cmdProxy, 0x12, inet4("203.0.113.7")),
		"Unix":                 header(cmdProxy, 0x31, make([]byte, 216)),
		"INET too short":       header(cmdProxy, tcp4, inet4("203.0.113.7")[:11]),
		"INET6 too short":      header(cmdProxy, tcp6, inet6("2001:db8::7")[:35]),
		"over 512 bytes":       header(cmdProxy, tcp4, append(inet4("203.0.113.7"), make([]byte, 501)...)),
		"unspecified IPv4":     proxyV4("0.0.0.0"),
		"unspecified IPv6":     proxyV6("::"),
		"LOCAL over 512 bytes": header(cmdLocal, 0x00, make([]byte, 513)),
	}
	for name, prefix := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := h.exchange(t, prefix)
			require.Error(t, err)
		})
	}
	require.Zero(t, h.served.Load(), "no malformed header may reach the handler")
}

func TestTruncatedHeaderIsRefused(t *testing.T) {
	h := start(t, time.Second, "127.0.0.1/32")
	conn := dial(t, h.addr)
	_, err := conn.Write(proxyV4("203.0.113.7")[:20])
	require.NoError(t, err)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())
	_, err = conn.Read(make([]byte, 1))
	require.Error(t, err)
	require.Zero(t, h.served.Load())
}

func TestSlowHeaderTimesOutWithoutBlockingOthers(t *testing.T) {
	h := start(t, 300*time.Millisecond, "127.0.0.1/32")
	slow := dial(t, h.addr)
	started := time.Now()

	body, err := h.exchange(t, proxyV4("203.0.113.7"))
	require.NoError(t, err, "a silent connection must not hold up others")
	require.Equal(t, "203.0.113.7:12345 ip:203.0.113.7", body)

	_, err = slow.Read(make([]byte, 1))
	require.Error(t, err)
	require.Less(t, time.Since(started), 3*time.Second)
	require.Eventually(t, func() bool { _, _, timeout := h.listener.Rejected(); return timeout == 1 }, time.Second, 10*time.Millisecond)
}

func TestConcurrentClientsKeepTheirAddresses(t *testing.T) {
	h := start(t, time.Second, "127.0.0.1/32")
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := fmt.Sprintf("198.51.100.%d", i+1)
			conn, err := net.DialTimeout("tcp4", h.addr, 2*time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(append(proxyV4(src), request...)); err != nil {
				errs <- err
				return
			}
			body, err := readBody(conn)
			if err == nil && body != src+":12345 ip:"+src {
				err = fmt.Errorf("client %s answered as %q", src, body)
			}
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int64(64), h.served.Load())
}

// TLS starts after the header: the balancer passes TLS through unchanged.
func TestTLSFollowsTheHeader(t *testing.T) {
	h := &harness{}
	server := httptest.NewUnstartedServer(h.handler())
	h.listener = proxyproto.NewListener(server.Listener, proxyproto.Config{
		Trusted:       []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")},
		HeaderTimeout: time.Second,
	})
	server.Listener = h.listener
	server.StartTLS()
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	conn := dial(t, server.Listener.Addr().String())
	_, err := conn.Write(proxyV4("203.0.113.7"))
	require.NoError(t, err)
	secure := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS13})
	_, err = secure.Write([]byte(request))
	require.NoError(t, err)
	body, err := readBody(secure)
	require.NoError(t, err)
	require.Equal(t, "203.0.113.7:12345 ip:203.0.113.7", body)

	_, err = server.Client().Get(server.URL)
	require.Error(t, err, "TLS without the header must not be served")
	require.Equal(t, int64(1), h.served.Load())
}
