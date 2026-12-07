package probe_test

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/proxyproto"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/probe"
)

// localHeader is a PROXY protocol v2 LOCAL header without addresses, built
// from the specification: signature, version 2 LOCAL, unspecified family and
// a zero length.
var localHeader = []byte{
	0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
	0x20, 0x00, 0x00, 0x00,
}

func TestHTTPViaSendsTheLocalHeaderFirst(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	received := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		first := make([]byte, len(localHeader)+len("GET /health "))
		_, _ = io.ReadFull(conn, first)
		received <- first
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// The URL's host does not resolve: only the Connect address is dialed.
	_ = probe.HTTPVia(ctx, "http://replica.invalid/health",
		probe.HTTPOptions{Connect: listener.Addr().String(), ProxyLocal: true})

	select {
	case first := <-received:
		require.Equal(t, append(append([]byte{}, localHeader...), "GET /health "...), first)
	case <-time.After(2 * time.Second):
		t.Fatal("the probe never connected to the Connect address")
	}
}

// A replica behind the balancer: TLS for the public name, reachable only
// through a trusted PROXY protocol peer.
func startReplica(t *testing.T) (string, func() string) {
	t.Helper()
	var mu sync.Mutex
	var host string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		host = r.Host
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	server.Listener = proxyproto.NewListener(server.Listener, proxyproto.Config{
		Trusted:       []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")},
		HeaderTimeout: time.Second,
	})
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	probe.SetRootCAs(t, roots)
	return server.Listener.Addr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return host
	}
}

func TestHTTPViaReachesAReplicaBehindTheBalancer(t *testing.T) {
	addr, host := startReplica(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// httptest certificates name example.com.
	require.NoError(t, probe.HTTPVia(ctx, "https://example.com/health",
		probe.HTTPOptions{Connect: addr, ProxyLocal: true}))
	require.Equal(t, "example.com", host(), "the Host header names the URL, not the Connect address")

	require.Error(t, probe.HTTPVia(ctx, "https://example.com/health", probe.HTTPOptions{Connect: addr}),
		"without the header the replica refuses the connection")

	err := probe.HTTPVia(ctx, "https://wrong.example/health", probe.HTTPOptions{Connect: addr, ProxyLocal: true})
	var mismatch x509.HostnameError
	require.ErrorAs(t, err, &mismatch, "the certificate is verified for the URL's host")
}

func TestHTTPViaKeepsTheHealthRules(t *testing.T) {
	for status, healthy := range map[int]bool{http.StatusOK: true, http.StatusServiceUnavailable: false, http.StatusFound: false} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if status == http.StatusFound {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(status)
		}))
		t.Cleanup(server.Close)
		err := probe.HTTPVia(context.Background(), "http://replica.invalid/health",
			probe.HTTPOptions{Connect: server.Listener.Addr().String()})
		if healthy {
			require.NoError(t, err, status)
		} else {
			require.Error(t, err, status)
		}
	}
}

func TestHTTPViaRespectsDeadline(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		// Accept and never answer.
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = probe.HTTPVia(ctx, "http://replica.invalid/health",
		probe.HTTPOptions{Connect: listener.Addr().String(), ProxyLocal: true})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestHTTPViaRejectsAConnectAddressWithoutPort(t *testing.T) {
	// The URL itself is healthy: only the invalid option can fail the probe.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	require.Error(t, probe.HTTPVia(context.Background(), server.URL, probe.HTTPOptions{Connect: "127.0.0.1"}))
}
