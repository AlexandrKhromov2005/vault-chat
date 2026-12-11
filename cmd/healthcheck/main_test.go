package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/proxyproto"
)

func TestRunUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no target", nil},
		{"both targets", []string{"-http", "http://127.0.0.1/health", "-grpc", "127.0.0.1:50051"}},
		{"unknown flag", []string{"-tcp", "127.0.0.1:1"}},
		{"non-positive timeout", []string{"-http", "http://127.0.0.1/health", "-timeout", "0s"}},
		{"extra arguments", []string{"-grpc", "127.0.0.1:50051", "extra"}},
		{"connect for gRPC", []string{"-grpc", "127.0.0.1:50051", "-connect", "127.0.0.1:1"}},
		{"PROXY header for gRPC", []string{"-grpc", "127.0.0.1:50051", "-proxy-v2-local"}},
		{"connect without port", []string{"-http", "http://127.0.0.1/health", "-connect", "127.0.0.1"}},
		{"both gRPC targets", []string{"-grpc", "127.0.0.1:50051", "-grpc-loopback", "127.0.0.1:50055"}},
		{"HTTP and loopback gRPC", []string{"-http", "http://127.0.0.1/health", "-grpc-loopback", "127.0.0.1:50055"}},
		{"plaintext gRPC to a name", []string{"-grpc-loopback", "localhost:50055"}},
		{"plaintext gRPC off the host", []string{"-grpc-loopback", "10.0.0.1:50055"}},
		{"plaintext gRPC to every address", []string{"-grpc-loopback", "0.0.0.0:50055"}},
		{"PROXY header for loopback gRPC", []string{"-grpc-loopback", "127.0.0.1:50055", "-proxy-v2-local"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			require.Equal(t, exitUsage, run(tt.args, &stderr))
			require.NotEmpty(t, stderr.String())
		})
	}
}

func TestRunHTTP(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(healthy.Close)
	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(unhealthy.Close)

	var stderr bytes.Buffer
	require.Equal(t, exitHealthy, run([]string{"-http", healthy.URL}, &stderr))
	require.Empty(t, stderr.String())

	require.Equal(t, exitUnhealthy, run([]string{"-http", unhealthy.URL, "-timeout", "1s"}, &stderr))
	require.Contains(t, stderr.String(), "unhealthy")
}

// A Gateway replica behind the balancer accepts only connections that start
// with a PROXY protocol header; its own healthcheck sends LOCAL over loopback.
func TestRunHTTPReachesAReplicaBehindTheBalancer(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Listener = proxyproto.NewListener(server.Listener, proxyproto.Config{
		Trusted:       []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")},
		HeaderTimeout: time.Second,
	})
	server.Start()
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()

	var stderr bytes.Buffer
	require.Equal(t, exitHealthy, run([]string{
		"-http", "http://replica.invalid/health", "-connect", addr, "-proxy-v2-local", "-timeout", "2s",
	}, &stderr), stderr.String())
	require.Equal(t, exitUnhealthy, run([]string{
		"-http", "http://replica.invalid/health", "-connect", addr, "-timeout", "2s",
	}, &stderr), "without the header the replica refuses the probe")
}

// Calls serves health on a plaintext loopback port while its own RPC TLS
// settings are in the environment; the probe must not try mTLS there.
func TestRunGRPCLoopback(t *testing.T) {
	t.Setenv("RPC_TLS_MODE", "mtls")
	t.Setenv("RPC_TLS_SERVICE", "calls")
	t.Setenv("RPC_TLS_DIR", "/missing/synthetic-rpc")
	healthServer := health.NewServer()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	healthpb.RegisterHealthServer(server, healthServer)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	addr := listener.Addr().String()

	var stderr bytes.Buffer
	require.Equal(t, exitHealthy, run([]string{"-grpc-loopback", addr, "-timeout", "2s"}, &stderr), stderr.String())
	require.Empty(t, stderr.String())

	healthServer.Shutdown()
	require.Equal(t, exitUnhealthy, run([]string{"-grpc-loopback", addr, "-timeout", "2s"}, &stderr))
	require.Contains(t, stderr.String(), "unhealthy")
}

func TestAccountEmailCapabilityNeedsNoSecretsOrNetwork(t *testing.T) {
	t.Setenv("AUTH_MAIL_ENABLED", "true")
	t.Setenv("AUTH_MAIL_KEY_FILE", "/missing/synthetic-key")
	t.Setenv("AUTH_SMTP_PASSWORD_FILE", "/missing/synthetic-password")
	t.Setenv("AUTH_SMTP_ADDRESS", "not-a-network-address")
	var stderr bytes.Buffer
	require.Equal(t, exitHealthy, run([]string{"-check-account-email"}, &stderr))
	require.Empty(t, stderr.String())
	for _, args := range [][]string{
		{"-check-account-email", "-http", "http://127.0.0.1:1"},
		{"-check-account-email", "-grpc", "127.0.0.1:1"},
		{"-check-account-email", "-grpc-loopback", "127.0.0.1:1"},
		{"-check-account-email", "-check-rpc-tls"},
		{"-check-account-email", "extra"},
		{"-check-account-email", "-connect", "127.0.0.1:1"},
		{"-check-account-email", "-proxy-v2-local"},
	} {
		require.Equal(t, exitUsage, run(args, &stderr))
	}
}
