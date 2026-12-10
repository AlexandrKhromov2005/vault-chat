// Package probe implements the container health probes used by Docker
// Compose. Runtime images are distroless and have no shell, curl or
// grpc_health_probe, so the checks are compiled into a tiny Go binary.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// rootCAs replaces the system roots in tests; nil means the system roots.
var rootCAs *x509.CertPool

// proxyLocal is a PROXY protocol version 2 header with the LOCAL command and
// no addresses: the connection is the sender's own, so the server keeps the
// TCP peer as the client (docs/gateway/proxy-protocol.md).
var proxyLocal = []byte{
	0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
	0x20, 0x00, 0x00, 0x00,
}

// HTTPOptions changes how HTTPVia reaches the server. The URL still names the
// server: it gives the Host header and the name its certificate must carry.
type HTTPOptions struct {
	// Connect is the host:port to dial instead of the URL's host.
	Connect string
	// ProxyLocal sends a PROXY protocol v2 LOCAL header before any other
	// byte, as a Gateway replica behind the balancer requires.
	ProxyLocal bool
}

// HTTP reports whether a GET request to url answers with a 2xx status.
// Redirects are not followed: a health endpoint must answer directly.
func HTTP(ctx context.Context, url string) error {
	return HTTPVia(ctx, url, HTTPOptions{})
}

// HTTPVia is HTTP reaching the server as opts say.
func HTTPVia(ctx context.Context, url string, opts HTTPOptions) error {
	if opts.Connect != "" {
		if _, _, err := net.SplitHostPort(opts.Connect); err != nil {
			return fmt.Errorf("connect address %q: %w", opts.Connect, err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build health request: %w", err)
	}
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if opts != (HTTPOptions{}) || rootCAs != nil {
		client.Transport = transport(opts)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return nil
}

// transport dials as opts say. It uses no proxy from the environment and
// keeps no idle connection: a probe makes one request.
func transport(opts HTTPOptions) *http.Transport {
	var dialer net.Dialer
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if opts.Connect != "" {
				addr = opts.Connect
			}
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil || !opts.ProxyLocal {
				return conn, err
			}
			if deadline, ok := ctx.Deadline(); ok {
				_ = conn.SetWriteDeadline(deadline)
			}
			if _, err := conn.Write(proxyLocal); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("send PROXY header: %w", err)
			}
			_ = conn.SetWriteDeadline(time.Time{})
			return conn, nil
		},
		TLSClientConfig:   &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
}

// GRPC reports whether the standard gRPC health service at addr says the
// server as a whole is SERVING, using the local service identity for mTLS.
func GRPC(ctx context.Context, addr string) error {
	service := os.Getenv("RPC_TLS_SERVICE")
	config, err := rpctls.Load(service)
	if err != nil {
		return err
	}
	conn, err := config.Dial(addr, service)
	if err != nil {
		return fmt.Errorf("create health client for %s: %w", addr, err)
	}
	return check(ctx, conn, addr)
}

// GRPCLoopback is GRPC for a plaintext health server that listens on a
// loopback address only, such as the local health port of Calls. It refuses
// any other address, so a probe never sends plaintext off the host.
func GRPCLoopback(ctx context.Context, addr string) error {
	if !IsLoopback(addr) {
		return fmt.Errorf("%q is not a loopback IP address and port", addr)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("create health client for %s: %w", addr, err)
	}
	return check(ctx, conn, addr)
}

// IsLoopback reports whether addr is a loopback IP literal with a port.
// Host names are refused: a name can resolve anywhere.
func IsLoopback(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func check(ctx context.Context, conn *grpc.ClientConn, addr string) error {
	defer func() { _ = conn.Close() }()
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return fmt.Errorf("check %s: %w", addr, err)
	}
	if status := resp.GetStatus(); status != healthpb.HealthCheckResponse_SERVING {
		return errors.New(addr + " is " + status.String())
	}
	return nil
}
