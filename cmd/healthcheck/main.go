// Command healthcheck probes a Vault Chat service from inside its container.
// Runtime images are distroless, so Compose healthchecks run this binary:
//
//	healthcheck -http http://127.0.0.1:8080/health
//	healthcheck -grpc 127.0.0.1:50051
//
// Calls answers health checks on a plaintext port bound to loopback only; its
// mTLS port admits the Gateway alone:
//
//	healthcheck -grpc-loopback 127.0.0.1:50055
//
// A Gateway replica behind the load balancer accepts only connections that
// start with a PROXY protocol header, and its certificate names the public
// address. Its probe dials the replica itself and announces a LOCAL
// connection:
//
//	healthcheck -http https://203.0.113.10/health -connect 127.0.0.1:8080 -proxy-v2-local
//
// It exits 0 when the target is healthy, 1 when it is not and 2 on misuse.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/probe"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

const (
	exitHealthy   = 0
	exitUnhealthy = 1
	exitUsage     = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	checkTLS := flags.Bool("check-rpc-tls", false, "validate local RPC TLS configuration without connecting")
	checkEmail := flags.Bool("check-account-email", false, "check account-email binary support without secrets or network")
	httpURL := flags.String("http", "", "URL whose GET must answer 2xx")
	grpcAddr := flags.String("grpc", "", "host:port of a gRPC server with the standard health service")
	loopbackAddr := flags.String("grpc-loopback", "", "loopback IP:port of a plaintext gRPC server with the standard health service")
	timeout := flags.Duration("timeout", 3*time.Second, "overall probe deadline")
	connect := flags.String("connect", "", "host:port to dial for -http instead of the URL's host")
	proxyLocal := flags.Bool("proxy-v2-local", false, "start the -http connection with a PROXY protocol v2 LOCAL header")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	// The dial options apply to -http only.
	dialOptions := *connect != "" || *proxyLocal
	if *checkEmail {
		if flags.NArg() > 0 || *checkTLS || *httpURL != "" || *grpcAddr != "" || *loopbackAddr != "" || dialOptions {
			return exitUsage
		}
		return exitHealthy
	}
	if *checkTLS {
		if flags.NArg() > 0 || *httpURL != "" || *grpcAddr != "" || *loopbackAddr != "" || dialOptions || os.Getenv("RPC_TLS_MODE") != "mtls" {
			return exitUsage
		}
		if _, err := rpctls.Load(os.Getenv("RPC_TLS_SERVICE")); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return exitUnhealthy
		}
		return exitHealthy
	}
	targets := 0
	for _, target := range []string{*httpURL, *grpcAddr, *loopbackAddr} {
		if target != "" {
			targets++
		}
	}
	if flags.NArg() > 0 || targets != 1 || *timeout <= 0 ||
		(dialOptions && *httpURL == "") || (*connect != "" && !hostPort(*connect)) ||
		(*loopbackAddr != "" && !probe.IsLoopback(*loopbackAddr)) {
		_, _ = fmt.Fprintln(stderr, "usage: healthcheck (-http URL [-connect HOST:PORT] [-proxy-v2-local] | -grpc HOST:PORT | -grpc-loopback IP:PORT) [-timeout DURATION]")
		return exitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var err error
	switch {
	case *httpURL != "":
		err = probe.HTTPVia(ctx, *httpURL, probe.HTTPOptions{Connect: *connect, ProxyLocal: *proxyLocal})
	case *loopbackAddr != "":
		err = probe.GRPCLoopback(ctx, *loopbackAddr)
	default:
		err = probe.GRPC(ctx, *grpcAddr)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
		return exitUnhealthy
	}
	return exitHealthy
}

func hostPort(addr string) bool {
	_, _, err := net.SplitHostPort(addr)
	return err == nil
}
