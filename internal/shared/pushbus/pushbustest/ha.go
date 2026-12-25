package pushbustest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
)

const haClusterSize = 3

var labRouteHosts = []string{
	"nats-a-0.nats-peer.vault-nats-ha-lab.svc.cluster.local:6222",
	"nats-b-0.nats-peer.vault-nats-ha-lab.svc.cluster.local:6222",
	"nats-c-0.nats-peer.vault-nats-ha-lab.svc.cluster.local:6222",
}

// StartCluster runs three deployment-config brokers sharing one client CA,
// each with its own store, client certificate and route certificate. It parses
// the actual HA lab nats-ha.conf with a dedicated route CA and encrypted
// loopback routes.
func StartCluster(t testing.TB) []*Server {
	t.Helper()
	clientCA := NewAuthority(t)
	routeCA := newRouteAuthority(t)
	// Every JetStream cluster member must have at least one configured route
	// before startup. Reserve distinct loopback ports for routes and clients.
	routeListeners := reserveLoopbackPorts(t, haClusterSize)
	clientListeners := reserveLoopbackPorts(t, haClusterSize)
	routePorts := make([]int, haClusterSize)
	for i := range routeListeners {
		routePorts[i] = routeListeners[i].port
	}
	servers := make([]*Server, 0, haClusterSize)
	for i := 0; i < haClusterSize; i++ {
		s := newHAServer(t, clientCA, routeCA, "vault-nats-test-"+strconv.Itoa(i+1),
			routePorts, routeListeners[i].port, clientListeners[i].port)
		must(t, routeListeners[i].listener.Close())
		must(t, clientListeners[i].listener.Close())
		s.start()
		t.Cleanup(s.Shutdown)
		servers = append(servers, s)
	}
	waitForClusterRoutes(t, servers)
	return servers
}

type reservedLoopbackPort struct {
	port     int
	listener net.Listener
}

func reserveLoopbackPorts(t testing.TB, n int) []reservedLoopbackPort {
	t.Helper()
	reserved := make([]reservedLoopbackPort, n)
	for i := range reserved {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		reserved[i] = reservedLoopbackPort{
			port:     ln.Addr().(*net.TCPAddr).Port,
			listener: ln,
		}
	}
	return reserved
}

func newRouteAuthority(t testing.TB) *Authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	must(t, err)
	cert := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test route CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(t, err)
	cert, err = x509.ParseCertificate(der)
	must(t, err)
	return &Authority{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func issueRouteCertificate(t testing.TB, ca *Authority, node, dnsName string) string {
	t.Helper()
	dir := privateDir(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	must(t, err)
	cert := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: node},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{dnsName},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
	must(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	for name, data := range map[string][]byte{
		"ca.pem":  ca.pem,
		"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}),
	} {
		must(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	return dir
}

func newHAServer(
	t testing.TB,
	clientCA, routeCA *Authority,
	nodeName string,
	routePorts []int,
	routePort, clientPort int,
) *Server {
	t.Helper()
	s := &Server{CA: clientCA, routeCA: routeCA, store: privateDir(t), t: t}
	clientCerts := clientCA.Issue(t, "nats")
	routeCerts := issueRouteCertificate(t, routeCA, nodeName, "localhost")
	configDir := privateDir(t)
	must(t, os.WriteFile(filepath.Join(configDir, "nats.conf"),
		[]byte(deploymentNATSConfig(t, clientCerts, s.store)), 0o600))
	haPath := filepath.Join(configDir, "nats-ha.conf")
	must(t, os.WriteFile(haPath,
		[]byte(haConfigText(t, routeCerts, routePorts, routePort, clientPort)), 0o600))
	opts, err := server.ProcessConfigFile(haPath)
	must(t, err)
	// The lab deployment supplies --name on the CLI and listens behind
	// Services; keep every listener and advertised address on loopback.
	opts.ServerName = nodeName
	opts.Host, opts.Port = "127.0.0.1", clientPort
	opts.HTTPHost, opts.HTTPPort = "", 0
	opts.Cluster.Host, opts.Cluster.Port = "127.0.0.1", routePort
	opts.NoLog, opts.NoSigs = true, true
	assertHAServerOptions(t, opts, nodeName, routePorts, clientCerts, routeCerts)
	s.opts = opts
	return s
}

func haConfigText(t testing.TB, routeCerts string, routePorts []int, routePort, clientPort int) string {
	t.Helper()
	config, err := os.ReadFile(haConfigPath(t))
	must(t, err)
	text := string(config)
	text = replaceConfig(t, text, "/run/secrets/routes/", filepath.ToSlash(routeCerts)+"/", 3)
	for i, host := range labRouteHosts {
		text = replaceConfig(t, text, host, "localhost:"+strconv.Itoa(routePorts[i]), 1)
	}
	text = replaceConfig(t, text, "listen: 0.0.0.0:6222",
		"listen: 127.0.0.1:"+strconv.Itoa(routePort), 1)
	text = replaceConfig(t, text, "$NATS_CLIENT_ADVERTISE",
		strconv.Quote("localhost:"+strconv.Itoa(clientPort)), 1)
	text = replaceConfig(t, text, "$NATS_ROUTE_ADVERTISE",
		strconv.Quote("localhost:"+strconv.Itoa(routePort)), 1)
	return text
}

func replaceConfig(t testing.TB, text, old, replacement string, want int) string {
	t.Helper()
	if got := strings.Count(text, old); got != want {
		t.Fatalf("config %q: want %d occurrences, got %d", old, want, got)
	}
	return strings.ReplaceAll(text, old, replacement)
}

func haConfigPath(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate pushbustest source")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..",
		"deployments", "k8s", "ha-lab", "nats", "nats-ha.conf")
}

func assertHAServerOptions(
	t testing.TB,
	opts *server.Options,
	nodeName string,
	routePorts []int,
	clientCerts, routeCerts string,
) {
	t.Helper()
	if opts.ServerName != nodeName {
		t.Fatalf("server name = %q, want %q", opts.ServerName, nodeName)
	}
	if opts.Cluster.PoolSize != 1 {
		t.Fatalf("expected one general route per peer, got %d", opts.Cluster.PoolSize)
	}
	if opts.Cluster.Name != "vault-nats-ha" {
		t.Fatalf("cluster name = %q, want nats-ha.conf name", opts.Cluster.Name)
	}
	if opts.Cluster.TLSConfig == nil {
		t.Fatal("nats-ha.conf cluster TLS config was not loaded")
	}
	if !opts.Cluster.TLSCheckKnownURLs {
		t.Fatal("nats-ha.conf verify_cert_and_check_known_urls was not preserved")
	}
	if opts.TLSConfig == nil {
		t.Fatal("nats.conf client TLS config was not loaded")
	}
	if !isLoopbackHost(opts.Host) || opts.Port <= 0 {
		t.Fatalf("client listener %s:%d is not bound to loopback", opts.Host, opts.Port)
	}
	if opts.HTTPHost != "" || opts.HTTPPort != 0 {
		t.Fatalf("monitoring listener %s:%d is not disabled", opts.HTTPHost, opts.HTTPPort)
	}
	if !isLoopbackHost(opts.Cluster.Host) || opts.Cluster.Port <= 0 {
		t.Fatalf("route listener %s:%d is not bound to loopback", opts.Cluster.Host, opts.Cluster.Port)
	}
	assertLoopbackEndpoint(t, "client_advertise", opts.ClientAdvertise)
	assertLoopbackEndpoint(t, "cluster advertise", opts.Cluster.Advertise)
	if len(opts.Routes) != len(routePorts) {
		t.Fatalf("configured routes = %d, want %d", len(opts.Routes), len(routePorts))
	}
	allowedPorts := make(map[int]struct{}, len(routePorts))
	for _, port := range routePorts {
		allowedPorts[port] = struct{}{}
	}
	for _, route := range opts.Routes {
		if !isLoopbackHost(route.Hostname()) {
			t.Fatalf("configured route %s is not loopback", route)
		}
		port, err := strconv.Atoi(route.Port())
		if err != nil {
			t.Fatalf("configured route %s has invalid port: %v", route, err)
		}
		if _, ok := allowedPorts[port]; !ok {
			t.Fatalf("configured route %s is not on a reserved loopback port", route)
		}
	}
	clientLeaf := readLeafCertificate(t, clientCerts)
	routeLeaf := readLeafCertificate(t, routeCerts)
	assertTLSConfigTrustsOnly(t, "client TLS", opts.TLSConfig, clientLeaf, routeLeaf)
	assertTLSConfigTrustsOnly(t, "route TLS", opts.Cluster.TLSConfig, routeLeaf, clientLeaf)
}

func readLeafCertificate(t testing.TB, dir string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	must(t, err)
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("no PEM certificate in %s", dir)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	must(t, err)
	return cert
}

func assertTLSConfigTrustsOnly(t testing.TB, name string, cfg *tls.Config, trusted, rejected *x509.Certificate) {
	t.Helper()
	pools := make([]*x509.CertPool, 0, 2)
	if cfg.RootCAs != nil {
		pools = append(pools, cfg.RootCAs)
	}
	if cfg.ClientCAs != nil && cfg.ClientCAs != cfg.RootCAs {
		pools = append(pools, cfg.ClientCAs)
	}
	if len(pools) == 0 {
		t.Fatalf("%s has no CA pool", name)
	}
	trustedAny := false
	for _, pool := range pools {
		if _, err := trusted.Verify(x509.VerifyOptions{
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			trustedAny = true
		}
		if _, err := rejected.Verify(x509.VerifyOptions{
			Roots:     pool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			t.Fatalf("%s trusts a certificate from the other CA", name)
		}
	}
	if !trustedAny {
		t.Fatalf("%s does not trust its own CA", name)
	}
}

func assertLoopbackEndpoint(t testing.TB, name, endpoint string) {
	t.Helper()
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatalf("%s %q is not a host:port endpoint: %v", name, endpoint, err)
	}
	if !isLoopbackHost(host) {
		t.Fatalf("%s %q is not loopback", name, endpoint)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 {
		t.Fatalf("%s %q has invalid port", name, endpoint)
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func waitForClusterRoutes(t testing.TB, servers []*Server) {
	t.Helper()
	if len(servers) != haClusterSize {
		t.Fatalf("cluster size = %d, want %d", len(servers), haClusterSize)
	}
	wantRoutes := haClusterSize - 1
	deadline := time.Now().Add(30 * time.Second)
	for {
		counts := make([]int, len(servers))
		ready := true
		leaders := 0
		var peers []string
		for i, s := range servers {
			counts[i] = s.srv.NumRoutes()
			if s.srv.JetStreamIsLeader() {
				leaders++
				peers = s.srv.JetStreamClusterPeers()
			}
			if counts[i] < wantRoutes || !allPeerRoutesReady(s, servers) {
				ready = false
			}
		}
		if ready && leaders == 1 && len(peers) == haClusterSize {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("NATS cluster not ready: routes %v, want >=%d each; leaders %d, metadata peers %v, want %d",
				counts, wantRoutes, leaders, peers, haClusterSize)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// InterestDiagnostics is limited to this in-process synthetic broker. It
// reports matching subscription counts and route account identities, never data.
func (s *Server) InterestDiagnostics(subject string) (int, string) {
	sub, err := s.srv.Subsz(&server.SubszOptions{Subscriptions: true, Test: subject, Account: "$G"})
	if err != nil {
		return 0, fmt.Sprintf("%s subs error %v", s.Name(), err)
	}
	routes, err := s.srv.Routez(&server.RoutezOptions{})
	if err != nil {
		return sub.Total, fmt.Sprintf("%s route error %v", s.Name(), err)
	}
	var info []string
	for _, r := range routes.Routes {
		info = append(info, fmt.Sprintf("%s:%s:%d", r.RemoteName, r.Account, r.NumSubs))
	}
	return sub.Total, fmt.Sprintf("%s interest=%d route=%v", s.Name(), sub.Total, info)
}

// Metadata may elect over $SYS while general account routes are not ready.
// Require both route types to every distinct peer before declaring data-plane
// tests ready; route-count alone can count only system or duplicate routes.
func allPeerRoutesReady(s *Server, peers []*Server) bool {
	routes, err := s.srv.Routez(&server.RoutezOptions{})
	if err != nil {
		return false
	}
	general, system := map[string]bool{}, map[string]bool{}
	for _, r := range routes.Routes {
		switch r.Account {
		case "", "$G":
			general[r.RemoteName] = true
		case "$SYS":
			system[r.RemoteName] = true
		}
	}
	for _, p := range peers {
		if p != s && (!general[p.Name()] || !system[p.Name()]) {
			return false
		}
	}
	return true
}
