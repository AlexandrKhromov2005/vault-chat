package pushbustest

import (
	"bufio"
	"crypto/tls"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRouteRejectsWrongCAAndUnknownDNS(t *testing.T) {
	servers := StartCluster(t)
	s := servers[0]
	address := s.srv.ClusterAddr().String()
	dial := func(cert tls.Certificate) (*tls.Conn, error) {
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: s.opts.Cluster.TLSConfig.RootCAs, ServerName: "localhost", Certificates: []tls.Certificate{cert}}
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address, cfg)
	}
	load := func(dir string) tls.Certificate {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		must(t, err)
		return cert
	}
	// Positive control: an actual trusted route cert negotiates TLS and reads INFO.
	conn, err := dial(s.opts.Cluster.TLSConfig.Certificates[0])
	must(t, err)
	must(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	info, err := bufio.NewReader(conn).ReadString('\n')
	must(t, err)
	if !strings.HasPrefix(info, "INFO ") {
		t.Fatalf("trusted route did not receive INFO: %q", info)
	}
	_ = conn.Close()
	// A client-only certificate must not be accepted as a route peer.
	conn, err = dial(load(s.CA.Issue(t, "chat")))
	if err == nil {
		defer conn.Close()
		must(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = bufio.NewReader(conn).ReadString('\n')
		if err == nil {
			t.Fatal("route accepted client CA certificate")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("route did not explicitly reject client CA certificate")
		}
	}
	// A cert signed by the route CA but with an unlisted DNS identity must
	// negotiate transport TLS but fail route authorization on CONNECT.
	cert := load(issueRouteCertificate(t, s.routeCA, "rogue", "unknown.invalid"))
	conn, err = dial(cert)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	reader := bufio.NewReader(conn)
	_, err = reader.ReadString('\n')
	must(t, err)
	_, err = conn.Write([]byte("CONNECT {\"name\":\"synthetic-rogue\",\"cluster\":\"vault-nats-ha\",\"tls_required\":true}\r\n"))
	must(t, err)
	result, err := reader.ReadString('\n')
	if !strings.Contains(strings.ToLower(result), "authorization") {
		t.Fatalf("unexpected unknown route identity response: %q, err=%v", result, err)
	}
}
