// Package backchannel is an opt-in Auth-owned transport boundary for a
// future external AS consent backchannel. It does not listen, register any
// route, verify an owner password or AS signature, or redeem/mint a grant.
package backchannel

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// ProofPath is reserved for the dedicated direct-mTLS AS transport.
	ProofPath           = "/internal/mcp/consent/proof"
	maxPeerCertificates = 8
	maxCertificateBytes = 16 << 10
)

// Config is an explicit immutable trust snapshot. Roots and active SPKI pins
// are dedicated inbound AS client trust, not Vault's internal workload CA,
// outbound AS introspection certificate, or browser identity. PeerURI is one
// exact SPIFFE-shaped URI SAN (not an assertion of SPIFFE federation).
type Config struct {
	Enabled              bool
	Endpoint, Issuer     string
	PeerURI              string
	Roots                *x509.CertPool
	ActiveClientSPKIPins [][32]byte
}

type trust struct {
	host, hostname, issuer, peerURI string
	roots                           *x509.CertPool
	pins                            map[[32]byte]struct{}
}

func newTrust(config Config) (trust, bool) {
	return newTrustForPath(config, ProofPath)
}

func newTrustForPath(config Config, path string) (trust, bool) {
	var t trust
	endpoint, ok := canonicalHTTPS(config.Endpoint)
	if !config.Enabled || !ok || endpoint.Path != path || config.Roots == nil ||
		len(config.ActiveClientSPKIPins) < 1 || len(config.ActiveClientSPKIPins) > 8 {
		return t, false
	}
	if _, ok = canonicalHTTPS(config.Issuer); !ok || !canonicalPeerURI(config.PeerURI) {
		return t, false
	}
	pins := make(map[[32]byte]struct{}, len(config.ActiveClientSPKIPins))
	for _, pin := range config.ActiveClientSPKIPins {
		if pin == ([32]byte{}) {
			return t, false
		}
		if _, exists := pins[pin]; exists {
			return t, false
		}
		pins[pin] = struct{}{}
	}
	return trust{host: endpoint.Host, hostname: endpoint.Hostname(), issuer: config.Issuer, peerURI: config.PeerURI, roots: config.Roots.Clone(), pins: pins}, true
}

func canonicalHTTPS(value string) (*url.URL, bool) {
	u, err := url.Parse(value)
	if err != nil || len(value) > 512 || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.ContainsAny(value, "?#") ||
		u.RawPath != "" || u.String() != value || !canonicalHost(u) {
		return nil, false
	}
	return u, true
}

func canonicalHost(u *url.URL) bool {
	hostname := u.Hostname()
	if hostname == "" {
		return false
	}
	host := hostname
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if addr.Zone() != "" || addr.String() != hostname {
			return false
		}
		if addr.Is6() {
			host = "[" + hostname + "]"
		}
	} else if !canonicalDNS(hostname) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
		host = net.JoinHostPort(hostname, port)
	}
	return u.Host == host
}

func canonicalDNS(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			valid := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
			if !valid {
				return false
			}
		}
	}
	return true
}

func canonicalPeerURI(value string) bool {
	u, err := url.Parse(value)
	if err != nil || len(value) > 512 || u.Scheme != "spiffe" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.ContainsAny(value, "?#") ||
		u.RawPath != "" || u.String() != value || !canonicalDNS(u.Host) ||
		len(u.Path) < 2 || u.Path[0] != '/' {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, c := range part {
			valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
			if !valid {
				return false
			}
		}
	}
	return true
}

// authenticate requires actual mutually authenticated TLS state, then
// independently verifies the same leaf with this dedicated AS trust snapshot,
// exact peer identity and active key pin. Recheck on every request, even
// on a previously verified pooled connection after trust rotation.
func (t trust) authenticate(state *tls.ConnectionState, now time.Time) ([32]byte, bool) {
	var zero [32]byte
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 ||
		len(state.PeerCertificates) > maxPeerCertificates || len(state.VerifiedChains) == 0 || len(state.VerifiedChains) > maxPeerCertificates {
		return zero, false
	}
	// A numeric HTTPS endpoint has no SNI; named endpoints use exact SNI.
	if _, err := netip.ParseAddr(t.hostname); err == nil {
		if state.ServerName != "" {
			return zero, false
		}
	} else if state.ServerName != t.hostname {
		return zero, false
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != t.peerURI {
		return zero, false
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if _, ok := t.pins[pin]; !ok {
		return zero, false
	}
	verifiedLeaf := false
	for _, chain := range state.VerifiedChains {
		if len(chain) > maxPeerCertificates {
			return zero, false
		}
		if len(chain) > 0 && chain[0] != nil && bytes.Equal(chain[0].Raw, leaf.Raw) {
			verifiedLeaf = true
		}
	}
	if !verifiedLeaf {
		return zero, false
	}
	intermediates := x509.NewCertPool()
	total := 0
	for i, cert := range state.PeerCertificates {
		if cert == nil || len(cert.Raw) == 0 || len(cert.Raw) > maxCertificateBytes {
			return zero, false
		}
		total += len(cert.Raw)
		if total > 64<<10 {
			return zero, false
		}
		if i > 0 {
			intermediates.AddCert(cert)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: t.roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return zero, false
	}
	return pin, true
}
