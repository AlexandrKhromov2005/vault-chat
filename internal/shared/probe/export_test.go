package probe

import "crypto/x509"

// SetRootCAs makes the probes trust pool instead of the system roots until
// the test ends.
func SetRootCAs(t interface{ Cleanup(func()) }, pool *x509.CertPool) {
	previous := rootCAs
	rootCAs = pool
	t.Cleanup(func() { rootCAs = previous })
}
