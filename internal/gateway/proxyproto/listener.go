// Package proxyproto accepts connections from trusted load balancers that
// announce the client's address with a PROXY protocol version 2 header; see
// docs/gateway/proxy-protocol.md.
//
// Every connection must come from a trusted prefix and start with one header.
// Other peers are closed on accept; a missing, malformed or late header closes
// the connection before any byte reaches the server.
package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultHeaderTimeout matches the gateway's ReadHeaderTimeout.
const DefaultHeaderTimeout = 5 * time.Second

// maxLength bounds the declared length after the fixed 16 bytes: addresses
// (at most 36 bytes for TCP over IPv6) and skipped extensions.
const maxLength = 512

const (
	cmdLocal  = 0x20 // version 2, LOCAL
	cmdProxy  = 0x21 // version 2, PROXY
	tcpOverV4 = 0x11 // AF_INET, STREAM
	tcpOverV6 = 0x21 // AF_INET6, STREAM
)

var signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// ErrInvalidHeader reports a connection that did not start with an accepted
// version 2 header.
var ErrInvalidHeader = errors.New("proxyproto: invalid PROXY protocol v2 header")

// Config selects the balancers whose headers are believed.
type Config struct {
	// Trusted lists the balancer prefixes; peers outside them are refused.
	Trusted []netip.Prefix
	// HeaderTimeout bounds the wait for the header; zero means
	// DefaultHeaderTimeout.
	HeaderTimeout time.Duration
}

// Listener wraps a TCP listener. Its connections report the client's address
// from the header as RemoteAddr.
type Listener struct {
	net.Listener
	trusted []netip.Prefix
	timeout time.Duration

	untrustedPeer atomic.Uint64
	invalidHeader atomic.Uint64
	timedOut      atomic.Uint64
}

// NewListener wraps inner.
func NewListener(inner net.Listener, cfg Config) *Listener {
	timeout := cfg.HeaderTimeout
	if timeout <= 0 {
		timeout = DefaultHeaderTimeout
	}
	return &Listener{Listener: inner, trusted: slices.Clone(cfg.Trusted), timeout: timeout}
}

// Accept returns the next connection from a trusted peer. Connections from
// other peers are closed here without reading from them; the header is read
// later, in the connection's own goroutine, so the accept loop never waits.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.isTrusted(conn.RemoteAddr()) {
			return &proxiedConn{Conn: conn, listener: l}, nil
		}
		l.untrustedPeer.Add(1)
		_ = conn.Close()
	}
}

// Rejected reports the refused connections by reason.
func (l *Listener) Rejected() (untrustedPeer, invalidHeader, timeout uint64) {
	return l.untrustedPeer.Load(), l.invalidHeader.Load(), l.timedOut.Load()
}

func (l *Listener) isTrusted(addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	for _, prefix := range l.trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// proxiedConn reads the header on first use. Until then and after a failure it
// reports the balancer's address; after a failure reads and writes fail.
type proxiedConn struct {
	net.Conn
	listener *Listener

	once   sync.Once
	remote net.Addr
	err    error
}

func (c *proxiedConn) handshake() {
	c.once.Do(func() {
		c.remote = c.Conn.RemoteAddr()
		err := c.SetReadDeadline(time.Now().Add(c.listener.timeout))
		var source netip.AddrPort
		if err == nil {
			source, err = readHeader(c.Conn)
		}
		if err == nil {
			err = c.SetReadDeadline(time.Time{})
		}
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				c.listener.timedOut.Add(1)
			} else {
				c.listener.invalidHeader.Add(1)
			}
			c.err = ErrInvalidHeader
			_ = c.Close()
			return
		}
		if source.IsValid() {
			c.remote = net.TCPAddrFromAddrPort(source)
		}
	})
}

func (c *proxiedConn) RemoteAddr() net.Addr {
	c.handshake()
	return c.remote
}

func (c *proxiedConn) Read(b []byte) (int, error) {
	if c.handshake(); c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(b)
}

func (c *proxiedConn) Write(b []byte) (int, error) {
	if c.handshake(); c.err != nil {
		return 0, c.err
	}
	return c.Conn.Write(b)
}

// readHeader reads exactly one header and nothing after it. It returns the
// source address of a PROXY command and the zero AddrPort for LOCAL.
func readHeader(r io.Reader) (netip.AddrPort, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if !bytes.Equal(fixed[:12], signature) {
		return netip.AddrPort{}, ErrInvalidHeader
	}
	command, family := fixed[12], fixed[13]
	length := int(binary.BigEndian.Uint16(fixed[14:]))
	if (command != cmdLocal && command != cmdProxy) || length > maxLength {
		return netip.AddrPort{}, ErrInvalidHeader
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return netip.AddrPort{}, err
	}
	if command == cmdLocal {
		// The balancer's own connection: the specification says to ignore
		// the address block and use the real endpoints.
		return netip.AddrPort{}, nil
	}

	var source netip.Addr
	var port []byte
	switch {
	case family == tcpOverV4 && length >= 12:
		source, port = netip.AddrFrom4([4]byte(body[0:4])), body[8:10]
	case family == tcpOverV6 && length >= 36:
		source, port = netip.AddrFrom16([16]byte(body[0:16])), body[32:34]
	default:
		return netip.AddrPort{}, ErrInvalidHeader
	}
	if source.Unmap().IsUnspecified() {
		return netip.AddrPort{}, ErrInvalidHeader
	}
	return netip.AddrPortFrom(source, binary.BigEndian.Uint16(port)), nil
}
