package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Every stream of an HTTP/2 connection is a request in flight with its own
// goroutine and buffers. HAProxy admits 250 connections, so the Go default
// of 250 streams each lets a few addresses put 62 500 requests at once on a
// Gateway replica of 256 MiB (docs/ddos.md). One connection may hold 32.
func TestOneConnectionHoldsAtMost32Requests(t *testing.T) {
	var running, most atomic.Int64
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now := running.Add(1)
		defer running.Add(-1)
		for {
			seen := most.Load()
			if now <= seen || most.CompareAndSwap(seen, now) {
				break
			}
		}
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewUnstartedServer(handler)
	server.Config = newServer("", handler, 10*time.Second, slog.New(slog.DiscardHandler))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer close(release)

	conn, err := tls.Dial("tcp", server.Listener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // a test server
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.Equal(t, "h2", conn.ConnectionState().NegotiatedProtocol)

	_, err = conn.Write([]byte(http2.ClientPreface))
	require.NoError(t, err)
	framer := http2.NewFramer(conn, conn)
	require.NoError(t, framer.WriteSettings())
	var advertised uint32
	for advertised == 0 {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		if settings, ok := frame.(*http2.SettingsFrame); ok && !settings.IsAck() {
			advertised, _ = settings.Value(http2.SettingMaxConcurrentStreams)
			require.NotZero(t, advertised, "the server must advertise its stream limit")
			require.NoError(t, framer.WriteSettingsAck())
		}
	}
	go func() { _, _ = io.Copy(io.Discard, conn) }()

	// A client that ignores the advertised limit.
	const sent = 100
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for i := range sent {
		block.Reset()
		for _, field := range []hpack.HeaderField{
			{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "gateway"}, {Name: ":path", Value: "/"},
		} {
			require.NoError(t, encoder.WriteField(field))
		}
		require.NoError(t, framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: uint32(2*i + 1), BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true,
		}))
	}
	require.Eventually(t, func() bool { return running.Load() > 0 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	t.Logf("advertised %d streams; %d of %d requests ran at once", advertised, most.Load(), sent)
	require.LessOrEqual(t, advertised, uint32(32))
	require.LessOrEqual(t, most.Load(), int64(32), "one connection ran more requests at once than its limit")
}

// A request waiting for its handler, such as for the WAF inspection slot,
// keeps the body its client sent unread in the HTTP/2 receive buffer. With
// the Go default of 1 MiB a connection, the 250 connections HAProxy admits
// could hold 250 MiB of a replica's 256 (docs/ddos.md). One connection may
// hold 256 KiB.
func TestOneConnectionBuffersAtMost256KiBOfUnreadBodies(t *testing.T) {
	release := make(chan struct{})
	var waiting atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		waiting.Add(1)
		<-release // never reads the body
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewUnstartedServer(handler)
	server.Config = newServer("", handler, 10*time.Second, slog.New(slog.DiscardHandler))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer close(release)

	conn, err := tls.Dial("tcp", server.Listener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // a test server
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte(http2.ClientPreface))
	require.NoError(t, err)
	framer := http2.NewFramer(conn, conn)
	require.NoError(t, framer.WriteSettings())

	// The send windows the server grants, as a client that keeps to them
	// counts them: the connection's and each stream's.
	const streams = 8
	var mu sync.Mutex
	connection, initial, windows := int64(65535), int64(65535), map[uint32]int64{}
	frames := make(chan error, 1)
	go func() {
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				frames <- err
				return
			}
			mu.Lock()
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					if value, ok := f.Value(http2.SettingInitialWindowSize); ok {
						for id := range windows {
							windows[id] += int64(value) - initial
						}
						initial = int64(value)
					}
				}
			case *http2.WindowUpdateFrame:
				if f.StreamID == 0 {
					connection += int64(f.Increment)
				} else {
					windows[f.StreamID] += int64(f.Increment)
				}
			}
			mu.Unlock()
		}
	}()
	// Lets the server's SETTINGS and first WINDOW_UPDATE arrive.
	time.Sleep(100 * time.Millisecond)
	require.NoError(t, framer.WriteSettingsAck())

	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for i := range streams {
		block.Reset()
		for _, field := range []hpack.HeaderField{
			{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "gateway"}, {Name: ":path", Value: "/api/v1/rooms"},
		} {
			require.NoError(t, encoder.WriteField(field))
		}
		id := uint32(2*i + 1)
		mu.Lock()
		windows[id] += initial
		mu.Unlock()
		require.NoError(t, framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: id, BlockFragment: block.Bytes(), EndHeaders: true,
		}))
	}
	require.Eventually(t, func() bool { return waiting.Load() == streams }, 5*time.Second, 10*time.Millisecond)

	// Sends as much body as the windows allow until the server grants no
	// more for 300 ms.
	chunk := make([]byte, 16<<10)
	var sent int64
	for idle := time.Now(); time.Since(idle) < 300*time.Millisecond; {
		mu.Lock()
		var id uint32
		size := int64(0)
		for candidate, window := range windows {
			if n := min(window, connection, int64(len(chunk))); n > size {
				id, size = candidate, n
			}
		}
		if size > 0 {
			windows[id] -= size
			connection -= size
		}
		mu.Unlock()
		if size == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		require.NoError(t, framer.WriteData(id, false, chunk[:size]))
		sent += size
		idle = time.Now()
	}
	select {
	case err := <-frames:
		require.NoError(t, err, "the server ended the connection")
	default:
	}
	t.Logf("%d waiting requests on one connection: the server took %d KiB of their bodies", streams, sent>>10)
	require.LessOrEqual(t, sent, int64(256<<10), "one connection buffered more unread body than its budget")
}
