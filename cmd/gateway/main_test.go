package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Request headers are bounded by the server before the WAF and handlers
// inspect them. Real clients send small headers; oversized ones get 431
// without reaching the handler.
func TestServerRefusesHeadersTheWAFWouldPayFor(t *testing.T) {
	var reached atomic.Int32
	server := newServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), time.Second, slog.New(slog.DiscardHandler))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	send := func(headerBytes int) int {
		conn, err := net.Dial("tcp4", listener.Addr().String())
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		var filler strings.Builder
		for i := 0; filler.Len() < headerBytes; i++ {
			fmt.Fprintf(&filler, "X-Filler-%d: %s\r\n", i, strings.Repeat("a", 1000))
		}
		_, err = io.WriteString(conn, "GET /api/v1/rooms HTTP/1.1\r\nHost: 203.0.113.10\r\n"+filler.String()+"\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Real clients send one or two KiB: a JWT is under one.
	require.Equal(t, http.StatusNoContent, send(6<<10))
	require.Equal(t, int32(1), reached.Load())

	for _, size := range []int{64 << 10, 512 << 10} {
		require.Equal(t, http.StatusRequestHeaderFieldsTooLarge, send(size), size)
	}
	require.Equal(t, int32(1), reached.Load(), "an oversized request reached the handler")
}

func TestGateway_InvalidIPACLStopsStartup(t *testing.T) {
	t.Setenv("GATEWAY_IP_ACL_DEFAULT", "allow")
	t.Setenv("GATEWAY_IP_ACL_ALLOW", "not-an-address")
	t.Setenv("GATEWAY_IP_ACL_DENY", "")
	err := run()
	require.ErrorContains(t, err, "configure IP ACL")
	require.NotContains(t, err.Error(), "not-an-address")
}
