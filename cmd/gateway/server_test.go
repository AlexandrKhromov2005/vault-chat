package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewServerConfig(t *testing.T) {
	server := newServer(":8080", http.NotFoundHandler(), 10*time.Second, slog.New(slog.DiscardHandler))

	require.Equal(t, ":8080", server.Addr)
	require.Equal(t, maxHeaderBytes, server.MaxHeaderBytes)
	require.Equal(t, 8<<10, server.MaxHeaderBytes)
	require.Equal(t, 5*time.Second, server.ReadHeaderTimeout)
	require.Equal(t, 15*time.Second, server.ReadTimeout)
	require.Equal(t, 15*time.Second, server.WriteTimeout)
	require.Equal(t, 60*time.Second, server.IdleTimeout)
	require.NotNil(t, server.ErrorLog)
	require.NotNil(t, server.HTTP2)
	require.Equal(t, int64(32), int64(server.HTTP2.MaxConcurrentStreams))
	require.Equal(t, int64(256<<10), int64(server.HTTP2.MaxReceiveBufferPerConnection))
}

func TestServerServesNormalHTTP2Request(t *testing.T) {
	var reached atomic.Int32
	var requestProto atomic.Value
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		requestProto.Store(r.Proto)
		w.WriteHeader(http.StatusNoContent)
	})

	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.Config = newServer("", handler, time.Second, slog.New(slog.DiscardHandler))
	server.StartTLS()
	t.Cleanup(server.Close)

	resp, err := server.Client().Get(server.URL + "/health")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.Equal(t, 2, resp.ProtoMajor)
	require.Equal(t, int32(1), reached.Load())
	require.Equal(t, "HTTP/2.0", requestProto.Load())
}
