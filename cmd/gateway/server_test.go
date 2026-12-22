package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// HAProxy admits 250 connections to a Gateway replica of 256 MiB. The Go
// defaults of 250 requests and 1 MiB of unread bodies per HTTP/2 connection
// add up to more than the replica can hold (docs/ddos.md).
func TestServerBoundsHTTP2Connections(t *testing.T) {
	server := newServer("", http.NotFoundHandler(), 10*time.Second, slog.New(slog.DiscardHandler))
	require.NotNil(t, server.HTTP2, "the server runs with the Go defaults")
	require.Equal(t, 32, server.HTTP2.MaxConcurrentStreams)
	require.Equal(t, 256<<10, server.HTTP2.MaxReceiveBufferPerConnection)
}

// startHTTP2 serves handler over TLS with the server Gateway builds.
func startHTTP2(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config = newServer("", handler, 10*time.Second, slog.New(slog.DiscardHandler))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// A client with more requests than one connection may carry, such as a
// browser loading a page, gets all of them answered, at most 32 at once on
// each connection.
func TestHTTP2ClientKeepsWithin32RequestsPerConnection(t *testing.T) {
	const requests = 100
	var mu sync.Mutex
	running, most, total := map[string]int{}, 0, 0
	release := make(chan struct{})
	server := startHTTP2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mu.Lock()
		running[r.RemoteAddr]++
		total++
		most = max(most, running[r.RemoteAddr])
		mu.Unlock()
		<-release
		mu.Lock()
		running[r.RemoteAddr]--
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	t.Cleanup(finish) // before server.Close, which waits for the handlers

	get := func(path string) (int, int, error) {
		resp, err := server.Client().Get(server.URL + path)
		if err != nil {
			return 0, 0, err
		}
		return resp.StatusCode, resp.ProtoMajor, resp.Body.Close()
	}
	// The first answer tells the client the limits of the server.
	status, proto, err := get("/first")
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, status)
	require.Equal(t, 2, proto)

	var answered atomic.Int64
	var clients sync.WaitGroup
	for range requests {
		clients.Go(func() {
			if status, _, err := get("/"); err == nil && status == http.StatusNoContent {
				answered.Add(1)
			}
		})
	}
	seen := func() int { mu.Lock(); defer mu.Unlock(); return total }
	require.Eventually(t, func() bool { return seen() >= 32 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	finish()
	clients.Wait()

	mu.Lock()
	defer mu.Unlock()
	t.Logf("%d of %d requests answered, at most %d at once on one connection", answered.Load(), requests, most)
	require.EqualValues(t, requests, answered.Load())
	require.LessOrEqual(t, most, 32)
}

// upload is a request body of size bytes that counts what the client took.
type upload struct {
	size  int64
	taken atomic.Int64
}

func (u *upload) Read(p []byte) (int, error) {
	left := u.size - u.taken.Load()
	if left == 0 {
		return 0, io.EOF
	}
	n := min(int64(len(p)), 4<<10, left) // small pieces, so that taken is close to sent
	clear(p[:n])
	u.taken.Add(n)
	return int(n), nil
}

// While a request waits, such as for the WAF, its client can send only
// 256 KiB of the body; once the handler reads, the upload completes.
func TestHTTP2UploadWaitsAt256KiBUntilRead(t *testing.T) {
	const size = 4 << 20
	release := make(chan struct{})
	var read atomic.Int64
	server := startHTTP2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		n, _ := io.Copy(io.Discard, r.Body)
		read.Store(n)
		w.WriteHeader(http.StatusNoContent)
	}))
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	t.Cleanup(finish)

	body := &upload{size: size}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, body)
	require.NoError(t, err)
	req.ContentLength = size
	type result struct {
		status, proto int
		err           error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := server.Client().Do(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		done <- result{resp.StatusCode, resp.ProtoMajor, resp.Body.Close()}
	}()

	// The client has stopped when it takes nothing more for 300 ms.
	var waiting int64
	for idle := time.Now(); time.Since(idle) < 300*time.Millisecond; time.Sleep(10 * time.Millisecond) {
		if now := body.taken.Load(); now != waiting || now == 0 {
			waiting, idle = now, time.Now()
		}
	}
	finish()
	got := <-done
	t.Logf("the client sent %d KiB before the handler read, %d KiB in all", waiting>>10, read.Load()>>10)
	require.NoError(t, got.err)
	require.Equal(t, http.StatusNoContent, got.status)
	require.Equal(t, 2, got.proto)
	require.EqualValues(t, size, read.Load())
	// The client reads one piece ahead of the window.
	require.LessOrEqual(t, waiting, int64(256<<10+4<<10))
}
