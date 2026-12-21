package waf_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
)

// The scenarios of the second review of #239: requests that each stay
// within the budget of their source must not take the firewall from other
// sources, and one source must not exceed its budget by firing it at once.

// shapedCookie is the "about 1 400 cookies in one header" shape of
// docs/gateway/waf.md: it passes every rule and costs several milliseconds.
func shapedCookie(size int) string {
	var c strings.Builder
	for i := 0; c.Len() < size; i++ {
		fmt.Fprintf(&c, "c%d=v; ", i)
	}
	return c.String()
}

type tally struct {
	mu    sync.Mutex
	codes map[int]int
	lat   []time.Duration
}

func newTally() *tally { return &tally{codes: map[int]int{}} }

func (t *tally) add(code int, d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.codes[code]++
	t.lat = append(t.lat, d)
}

func (t *tally) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lat := slices.Clone(t.lat)
	slices.Sort(lat)
	if len(lat) == 0 {
		return fmt.Sprint(t.codes)
	}
	return fmt.Sprintf("%v p50=%v p95=%v max=%v", t.codes, lat[len(lat)/2].Round(time.Millisecond),
		lat[len(lat)*95/100].Round(time.Millisecond), lat[len(lat)-1].Round(time.Millisecond))
}

func (t *tally) p95() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	lat := slices.Clone(t.lat)
	slices.Sort(lat)
	if len(lat) == 0 {
		return 0
	}
	return lat[len(lat)*95/100]
}

func (t *tally) passed() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	total := 0
	for _, n := range t.codes {
		total += n
	}
	if total == 0 {
		return 0
	}
	return float64(t.codes[http.StatusNoContent]) / float64(total)
}

// clientFrom connects from a loopback address of its own, so that the
// firewall sees a separate source. Linux routes all of 127.0.0.0/8.
func clientFrom(ip string, conns int) *http.Client {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 5 * time.Second}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: dialer.DialContext, MaxIdleConns: conns, MaxIdleConnsPerHost: conns,
		MaxConnsPerHost: conns, DisableCompression: true,
	}}
}

func requireLoopbackSources(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("needs the loopback addresses 127.0.0.2 and up, which Linux routes")
	}
}

// With one slot, the VPS of docs/deployment.md, a few sources whose
// requests each stay within their own budget kept the one queue of slots
// full, and the usual requests of an unrelated user waited up to the 1 s
// limit and got 503.
func TestFewSourcesDoNotStarveAnotherUser(t *testing.T) {
	requireLoopbackSources(t)
	// Smaller than the costliest shape, so that a turn of each source stays
	// short under the race detector too. The queue fills either way: the
	// budgets are of inspection time.
	cookie := shapedCookie(3 << 10)
	for _, sources := range []int{0, 8} {
		t.Run(fmt.Sprintf("%d sources", sources), func(t *testing.T) {
			// waf.New with GOMAXPROCS 2.
			firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), 1, time.Second,
				100*time.Millisecond, 500*time.Millisecond)
			require.NoError(t, err)
			server := httptest.NewUnstartedServer(passing(firewall))
			server.Config.MaxHeaderBytes = 8 << 10 // cmd/gateway
			server.Start()
			defer server.Close()

			ctx, cancel := context.WithCancel(context.Background())
			attack := newTally()
			var wg sync.WaitGroup
			const conns = 100 // of one source
			for s := range sources {
				client := clientFrom(fmt.Sprintf("127.0.0.%d", 2+s), conns)
				for range conns {
					wg.Go(func() {
						for ctx.Err() == nil {
							req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/rooms", nil)
							req.Header.Set("User-Agent", "okhttp/4.12.0")
							req.Header.Set("Cookie", cookie)
							resp, err := client.Do(req)
							if err != nil {
								time.Sleep(10 * time.Millisecond)
								continue
							}
							_, _ = io.Copy(io.Discard, resp.Body)
							_ = resp.Body.Close()
							attack.add(resp.StatusCode, 0)
							if resp.StatusCode == http.StatusTooManyRequests {
								// Back off roughly as Retry-After says.
								select {
								case <-ctx.Done():
								case <-time.After(100 * time.Millisecond):
								}
							}
						}
					})
				}
			}
			time.Sleep(500 * time.Millisecond)

			user := newTally()
			client := clientFrom("127.0.0.250", 1)
			for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
				req, _ := http.NewRequest(http.MethodGet, server.URL+"/api/v1/rooms?limit=50", nil)
				req.Header.Set("User-Agent", "okhttp/4.12.0")
				req.Header.Set("Authorization", strings.TrimSuffix(strings.TrimPrefix(bearer, "Authorization: "), "\r\n"))
				start := time.Now()
				resp, err := client.Do(req)
				require.NoError(t, err)
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				user.add(resp.StatusCode, time.Since(start))
				time.Sleep(50 * time.Millisecond)
			}
			cancel()
			wg.Wait()
			t.Logf("%d sources: user %v; sources %v", sources, user, attack)
			require.GreaterOrEqual(t, user.passed(), 0.95, "an unrelated user's usual requests must pass: %v", user)
			// A turn of each source with a shaped request waiting costs the
			// user one inspection each, not the whole wait.
			require.Less(t, user.p95(), 500*time.Millisecond, "an unrelated user must not wait behind other sources: %v", user)
		})
	}
}

// Allow takes one token per request and the real cost is charged after the
// inspection, so a source that fires its whole burst at once has all of its
// waiting requests inspected before the first charge: several seconds of
// inspection where docs/gateway/waf.md promises 500 ms of burst and 100 ms a
// second. The budgets here are a fifth of those, so that the line of one
// source, not only an unbounded queue, costs more than the burst.
func TestOneSourceStaysWithinItsBudgetWhenItFiresAtOnce(t *testing.T) {
	const slots = 4 // GOMAXPROCS 8
	// Refilled each second, and saved up.
	const refill, burst = 20 * time.Millisecond, 100 * time.Millisecond
	firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), slots, time.Second, refill, burst)
	require.NoError(t, err)
	handler := passing(firewall)
	cookie := shapedCookie(10 << 10)
	send := func(source string) int {
		r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10/api/v1/rooms", nil)
		r.RemoteAddr = source
		r.Header.Set("User-Agent", "okhttp/4.12.0")
		r.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Code
	}
	// The cost of one inspection, each from a fresh source.
	var cost time.Duration
	for i := range 20 {
		start := time.Now()
		require.Equal(t, http.StatusNoContent, send(fmt.Sprintf("192.0.2.%d:1", i+1)))
		cost += time.Since(start)
	}
	cost /= 20

	const window = 3 * time.Second
	var passed, unavailable, limited atomic.Int64
	start := time.Now()
	var wg sync.WaitGroup
	for range 500 {
		wg.Go(func() {
			for time.Since(start) < window {
				switch send("198.51.100.66:40000") {
				case http.StatusNoContent:
					passed.Add(1)
				case http.StatusServiceUnavailable:
					unavailable.Add(1)
				case http.StatusTooManyRequests:
					limited.Add(1)
					time.Sleep(20 * time.Millisecond)
				}
			}
		})
	}
	wg.Wait()
	inspected := time.Duration(passed.Load()) * cost
	// The burst, the refill over the window, and the inspections that the
	// slots had already started when the budget ran out.
	budget := burst + refill*window/time.Second + slots*cost
	t.Logf("cost %v; one source in %v: %d inspected, about %v; 503=%d 429=%d; budget %v",
		cost.Round(10*time.Microsecond), window, passed.Load(), inspected.Round(time.Millisecond),
		unavailable.Load(), limited.Load(), budget.Round(time.Millisecond))
	require.LessOrEqual(t, inspected, budget*12/10, "one source spent more inspection time than its budget")
}

func residentBytes() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}

// A request waiting for an inspection slot keeps its stream, headers and
// goroutine for up to the 1 s wait. Nothing bounded the waiting requests
// of all sources together, and HTTP/2 lets a source queue hundreds of them
// for a few bytes each: 10 sources held about 55 MiB, while docs/ddos.md
// says requests over a limit are refused, not queued.
func TestWaitingRequestsAreBounded(t *testing.T) {
	requireLoopbackSources(t)
	firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), 1, time.Second,
		100*time.Millisecond, 500*time.Millisecond)
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(passing(firewall))
	server.EnableHTTP2 = true
	server.Config.MaxHeaderBytes = 8 << 10
	server.StartTLS()
	defer server.Close()
	// Every slot taken, as by a stream of shaped requests.
	release := firewall.HoldSlots()
	defer release()

	cookie := strings.Repeat("c=v; ", 780) // about 3.9 KiB, indexed by HPACK
	const sources, connsPerSource, streams = 10, 2, 250
	const requests = sources * connsPerSource * streams
	before, goroutines := residentBytes(), runtime.NumGoroutine()
	var conns []*tls.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for s := range sources {
		for range connsPerSource {
			dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("127.0.0.%d", 2+s))}}
			conn, err := tls.DialWithDialer(dialer, "tcp", server.Listener.Addr().String(),
				&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) //nolint:gosec // a test server
			require.NoError(t, err)
			conns = append(conns, conn)
			// Read the responses, or a full connection window would stall the
			// refused streams.
			go func() { _, _ = io.Copy(io.Discard, conn) }()
			_, err = conn.Write([]byte(http2.ClientPreface))
			require.NoError(t, err)
			framer := http2.NewFramer(conn, nil)
			require.NoError(t, framer.WriteSettings())
			var block bytes.Buffer
			encoder := hpack.NewEncoder(&block)
			for i := range streams {
				block.Reset()
				for _, f := range []hpack.HeaderField{
					{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
					{Name: ":authority", Value: "203.0.113.10"}, {Name: ":path", Value: "/api/v1/rooms"},
					{Name: "cookie", Value: cookie},
				} {
					require.NoError(t, encoder.WriteField(f))
				}
				require.NoError(t, framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID: uint32(2*i + 1), BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true,
				}))
			}
		}
	}
	time.Sleep(300 * time.Millisecond) // well within the 1 s wait
	grown := int64(residentBytes()) - int64(before)
	waiting := runtime.NumGoroutine() - goroutines
	t.Logf("%d requests from %d sources: %d more goroutines, memory grew by %.1f MiB",
		requests, sources, waiting, float64(grown)/(1<<20))
	require.Less(t, waiting, requests/4, "most of the requests must be refused, not kept waiting")
	require.Less(t, grown, int64(20<<20), "the waiting requests must stay within their memory budget")
}
