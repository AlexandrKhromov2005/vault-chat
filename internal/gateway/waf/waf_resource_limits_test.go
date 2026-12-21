package waf_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
)

// One source may have 32 requests admitted at once. The 33rd is refused
// immediately, before waiting or inspection, and a cancellation frees a place.
func TestReview_PerSourceAdmissionCapOverHTTP2(t *testing.T) {
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Second, time.Minute, 128)
	require.NoError(t, err)

	const limit = 32
	waitStarted := make(chan string, limit+2)
	finished := make(chan string, limit+4)
	handled := make(chan string, limit+2)
	var stats reviewWaitStats
	var seenMu sync.Mutex
	seenSources := map[string]bool{}
	seenProtos := map[int]bool{}
	firewall.SetTestHooks(waf.TestHooks{
		WaitStarted: func(r *http.Request) {
			stats.enter()
			seenMu.Lock()
			seenSources[r.RemoteAddr] = true
			seenProtos[r.ProtoMajor] = true
			seenMu.Unlock()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(*http.Request) { stats.leave() },
	})

	middleware := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled <- reviewID(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Test-ID")
		r = reviewWithID(r, id)
		middleware.ServeHTTP(w, r)
		finished <- id
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()

	request := func(ctx context.Context, id string) *http.Request {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/rooms", nil)
		require.NoError(t, err)
		req.Header.Set("User-Agent", "okhttp/4.12.0")
		req.Header.Set("X-Test-ID", id)
		return req
	}

	type result struct {
		id, body   string
		status     int
		proto      int
		retryAfter string
		err        error
	}
	results := make(chan result, limit+2)
	do := func(req *http.Request, id string) {
		resp, err := client.Do(req)
		res := result{id: id, err: err}
		if err == nil {
			res.status, res.proto = resp.StatusCode, resp.ProtoMajor
			res.retryAfter = resp.Header.Get("Retry-After")
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			res.body = string(body)
		}
		results <- res
	}

	releaseHeld := firewall.HoldSlots()
	held := true
	defer func() {
		if held {
			releaseHeld()
		}
	}()
	var cancels []context.CancelFunc
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
	}()

	for i := range limit {
		id := fmt.Sprintf("held-%02d", i)
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		req := request(ctx, id)
		go do(req, id)
	}
	started := make(map[string]bool, limit)
	for range limit {
		select {
		case id := <-waitStarted:
			require.False(t, started[id], "duplicate wait start for %s", id)
			started[id] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d/%d requests entered wait", len(started), limit)
		}
	}
	require.Len(t, started, limit)
	seenMu.Lock()
	require.Equal(t, map[int]bool{2: true}, seenProtos)
	require.Len(t, seenSources, 1, "concurrent streams must share one TLS connection")
	seenMu.Unlock()

	extraCtx, extraCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer extraCancel()
	extra := result{id: "excess"}
	resp, err := client.Do(request(extraCtx, extra.id))
	require.NoError(t, err)
	extra.status, extra.proto = resp.StatusCode, resp.ProtoMajor
	extra.retryAfter = resp.Header.Get("Retry-After")
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	extra.body = string(body)
	require.Equal(t, 2, extra.proto)
	require.Equal(t, http.StatusTooManyRequests, extra.status)
	require.Equal(t, "1", extra.retryAfter)
	require.Contains(t, extra.body, `"rate_limited"`)
	select {
	case id := <-waitStarted:
		t.Fatalf("excess request %s entered wait", id)
	default:
	}

	const canceledID = "held-00"
	cancels[0]()
waitCanceled:
	for {
		select {
		case id := <-finished:
			if id == canceledID {
				break waitCanceled
			}
			require.Equal(t, "excess", id)
		case <-time.After(5 * time.Second):
			t.Fatal("canceled request did not finish")
		}
	}
	const replacementID = "replacement"
	go do(request(context.Background(), replacementID), replacementID)
	select {
	case id := <-waitStarted:
		require.Equal(t, replacementID, id)
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not enter after cancellation")
	}

	releaseHeld()
	held = false
	for done := 0; done < limit+1; {
		select {
		case res := <-results:
			done++
			if res.id == canceledID {
				if res.err == nil {
					require.Equal(t, http.StatusServiceUnavailable, res.status)
				}
				continue
			}
			require.NoError(t, res.err, res.id)
			require.Equal(t, 2, res.proto, res.id)
			require.Equal(t, http.StatusNoContent, res.status, res.id)
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d/%d results collected", done, limit+1)
		}
	}
	require.Len(t, handled, limit)
	for len(handled) > 0 {
		id := <-handled
		require.NotEqual(t, canceledID, id)
		require.NotEqual(t, "excess", id)
	}
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())

	finalResp, err := client.Do(request(context.Background(), "final"))
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, finalResp.Body)
	_ = finalResp.Body.Close()
	require.Equal(t, 2, finalResp.ProtoMajor)
	require.Equal(t, http.StatusNoContent, finalResp.StatusCode)
	require.Equal(t, "final", <-handled)
	require.Zero(t, stats.active.Load())
}

// Two common places per source keep the shared queue fair; further requests
// wait in the source lane in order and are promoted as places free. The global
// waiter cap refuses excess immediately and admits a replacement once one leaves.
func TestReview_LaneCancellationPromotesInOrderAndRespectsCap(t *testing.T) {
	const waiterCap = 6
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Second, time.Minute, waiterCap)
	require.NoError(t, err)

	waitStarted := make(chan string, 16)
	inspected := make(chan string, 16)
	var stats reviewWaitStats
	firewall.SetTestHooks(waf.TestHooks{
		WaitStarted: func(r *http.Request) {
			stats.enter()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(*http.Request) { stats.leave() },
		InspectStarted: func(r *http.Request) {
			inspected <- reviewID(r)
		},
	})
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	releaseHeld := firewall.HoldSlots()
	held := true
	defer func() {
		if held {
			releaseHeld()
		}
	}()
	type pending struct {
		cancel context.CancelFunc
		ch     <-chan reviewResponse
	}
	byID := make(map[string]pending)
	var cancels []context.CancelFunc
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
	}()
	const source = "198.51.100.7:40000"
	launch := func(id, src string) {
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		ch := reviewLaunch(ctx, handler, id, src)
		require.Equal(t, id, reviewWaitEvent(t, waitStarted, "wait start "+id))
		byID[id] = pending{cancel: cancel, ch: ch}
	}
	for _, id := range []string{"common-0", "common-1", "lane-0", "lane-1", "lane-2", "lane-3"} {
		launch(id, source)
	}
	require.Equal(t, int64(waiterCap), stats.active.Load())

	excess := reviewServe(handler, reviewRequest("excess", "198.51.100.8:40000", "/api/v1/rooms"))
	require.Equal(t, http.StatusServiceUnavailable, excess.code)
	require.Equal(t, "1", excess.retryAfter)
	require.Contains(t, excess.body, `"unavailable"`)

	cancelWaiter := func(id string) {
		t.Helper()
		p := byID[id]
		p.cancel()
		res := reviewReceive(t, p.ch, "canceled "+id)
		require.Equal(t, http.StatusServiceUnavailable, res.code, id)
		require.Equal(t, "1", res.retryAfter, id)
		require.Contains(t, res.body, `"unavailable"`, id)
	}

	cancelWaiter("lane-0")
	launch("replacement", "198.51.100.9:40000")
	require.Equal(t, int64(waiterCap), stats.active.Load())
	cancelWaiter("lane-2")
	cancelWaiter("common-0")
	require.Equal(t, int64(waiterCap-2), stats.active.Load())

	releaseHeld()
	held = false
	wantOrder := []string{"common-1", "replacement", "lane-1", "lane-3"}
	for _, id := range wantOrder {
		require.Equal(t, id, reviewWaitEvent(t, inspected, "inspection of "+id))
	}
	for _, id := range wantOrder {
		res := reviewReceive(t, byID[id].ch, "response of "+id)
		require.Equal(t, http.StatusNoContent, res.code, id)
	}
	select {
	case id := <-inspected:
		t.Fatalf("unexpected extra inspection %q", id)
	default:
	}

	final := reviewServe(handler, reviewRequest("final", "198.51.100.200:40000", "/api/v1/rooms"))
	require.Equal(t, http.StatusNoContent, final.code)
	require.Equal(t, "final", reviewWaitEvent(t, inspected, "final inspection"))
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
	require.Equal(t, int64(7), stats.started.Load())
}

// A granted waiter no longer waits and must not count toward queueWaiters:
// with one slot and one queue place, a second request must queue behind the
// granted one rather than get an immediate 503.
func TestReview_GrantedWaiterFreesQueueWaiterCap(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)

	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Second, time.Minute, 1)
	require.NoError(t, err)

	waitStarted := make(chan string, 2)
	releaseInspection := make(chan struct{})
	var releaseInspectionOnce sync.Once
	unblockA := func() { releaseInspectionOnce.Do(func() { close(releaseInspection) }) }
	defer unblockA()
	firewall.SetTestHooks(waf.TestHooks{
		WaitStarted: func(r *http.Request) { waitStarted <- reviewID(r) },
		InspectStarted: func(r *http.Request) {
			if reviewID(r) == "A" {
				<-releaseInspection
			}
		},
	})
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	releaseHeld := firewall.HoldSlot()
	held := true
	defer func() {
		if held {
			releaseHeld()
		}
	}()

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	aCh := reviewLaunch(ctxA, handler, "A", "198.51.100.10:40000")
	require.Equal(t, "A", reviewWaitEvent(t, waitStarted, "wait start A"))

	releaseHeld()
	held = false

	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	bCh := reviewLaunch(ctxB, handler, "B", "198.51.100.11:40000")
	select {
	case id := <-waitStarted:
		require.Equal(t, "B", id)
	case res := <-bCh:
		t.Fatalf("B got %d instead of entering the wait queue: %s", res.code, res.body)
	case <-time.After(5 * time.Second):
		t.Fatal("B did not enter the wait queue")
	}

	cancelB()
	resB := reviewReceive(t, bCh, "response of canceled B")
	require.Equal(t, http.StatusServiceUnavailable, resB.code)

	unblockA()
	resA := reviewReceive(t, aCh, "response of A")
	require.Equal(t, http.StatusNoContent, resA.code)
}

type reviewCancelKey struct{}

// Real timers and contexts race grants, cancellations and timeouts. The test
// only checks cleanup invariants, not timings.
func TestReview_RealTimersGrantCancelTimeoutRaces(t *testing.T) {
	firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Millisecond, time.Hour, time.Hour)
	require.NoError(t, err)

	started := make(chan context.CancelFunc, 32)
	var stats reviewWaitStats
	firewall.SetTestHooks(waf.TestHooks{
		WaitStarted: func(r *http.Request) {
			stats.enter()
			cancel, _ := r.Context().Value(reviewCancelKey{}).(context.CancelFunc)
			started <- cancel
		},
		WaitFinished: func(*http.Request) { stats.leave() },
	})
	handler := passing(firewall)
	const (
		rounds   = 15
		perRound = 12
	)
	expensive := "/api/v1/users?q=" + strings.Repeat("%41", 3500)
	for round := range rounds {
		release := firewall.HoldSlot()
		var wg sync.WaitGroup
		for i := range perRound {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ctx = context.WithValue(ctx, reviewCancelKey{}, cancel)
				id := fmt.Sprintf("r%d-%d", round, i)
				r := reviewRequestContext(ctx, id, "198.51.100.7:40000", expensive)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r)
				if rec.Code != http.StatusNoContent && rec.Code != http.StatusServiceUnavailable {
					t.Errorf("%s: unexpected status %d", id, rec.Code)
				}
			}(i)
		}
		cancels := make([]context.CancelFunc, 0, perRound)
		for range perRound {
			select {
			case cancel := <-started:
				cancels = append(cancels, cancel)
			case <-time.After(5 * time.Second):
				t.Fatal("requests did not enter wait")
			}
		}
		var timers []*time.Timer
		for i, cancel := range cancels {
			if i%2 == 0 {
				timers = append(timers, time.AfterFunc(time.Duration(i/2)*time.Millisecond, cancel))
			}
		}
		timers = append(timers, time.AfterFunc(2*time.Millisecond, release))
		wg.Wait()
		for _, timer := range timers {
			timer.Stop()
		}
		require.Zero(t, stats.active.Load())
		require.Equal(t, stats.started.Load(), stats.finished.Load())
	}

	final := serve(handler, "198.51.100.200:40000", "/api/v1/rooms")
	require.Equal(t, http.StatusNoContent, final.Code)
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
}
