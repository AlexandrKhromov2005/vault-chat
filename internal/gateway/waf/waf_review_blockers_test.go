package waf_test

// Behavioral red regressions for the blockers N1, N2 and N4 of the latest
// review of PR #239. They use test-only, nil-default instrumentation to make
// slot-queue and inspection ordering deterministic against the current code.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
)

type reviewIDKey struct{}

func reviewWithID(r *http.Request, id string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), reviewIDKey{}, id))
}

func reviewID(r *http.Request) string {
	id, _ := r.Context().Value(reviewIDKey{}).(string)
	return id
}

func reviewRequestContext(ctx context.Context, id, source, target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10"+target, nil).WithContext(ctx)
	r.RemoteAddr = source
	r.Header.Set("User-Agent", "okhttp/4.12.0")
	return reviewWithID(r, id)
}

func reviewRequest(id, source, target string) *http.Request {
	return reviewRequestContext(context.Background(), id, source, target)
}

type reviewResponse struct {
	id         string
	code       int
	retryAfter string
	body       string
}

func reviewServe(handler http.Handler, r *http.Request) reviewResponse {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	return reviewResponse{
		id:         reviewID(r),
		code:       rec.Code,
		retryAfter: rec.Header().Get("Retry-After"),
		body:       rec.Body.String(),
	}
}

func reviewLaunch(ctx context.Context, handler http.Handler, id, source string) <-chan reviewResponse {
	ch := make(chan reviewResponse, 1)
	r := reviewRequestContext(ctx, id, source, "/api/v1/rooms")
	go func() { ch <- reviewServe(handler, r) }()
	return ch
}

func reviewReceive(t *testing.T, ch <-chan reviewResponse, what string) reviewResponse {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return reviewResponse{}
	}
}

func reviewWaitEvent(t *testing.T, ch <-chan string, what string) string {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return ""
	}
}

type reviewWaitStats struct {
	started   atomic.Int64
	finished  atomic.Int64
	active    atomic.Int64
	maxActive atomic.Int64
}

func (s *reviewWaitStats) enter() {
	s.started.Add(1)
	cur := s.active.Add(1)
	for {
		prev := s.maxActive.Load()
		if cur <= prev || s.maxActive.CompareAndSwap(prev, cur) {
			return
		}
	}
}

func (s *reviewWaitStats) leave() {
	s.finished.Add(1)
	s.active.Add(-1)
}

type reviewClock struct {
	ns atomic.Int64
}

func newReviewClock() *reviewClock {
	c := &reviewClock{}
	c.ns.Store(time.Unix(1_700_000_000, 0).UnixNano())
	return c
}

func (c *reviewClock) now() time.Time { return time.Unix(0, c.ns.Load()) }

func (c *reviewClock) advance(d time.Duration) { c.ns.Add(int64(d)) }

type reviewTimerFactory struct {
	created chan chan time.Time
}

func newReviewTimerFactory() *reviewTimerFactory {
	return &reviewTimerFactory{created: make(chan chan time.Time, 64)}
}

func (f *reviewTimerFactory) newTimer(time.Duration) (<-chan time.Time, func()) {
	ch := make(chan time.Time, 1)
	f.created <- ch
	return ch, func() {}
}

func (f *reviewTimerFactory) next(t *testing.T) chan time.Time {
	t.Helper()
	select {
	case ch := <-f.created:
		return ch
	case <-time.After(5 * time.Second):
		t.Fatal("request did not create a wait timer")
		return nil
	}
}

// N1: one held inspection slot and a burst of canonical aliases of one
// source must not put the whole burst ahead of an unrelated source in the
// common slot queue. Planned per-source occupancy is at most two.
func TestReview_N1_OneSourceCannotFillSlotQueue(t *testing.T) {
	const (
		attackerBurst    = 8
		maxAttackerTurns = 2
	)
	cases := []struct {
		name      string
		attackerA string
		attackerB string
		victim    string
	}{
		{
			name:      "IPv4 mapped alias is the same source",
			attackerA: "198.51.100.7:40000",
			attackerB: "[::ffff:198.51.100.7]:40001",
			victim:    "[2001:db8:1:2::10]:40000",
		},
		{
			name:      "IPv6 /64 aliases are the same source",
			attackerA: "[2001:db8:1:2::1]:40000",
			attackerB: "[2001:db8:1:2::2]:40001",
			victim:    "198.51.100.99:40000",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldProcs := runtime.GOMAXPROCS(1)
			defer runtime.GOMAXPROCS(oldProcs)

			sourceA := middleware.ByClientIP(reviewRequest("a", tc.attackerA, "/api/v1/rooms"))
			sourceB := middleware.ByClientIP(reviewRequest("b", tc.attackerB, "/api/v1/rooms"))
			sourceVictim := middleware.ByClientIP(reviewRequest("v", tc.victim, "/api/v1/rooms"))
			require.Equal(t, sourceA, sourceB, "test aliases must share a canonical source")
			require.NotEqual(t, sourceA, sourceVictim, "victim must be a different source")

			firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
				1, 10*time.Second, time.Second, time.Minute, 64)
			require.NoError(t, err)

			ids := make([]string, 0, attackerBurst+1)
			sources := make([]string, 0, attackerBurst+1)
			for i := range attackerBurst {
				id := fmt.Sprintf("attacker-%d", i)
				ids = append(ids, id)
				if i%2 == 0 {
					sources = append(sources, tc.attackerA)
				} else {
					sources = append(sources, tc.attackerB)
				}
			}
			ids = append(ids, "victim")
			sources = append(sources, tc.victim)

			waitStarted := make(chan string, len(ids))
			waitFinished := make(chan string, len(ids))
			waitGates := make(map[string]chan struct{}, len(ids))
			inspectEntered := make(chan string, len(ids))
			inspectGates := make(map[string]chan struct{}, len(ids))
			for _, id := range ids {
				waitGates[id] = make(chan struct{})
				inspectGates[id] = make(chan struct{})
			}
			var stats reviewWaitStats
			timers := newReviewTimerFactory()
			firewall.SetTestHooks(waf.TestHooks{
				NewTimer: timers.newTimer,
				WaitStarted: func(r *http.Request) {
					stats.enter()
					id := reviewID(r)
					waitStarted <- id
					<-waitGates[id]
				},
				WaitFinished: func(r *http.Request) {
					stats.leave()
					waitFinished <- reviewID(r)
				},
				InspectStarted: func(r *http.Request) {
					id := reviewID(r)
					inspectEntered <- id
					<-inspectGates[id]
				},
			})

			handled := make(chan string, len(ids))
			results := make(chan reviewResponse, len(ids))
			handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handled <- reviewID(r)
				w.WriteHeader(http.StatusNoContent)
			}))

			releaseHeld := firewall.HoldSlots()
			heldReleased := false
			defer func() {
				if !heldReleased {
					releaseHeld()
				}
			}()

			parkWaiter := func(id, source string) {
				t.Helper()
				go func() {
					results <- reviewServe(handler, reviewRequest(id, source, "/api/v1/rooms"))
				}()
				got := reviewWaitEvent(t, waitStarted, "wait start of "+id)
				require.Equal(t, id, got)
				close(waitGates[id])
				// Reaching the wait timer means the request has left the
				// test gate. GOMAXPROCS(1) lets it park in the slot wait
				// before the next request is allowed to queue.
				timers.next(t)
				runtime.Gosched()
			}

			for i, id := range ids {
				parkWaiter(id, sources[i])
			}
			releaseHeld()
			heldReleased = true

			completed := 0
			inspections := 0
			victimBefore := -1
			for completed < len(ids) {
				select {
				case id := <-inspectEntered:
					if id == "victim" && victimBefore == -1 {
						victimBefore = inspections
					}
					inspections++
					close(inspectGates[id])
				case res := <-results:
					require.Equal(t, http.StatusNoContent, res.code, res.id)
					completed++
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out: completed=%d inspections=%d", completed, inspections)
				}
			}
			require.GreaterOrEqual(t, victimBefore, 0, "victim was not inspected")
			require.LessOrEqual(t, victimBefore, maxAttackerTurns,
				"unrelated victim waited behind %d inspections from one source", victimBefore)
			require.Equal(t, len(ids), len(handled), "every inspected request must reach the handler")
			require.Zero(t, stats.active.Load())
			require.Equal(t, stats.started.Load(), stats.finished.Load())
			require.Equal(t, int64(len(ids)), stats.started.Load())
		})
	}
}

// N2: a same-source waiter admitted while another inspection runs must be
// checked again after waiting. When the running inspection creates debt, the
// waiter must get 429 before inspection or the handler.
func TestReview_N2_WaiterIsRecheckedAfterWaiting(t *testing.T) {
	clock := newReviewClock()
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Microsecond, 10*time.Millisecond, 16)
	require.NoError(t, err)
	const source = "198.51.100.7:40000"

	waitStarted := make(chan string, 16)
	waitFinished := make(chan string, 16)
	inspectEntered := make(chan string, 16)
	inspectGate := make(chan struct{})
	var stats reviewWaitStats
	firewall.SetTestHooks(waf.TestHooks{
		Now: clock.now,
		WaitStarted: func(r *http.Request) {
			stats.enter()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(r *http.Request) {
			stats.leave()
			waitFinished <- reviewID(r)
		},
		InspectStarted: func(r *http.Request) {
			id := reviewID(r)
			inspectEntered <- id
			if id == "expensive" {
				<-inspectGate
			}
		},
	})

	handled := make(chan string, 16)
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled <- reviewID(r)
		w.WriteHeader(http.StatusNoContent)
	}))

	expensive := reviewLaunch(context.Background(), handler, "expensive", source)
	require.Equal(t, "expensive", reviewWaitEvent(t, inspectEntered, "expensive inspection start"))

	waiter := reviewLaunch(context.Background(), handler, "waiter", source)
	require.Equal(t, "waiter", reviewWaitEvent(t, waitStarted, "waiter admission"))

	clock.advance(100 * time.Millisecond)
	close(inspectGate)

	aRes := reviewReceive(t, expensive, "expensive response")
	require.Equal(t, http.StatusNoContent, aRes.code)

	bRes := reviewReceive(t, waiter, "waiter response")
	if bRes.code != http.StatusTooManyRequests {
		t.Errorf("waiter got %d, want 429 after the first inspection created debt", bRes.code)
	}
	if bRes.retryAfter == "" {
		t.Errorf("waiter 429 has no Retry-After")
	}
	if !strings.Contains(bRes.body, `"rate_limited"`) {
		t.Errorf("waiter 429 body = %q", bRes.body)
	}

	for len(inspectEntered) > 0 {
		id := <-inspectEntered
		if id != "expensive" {
			t.Errorf("waiter %s entered inspection after waiting", id)
		}
	}
	handledExpensive := false
	for len(handled) > 0 {
		id := <-handled
		if id != "expensive" {
			t.Errorf("waiter %s reached the handler after waiting", id)
		} else {
			handledExpensive = true
		}
	}
	require.True(t, handledExpensive, "the expensive request did not reach the handler")
	require.Equal(t, "waiter", reviewWaitEvent(t, waitFinished, "waiter wait finish"))
	require.Zero(t, stats.active.Load())

	after := reviewServe(handler, reviewRequest("after-reject", "198.51.100.8:40000", "/api/v1/rooms"))
	require.Equal(t, http.StatusNoContent, after.code, "slot must still be usable after post-wait rejection")
	handledAfter := false
	for len(handled) > 0 {
		id := <-handled
		if id != "after-reject" {
			t.Errorf("unexpected handler request %q", id)
		} else {
			handledAfter = true
		}
	}
	require.True(t, handledAfter, "the request after post-wait rejection did not reach the handler")
	require.Zero(t, stats.active.Load())
}

// N2: a burst of same-source requests admitted before the first cost is
// committed must not execute all of them. With no refill, a first inspection
// that exceeds the whole burst leaves no budget for the other admitted
// waiters.
func TestReview_N2_BurstOvershootIsBounded(t *testing.T) {
	clock := newReviewClock()
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Microsecond, 5*time.Millisecond, 32)
	require.NoError(t, err)
	const source = "198.51.100.66:40000"

	waitStarted := make(chan string, 32)
	waitFinished := make(chan string, 32)
	inspectEntered := make(chan string, 16)
	inspectGate := make(chan struct{})
	var stats reviewWaitStats
	firewall.SetTestHooks(waf.TestHooks{
		Now: clock.now,
		WaitStarted: func(r *http.Request) {
			stats.enter()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(r *http.Request) {
			stats.leave()
			waitFinished <- reviewID(r)
		},
		InspectStarted: func(r *http.Request) {
			id := reviewID(r)
			inspectEntered <- id
			if id == "burst-expensive" {
				<-inspectGate
			}
		},
	})

	handled := make(chan string, 16)
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled <- reviewID(r)
		w.WriteHeader(http.StatusNoContent)
	}))

	responses := make(chan reviewResponse, 16)
	launch := func(id string) {
		r := reviewRequest(id, source, "/api/v1/rooms")
		go func() { responses <- reviewServe(handler, r) }()
	}
	launch("burst-expensive")

	require.Equal(t, "burst-expensive", reviewWaitEvent(t, inspectEntered, "expensive burst inspection"))

	const extraCount = 7
	for i := range extraCount {
		launch(fmt.Sprintf("burst-%d", i))
	}

	seen := make(map[string]bool, extraCount)
	all := make(map[string]reviewResponse, extraCount+1)
	for len(seen) < extraCount {
		select {
		case id := <-waitStarted:
			seen[id] = true
		case res := <-responses:
			if res.id == "burst-expensive" {
				t.Fatalf("expensive burst request finished before being released")
			}
			seen[res.id] = true
			all[res.id] = res
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out accounting for burst: %d/%d", len(seen), extraCount)
		}
	}

	clock.advance(100 * time.Millisecond)
	close(inspectGate)

	for len(all) < extraCount+1 {
		select {
		case res := <-responses:
			all[res.id] = res
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out collecting burst responses: %d/%d", len(all), extraCount+1)
		}
	}

	require.Equal(t, http.StatusNoContent, all["burst-expensive"].code)
	for id, res := range all {
		if id == "burst-expensive" {
			continue
		}
		if res.code != http.StatusTooManyRequests {
			t.Errorf("burst request %s got %d, want 429 after budget debt", id, res.code)
		}
	}
	inspections := 1 + len(inspectEntered)
	require.Equal(t, 1, inspections, "one source exceeded its burst with %d inspections", inspections)
	require.Equal(t, 1, len(handled), "burst requests entered the handler after budget debt")
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
}

func reviewReferenceDebtRetry(t *testing.T) string {
	t.Helper()
	clock := newReviewClock()
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Millisecond, 5*time.Millisecond, 16)
	require.NoError(t, err)
	const source = "198.51.100.7:40000"

	inspectEntered := make(chan string, 4)
	inspectGate := make(chan struct{})
	firewall.SetTestHooks(waf.TestHooks{
		Now: clock.now,
		InspectStarted: func(r *http.Request) {
			id := reviewID(r)
			inspectEntered <- id
			if id == "reference-A" {
				<-inspectGate
			}
		},
	})
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	done := reviewLaunch(context.Background(), handler, "reference-A", source)
	require.Equal(t, "reference-A", reviewWaitEvent(t, inspectEntered, "reference inspection start"))
	clock.advance(20 * time.Millisecond)
	close(inspectGate)
	require.Equal(t, http.StatusNoContent, reviewReceive(t, done, "reference response").code)

	probe := reviewServe(handler, reviewRequest("reference-probe", source, "/api/v1/rooms"))
	require.Equal(t, http.StatusTooManyRequests, probe.code)
	require.NotEmpty(t, probe.retryAfter)
	return probe.retryAfter
}

func reviewDebtRetry(t *testing.T, timeout bool) string {
	t.Helper()
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)

	clock := newReviewClock()
	timers := newReviewTimerFactory()
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		2, 10*time.Second, time.Millisecond, 5*time.Millisecond, 16)
	require.NoError(t, err)
	const source = "198.51.100.7:40000"

	waitStarted := make(chan string, 16)
	waitGates := map[string]chan struct{}{
		"debt-D": make(chan struct{}),
		"debt-B": make(chan struct{}),
	}
	inspectEntered := make(chan string, 16)
	inspectGates := map[string]chan struct{}{
		"debt-A": make(chan struct{}),
		"debt-D": make(chan struct{}),
	}
	var stats reviewWaitStats
	firewall.SetTestHooks(waf.TestHooks{
		Now:      clock.now,
		NewTimer: timers.newTimer,
		WaitStarted: func(r *http.Request) {
			stats.enter()
			id := reviewID(r)
			waitStarted <- id
			<-waitGates[id]
		},
		WaitFinished: func(*http.Request) {
			stats.leave()
		},
		InspectStarted: func(r *http.Request) {
			id := reviewID(r)
			inspectEntered <- id
			<-inspectGates[id]
		},
	})
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	releaseHeld := firewall.HoldSlot()
	heldReleased := false
	defer func() {
		if !heldReleased {
			releaseHeld()
		}
	}()

	aCh := reviewLaunch(context.Background(), handler, "debt-A", source)
	require.Equal(t, "debt-A", reviewWaitEvent(t, inspectEntered, "debt A inspection start"))

	dCh := reviewLaunch(context.Background(), handler, "debt-D", "198.51.100.8:40000")
	require.Equal(t, "debt-D", reviewWaitEvent(t, waitStarted, "debt D wait start"))
	close(waitGates["debt-D"])
	timers.next(t)
	runtime.Gosched()

	var cancelB context.CancelFunc
	ctxB := context.Background()
	if !timeout {
		ctxB, cancelB = context.WithCancel(ctxB)
		defer cancelB()
	}
	bCh := reviewLaunch(ctxB, handler, "debt-B", source)
	require.Equal(t, "debt-B", reviewWaitEvent(t, waitStarted, "debt B wait start"))
	close(waitGates["debt-B"])
	bTimer := timers.next(t)
	runtime.Gosched()

	clock.advance(20 * time.Millisecond)
	close(inspectGates["debt-A"])

	aDone := false
	dInspecting := false
	for !aDone || !dInspecting {
		select {
		case res := <-aCh:
			if res.id != "debt-A" || res.code != http.StatusNoContent {
				t.Errorf("debt A response = %+v", res)
			}
			aDone = true
		case id := <-inspectEntered:
			if id != "debt-D" {
				t.Errorf("unexpected inspection %q while waiting for D", id)
			}
			dInspecting = true
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out: aDone=%v dInspecting=%v", aDone, dInspecting)
		}
	}
	if active := stats.active.Load(); active != 1 {
		t.Errorf("active waiters before releasing B = %d, want 1 (B)", active)
	}

	if timeout {
		bTimer <- time.Now()
	} else {
		cancelB()
	}
	bRes := reviewReceive(t, bCh, "debt B response")
	if bRes.code != http.StatusServiceUnavailable {
		t.Errorf("debt B got %d, want 503 after timeout/cancellation", bRes.code)
	}
	if bRes.retryAfter != "1" {
		t.Errorf("debt B Retry-After = %q, want 1", bRes.retryAfter)
	}
	require.Zero(t, stats.active.Load())

	probe := reviewServe(handler, reviewRequest("debt-probe", source, "/api/v1/rooms"))
	if probe.code != http.StatusTooManyRequests {
		t.Errorf("probe got %d, want 429 with A's debt preserved", probe.code)
	}
	if probe.retryAfter == "" {
		t.Errorf("probe 429 has no Retry-After")
	}

	close(inspectGates["debt-D"])
	dRes := reviewReceive(t, dCh, "debt D response")
	require.Equal(t, http.StatusNoContent, dRes.code)
	releaseHeld()
	heldReleased = true
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
	return probe.retryAfter
}

// N2: releasing a timed-out or cancelled waiter must not add tokens to the
// bucket after another request's cost was committed, nor release twice.
func TestReview_N2_ReleaseDoesNotEraseDebt(t *testing.T) {
	reference := reviewReferenceDebtRetry(t)
	for _, tc := range []struct {
		name    string
		timeout bool
	}{
		{name: "cancellation"},
		{name: "timeout", timeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := reviewDebtRetry(t, tc.timeout)
			require.Equal(t, reference, got,
				"release after %s changed the negative debt of another request", tc.name)
		})
	}
}

// N4: the global inspection-slot waiter count is bounded. Excess requests
// fail promptly with 503 and Retry-After: 1 while slots remain held, and
// cancellation/release remove every waiter cleanly.
func TestReview_N4_GlobalWaitersAreBoundedAndCleaned(t *testing.T) {
	const waiterCap = 3
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Second, time.Minute, waiterCap)
	require.NoError(t, err)

	waitStarted := make(chan string, 64)
	waitFinished := make(chan string, 64)
	var stats reviewWaitStats
	firewall.SetTestHooks(waf.TestHooks{
		WaitStarted: func(r *http.Request) {
			stats.enter()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(r *http.Request) {
			stats.leave()
			waitFinished <- reviewID(r)
		},
	})
	handled := make(chan string, 64)
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled <- reviewID(r)
		w.WriteHeader(http.StatusNoContent)
	}))

	releaseHeld := firewall.HoldSlots()
	heldReleased := false
	defer func() {
		if !heldReleased {
			releaseHeld()
		}
	}()
	var cancels []context.CancelFunc
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
	}()

	type pending struct {
		cancel context.CancelFunc
		ch     <-chan reviewResponse
	}
	byID := make(map[string]pending)
	launch := func(id, source string) pending {
		ctx, cancel := context.WithCancel(context.Background())
		cancels = append(cancels, cancel)
		p := pending{cancel: cancel, ch: reviewLaunch(ctx, handler, id, source)}
		byID[id] = p
		return p
	}

	waiterIDs := make([]string, 0, waiterCap)
	for i := range waiterCap {
		id := fmt.Sprintf("waiter-%d", i)
		waiterIDs = append(waiterIDs, id)
		launch(id, fmt.Sprintf("198.51.100.%d:40000", 10+i))
		require.Equal(t, id, reviewWaitEvent(t, waitStarted, "initial waiter "+id))
	}
	require.Equal(t, int64(waiterCap), stats.active.Load())
	require.Equal(t, int64(waiterCap), stats.maxActive.Load())

	for i := range 5 {
		id := fmt.Sprintf("excess-%d", i)
		p := launch(id, fmt.Sprintf("198.51.100.%d:40000", 40+i))
		select {
		case entered := <-waitStarted:
			t.Errorf("N4: request %s entered the wait queue with %d waiters already active", entered, waiterCap)
			p.cancel()
			res := reviewReceive(t, p.ch, "cancelled excess "+entered)
			if res.code != http.StatusServiceUnavailable {
				t.Errorf("cancelled excess %s got %d, want 503", entered, res.code)
			}
			finished := reviewWaitEvent(t, waitFinished, "excess wait finish")
			if finished != entered {
				t.Errorf("finished waiter %q, want %q", finished, entered)
			}
		case res := <-p.ch:
			if res.code != http.StatusServiceUnavailable {
				t.Errorf("excess %s got %d, want 503 while slots held", id, res.code)
			}
			if res.retryAfter != "1" {
				t.Errorf("excess %s Retry-After = %q, want 1", id, res.retryAfter)
			}
			if !strings.Contains(res.body, `"unavailable"`) {
				t.Errorf("excess %s body = %q", id, res.body)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("N4: excess request %s did not fail promptly while slots remain held", id)
			p.cancel()
			_ = reviewReceive(t, p.ch, "timed-out excess "+id)
		}
	}
	if peak := stats.maxActive.Load(); peak > int64(waiterCap) {
		t.Errorf("N4: peak common waiters = %d, cap = %d", peak, waiterCap)
	}
	require.Equal(t, int64(waiterCap), stats.active.Load())

	byID["waiter-0"].cancel()
	cancelled := reviewReceive(t, byID["waiter-0"].ch, "cancelled initial waiter")
	if cancelled.code != http.StatusServiceUnavailable {
		t.Errorf("cancelled waiter-0 got %d, want 503", cancelled.code)
	}
	if finished := reviewWaitEvent(t, waitFinished, "cancelled waiter finish"); finished != "waiter-0" {
		t.Errorf("finished waiter %q, want waiter-0", finished)
	}
	if active := stats.active.Load(); active != int64(waiterCap-1) {
		t.Errorf("active waiters after cancellation = %d, want %d", active, waiterCap-1)
	}

	const replacementID = "waiter-replacement"
	launch(replacementID, "198.51.100.99:40000")
	require.Equal(t, replacementID, reviewWaitEvent(t, waitStarted, "replacement waiter start"))
	if active := stats.active.Load(); active != int64(waiterCap) {
		t.Errorf("active waiters after replacement = %d, want %d", active, waiterCap)
	}

	releaseHeld()
	heldReleased = true
	activeIDs := make([]string, 0, waiterCap)
	for i := 1; i < waiterCap; i++ {
		activeIDs = append(activeIDs, waiterIDs[i])
	}
	activeIDs = append(activeIDs, replacementID)
	for _, id := range activeIDs {
		res := reviewReceive(t, byID[id].ch, "released waiter "+id)
		if res.code != http.StatusNoContent {
			t.Errorf("released waiter %s got %d, want 204", id, res.code)
		}
	}

	if len(handled) != len(activeIDs) {
		t.Errorf("handler reached by %d requests, want %d", len(handled), len(activeIDs))
	}
	for len(handled) > 0 {
		id := <-handled
		if id == "waiter-0" || strings.HasPrefix(id, "excess-") {
			t.Errorf("cancelled or rejected request %s reached the handler", id)
		}
	}
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
	if peak := stats.maxActive.Load(); peak > int64(waiterCap) {
		t.Errorf("N4: peak waiters after cleanup = %d, cap = %d", peak, waiterCap)
	}

	final := reviewServe(handler, reviewRequest("final", "198.51.100.200:40000", "/api/v1/rooms"))
	require.Equal(t, http.StatusNoContent, final.code)
	require.Equal(t, "final", <-handled)
	require.Zero(t, stats.active.Load())
}

// Cleanup after a timed-out waiter: the waiter leaves the queue and the slot
// remains usable.
func TestReview_N4_CleanupTimeoutReleasesWaiterAndSlot(t *testing.T) {
	timers := newReviewTimerFactory()
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Second, time.Minute, 4)
	require.NoError(t, err)

	var stats reviewWaitStats
	waitStarted := make(chan string, 8)
	waitFinished := make(chan string, 8)
	firewall.SetTestHooks(waf.TestHooks{
		NewTimer: timers.newTimer,
		WaitStarted: func(r *http.Request) {
			stats.enter()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(r *http.Request) {
			stats.leave()
			waitFinished <- reviewID(r)
		},
	})
	handled := make(chan string, 8)
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled <- reviewID(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	releaseHeld := firewall.HoldSlots()
	heldReleased := false
	defer func() {
		if !heldReleased {
			releaseHeld()
		}
	}()

	ch := reviewLaunch(context.Background(), handler, "timeout-waiter", "198.51.100.10:40000")
	require.Equal(t, "timeout-waiter", reviewWaitEvent(t, waitStarted, "timeout waiter start"))
	timer := timers.next(t)
	timer <- time.Now()

	res := reviewReceive(t, ch, "timeout waiter response")
	if res.code != http.StatusServiceUnavailable {
		t.Errorf("timeout waiter got %d, want 503", res.code)
	}
	if res.retryAfter != "1" {
		t.Errorf("timeout waiter Retry-After = %q, want 1", res.retryAfter)
	}
	if !strings.Contains(res.body, `"unavailable"`) {
		t.Errorf("timeout waiter body = %q", res.body)
	}
	require.Equal(t, "timeout-waiter", reviewWaitEvent(t, waitFinished, "timeout waiter finish"))
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
	require.Equal(t, 0, len(handled))

	releaseHeld()
	heldReleased = true
	final := reviewServe(handler, reviewRequest("after-timeout", "198.51.100.11:40000", "/api/v1/rooms"))
	require.Equal(t, http.StatusNoContent, final.code)
	require.Equal(t, "after-timeout", <-handled)
	require.Zero(t, stats.active.Load())
}

// Cleanup after a panic during inspection while another request waits: the
// slot is returned, the waiter proceeds and waiter accounting returns to zero.
func TestReview_N4_CleanupPanicReleasesSlotAndWaiter(t *testing.T) {
	firewall, err := waf.NewWithWaiters(waf.Block, slog.New(slog.DiscardHandler),
		1, 10*time.Second, time.Second, time.Minute, 4)
	require.NoError(t, err)

	var stats reviewWaitStats
	waitStarted := make(chan string, 8)
	waitFinished := make(chan string, 8)
	inspectEntered := make(chan string, 8)
	panicGate := make(chan struct{})
	firewall.SetTestHooks(waf.TestHooks{
		WaitStarted: func(r *http.Request) {
			stats.enter()
			waitStarted <- reviewID(r)
		},
		WaitFinished: func(r *http.Request) {
			stats.leave()
			waitFinished <- reviewID(r)
		},
		InspectStarted: func(r *http.Request) {
			id := reviewID(r)
			inspectEntered <- id
			if id == "panic" {
				<-panicGate
			}
		},
	})
	handled := make(chan string, 8)
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled <- reviewID(r)
		w.WriteHeader(http.StatusNoContent)
	}))

	panicDone := make(chan any, 1)
	broken := reviewRequest("panic", "198.51.100.20:40000", "/api/v1/rooms")
	broken.RequestURI, broken.URL = "", nil
	go func() {
		defer func() { panicDone <- recover() }()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, broken)
	}()
	require.Equal(t, "panic", reviewWaitEvent(t, inspectEntered, "panic inspection start"))

	waiter := reviewLaunch(context.Background(), handler, "after-panic", "198.51.100.21:40000")
	require.Equal(t, "after-panic", reviewWaitEvent(t, waitStarted, "waiter after panic start"))
	require.Equal(t, int64(1), stats.active.Load())

	close(panicGate)
	select {
	case recovered := <-panicDone:
		require.NotNil(t, recovered)
	case <-time.After(5 * time.Second):
		t.Fatal("panic request did not finish")
	}

	res := reviewReceive(t, waiter, "waiter after panic response")
	require.Equal(t, http.StatusNoContent, res.code)
	require.Equal(t, "after-panic", reviewWaitEvent(t, waitFinished, "waiter after panic finish"))
	require.Zero(t, stats.active.Load())
	require.Equal(t, stats.started.Load(), stats.finished.Load())
	require.Equal(t, "after-panic", <-handled)

	final := reviewServe(handler, reviewRequest("after-panic-final", "198.51.100.22:40000", "/api/v1/rooms?limit=50"))
	require.Equal(t, http.StatusNoContent, final.code)
	require.Equal(t, "after-panic-final", <-handled)
	require.Zero(t, stats.active.Load())
}
