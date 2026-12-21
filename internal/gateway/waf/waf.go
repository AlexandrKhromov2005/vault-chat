// Package waf screens Gateway requests with selected OWASP CRS rules before
// they reach rate limits and handlers (docs/gateway/waf.md).
package waf

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

//go:embed rules.conf
var rules string

// Mode is what the firewall does with a request that crosses the threshold.
type Mode string

const (
	// Block answers 403 and does not pass the request on.
	Block Mode = "block"
	// Detect only logs, for diagnosing a false positive in production.
	Detect Mode = "detect"
)

// engines maps a mode to the Coraza engine setting.
var engines = map[Mode]string{Block: "On", Detect: "DetectionOnly"}

// limits bound the work the firewall does before any rate limit applies
// (docs/gateway/waf.md, Resource budgets).
type limits struct {
	// slots inspections run at once; a request waits up to wait for a place
	// and then an inspection slot under one shared deadline.
	slots int
	wait  time.Duration
	// Each source may spend perSecond of inspection time every second and
	// save up burst. sources bounds the table of budgets.
	perSecond, burst time.Duration
	sources          int
	// queueWaiters bounds waiting requests across all sources, in common
	// queue places and source lanes alike. Nonpositive means the production
	// default.
	queueWaiters int
}

// An inspection costs about 0.3 ms when a client sends its usual headers
// and up to about 6 ms when the headers are shaped against the rules. A
// source gets 100 ms of inspection a second and saves up 500 ms; at most 32
// of its requests are admitted at once, with at most two common queue places.
func defaultLimits() limits {
	// Half the cores: WebSocket connections and handlers keep the rest.
	slots := max(1, runtime.GOMAXPROCS(0)/2)
	return limits{
		slots:        slots,
		wait:         time.Second,
		perSecond:    100 * time.Millisecond,
		burst:        500 * time.Millisecond,
		sources:      65536,
		queueWaiters: max(512, 64*slots),
	}
}

// unit is the inspection time one budget token pays for. Every request
// takes at least one, so scheduling and garbage collection noise in a usual
// inspection costs nothing.
const unit = time.Millisecond

const (
	// maxSourcePlaces bounds one source's places in the common slot queue,
	// counting waiting and running requests.
	maxSourcePlaces = 2
	// maxSourceRequests bounds requests of one source admitted at once.
	maxSourceRequests = 32
)

// sourceState is one source's lane and places in the common slot queue.
type sourceState struct {
	refs   int
	places int
	lane   []*waiter
}

type waiter struct {
	source   string
	ready    chan struct{}
	inCommon bool
	inLane   bool
	granted  bool
}

// Firewall inspects requests with the rules of rules.conf.
type Firewall struct {
	waf    coraza.WAF
	mode   Mode
	logger *slog.Logger
	wait   time.Duration
	budget *ratelimit.MemoryLimiter

	mu           sync.Mutex
	slotLimit    int
	slotsBusy    int
	sources      map[string]*sourceState
	common       []*waiter
	waiters      int
	queueWaiters int

	// Test instrumentation; all nil in production.
	now            func() time.Time
	newTimer       func(time.Duration) (<-chan time.Time, func())
	waitStarted    func(*http.Request)
	waitFinished   func(*http.Request)
	inspectStarted func(*http.Request)
}

// New loads the rules. Any error leaves the Gateway without a firewall, so
// the caller must not start.
func New(mode Mode, logger *slog.Logger) (*Firewall, error) {
	return newFirewall(mode, logger, defaultLimits())
}

func newFirewall(mode Mode, logger *slog.Logger, l limits) (*Firewall, error) {
	engine, ok := engines[mode]
	if !ok {
		return nil, fmt.Errorf("waf mode: want block or detect, got %q", mode)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives("SecRuleEngine " + engine + "\n" + rules))
	if err != nil {
		return nil, fmt.Errorf("load waf rules: %w", err)
	}
	slotLimit := max(1, l.slots)
	queueWaiters := l.queueWaiters
	if queueWaiters <= 0 {
		queueWaiters = max(512, 64*slotLimit)
	}
	return &Firewall{
		waf: waf, mode: mode, logger: logger, wait: l.wait,
		budget:       ratelimit.NewMemoryLimiter(unit*time.Second/max(l.perSecond, 1), int(l.burst/unit), l.sources),
		slotLimit:    slotLimit,
		sources:      make(map[string]*sourceState),
		queueWaiters: queueWaiters,
	}, nil
}

// Middleware inspects the request line and headers before next sees the
// request. The body is left to next unread. The transaction ends before next
// runs, so a long upload or WebSocket keeps no firewall state.
//
// Inspection runs before every rate limit, so it has budgets of its own: a
// source whose inspections used up its time gets 429, and a request that
// finds no free slot in time gets 503. Both apply in either mode. Each source
// has at most two places in the common slot queue and may wait in its own
// lane for another place, all under one deadline shared by lane and slot wait.
func (f *Firewall) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := middleware.ByClientIP(r)
		if !f.enterSource(source) {
			w.Header().Set("Retry-After", "1")
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		reservation, admitted, err := f.budget.Reserve(r.Context(), source)
		if err != nil {
			f.leaveSource(source)
			return // the client is gone
		}
		if !admitted.Allowed {
			f.leaveSource(source)
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(admitted.RetryAfter.Seconds()))))
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		if !f.acquire(r.Context(), r, source) {
			reservation.Release()
			f.leaveSource(source)
			w.Header().Set("Retry-After", "1")
			response.Error(w, http.StatusServiceUnavailable, "unavailable", "server busy, retry later")
			return
		}
		if ready := reservation.Ready(); !ready.Allowed {
			reservation.Release()
			f.releaseSlot(source)
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(ready.RetryAfter.Seconds()))))
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		start := f.clock()
		var interruption *types.Interruption
		var matched []string
		var inspectErr error
		func() {
			defer f.releaseSlot(source)
			defer func() {
				cost := max(1, float64(f.clock().Sub(start))/float64(unit))
				reservation.Commit(cost)
			}()
			if f.inspectStarted != nil {
				f.inspectStarted(r)
			}
			interruption, matched, inspectErr = f.screen(r)
		}()
		err = inspectErr

		// Coraza does not fail with the body unread; if it ever does, the
		// request was not inspected and is refused in either mode.
		blocked := interruption != nil || err != nil
		if err != nil {
			f.logger.ErrorContext(r.Context(), "waf inspection failed", "error", err,
				"request_id", requestid.FromContext(r.Context()))
		}
		if len(matched) > 0 {
			// Only rule ids: matched data could be a token or a password.
			f.logger.LogAttrs(r.Context(), slog.LevelWarn, "waf matched request",
				slog.String("mode", string(f.mode)),
				slog.Bool("blocked", blocked),
				slog.Any("rules", matched),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("request_id", requestid.FromContext(r.Context())),
			)
		}
		if blocked {
			response.Error(w, http.StatusForbidden, "request_rejected", "request rejected by the web application firewall")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// screen inspects r in the slot that acquire took. The caller releases the
// slot and commits the reservation even if Coraza panics.
func (f *Firewall) screen(r *http.Request) (*types.Interruption, []string, error) {
	tx := f.waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	interruption, err := inspect(tx, r)
	matched := ruleIDs(tx.MatchedRules())
	tx.ProcessLogging()
	return interruption, matched, err
}

func (f *Firewall) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

func (f *Firewall) waitTimer() (<-chan time.Time, func()) {
	if f.newTimer != nil {
		return f.newTimer(f.wait)
	}
	timer := time.NewTimer(f.wait)
	return timer.C, func() { timer.Stop() }
}

func (f *Firewall) enterSource(source string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.sources[source]
	if st != nil && st.refs >= maxSourceRequests {
		return false
	}
	if st == nil {
		st = &sourceState{}
		f.sources[source] = st
	}
	st.refs++
	return true
}

func (f *Firewall) leaveSource(source string) {
	f.mu.Lock()
	f.leaveSourceLocked(source)
	f.mu.Unlock()
}

func (f *Firewall) leaveSourceLocked(source string) {
	st := f.sources[source]
	if st == nil {
		return
	}
	st.refs--
	if st.refs == 0 {
		delete(f.sources, source)
	}
}

func (f *Firewall) promoteLocked(st *sourceState) {
	if st == nil || st.places >= maxSourcePlaces || len(st.lane) == 0 {
		return
	}
	w := st.lane[0]
	st.lane[0] = nil
	st.lane = st.lane[1:]
	w.inLane = false
	w.inCommon = true
	st.places++
	f.common = append(f.common, w)
}

func (f *Firewall) dispatchLocked() {
	for f.slotsBusy < f.slotLimit && len(f.common) > 0 {
		w := f.common[0]
		f.common[0] = nil
		f.common = f.common[1:]
		w.inCommon = false
		w.granted = true
		f.slotsBusy++
		f.waiters--
		close(w.ready)
	}
}

// cancelWaiter removes a waiter that lost its race with the timer or context.
// It returns false if the slot was already granted, in which case the caller
// owns the slot.
func (f *Firewall) cancelWaiter(w *waiter) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if w.granted {
		return false
	}
	st := f.sources[w.source]
	removed := false
	if w.inCommon {
		w.inCommon = false
		for i, c := range f.common {
			if c == w {
				copy(f.common[i:], f.common[i+1:])
				f.common[len(f.common)-1] = nil
				f.common = f.common[:len(f.common)-1]
				removed = true
				break
			}
		}
		if st != nil {
			st.places--
			f.promoteLocked(st)
		}
	} else if w.inLane {
		w.inLane = false
		if st != nil {
			for i, c := range st.lane {
				if c == w {
					copy(st.lane[i:], st.lane[i+1:])
					st.lane[len(st.lane)-1] = nil
					st.lane = st.lane[:len(st.lane)-1]
					removed = true
					break
				}
			}
		}
	}
	if removed {
		f.waiters--
	}
	return true
}

func (f *Firewall) releaseSlot(source string) {
	f.mu.Lock()
	f.slotsBusy--
	st := f.sources[source]
	if st != nil {
		st.places--
		f.promoteLocked(st)
		f.leaveSourceLocked(source)
	}
	f.dispatchLocked()
	f.mu.Unlock()
}

// acquire takes an inspection slot, waiting up to the one shared deadline
// for a place in the source lane and then for a slot.
func (f *Firewall) acquire(ctx context.Context, r *http.Request, source string) bool {
	f.mu.Lock()
	st := f.sources[source]
	if st.places < maxSourcePlaces && f.slotsBusy < f.slotLimit {
		st.places++
		f.slotsBusy++
		f.mu.Unlock()
		return true
	}
	if f.waiters >= f.queueWaiters {
		f.mu.Unlock()
		return false
	}
	w := &waiter{source: source, ready: make(chan struct{})}
	if st.places < maxSourcePlaces {
		st.places++
		w.inCommon = true
		f.common = append(f.common, w)
	} else {
		w.inLane = true
		st.lane = append(st.lane, w)
	}
	f.waiters++
	f.mu.Unlock()

	if f.waitStarted != nil {
		f.waitStarted(r)
	}
	if f.waitFinished != nil {
		defer f.waitFinished(r)
	}
	timerC, stopTimer := f.waitTimer()
	defer stopTimer()
	timedOut := false
	select {
	case <-w.ready:
	case <-timerC:
		if f.cancelWaiter(w) {
			timedOut = true
		}
	case <-ctx.Done():
		if f.cancelWaiter(w) {
			timedOut = true
		}
	}
	return !timedOut
}

// holdSlots and releaseHeldSlots implement the test-only slot holders.
func (f *Firewall) holdSlots(n int) {
	f.mu.Lock()
	f.slotsBusy += n
	f.mu.Unlock()
}

func (f *Firewall) releaseHeldSlots(n int) {
	f.mu.Lock()
	f.slotsBusy -= n
	f.dispatchLocked()
	f.mu.Unlock()
}

// inspect runs the request phases without the body.
func inspect(tx types.Transaction, r *http.Request) (*types.Interruption, error) {
	if host, port, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		portNumber, _ := strconv.Atoi(port)
		tx.ProcessConnection(host, portNumber, "", 0)
	}
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	tx.ProcessURI(uri, r.Method, r.Proto)
	// net/http moves these out of Header; the rules check them as headers.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(hostName(r.Host))
	}
	for _, coding := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", coding)
	}
	for name, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	if interruption := tx.ProcessRequestHeaders(); interruption != nil {
		return interruption, nil
	}
	// With SecRequestBodyAccess Off this evaluates phase 2 without reading.
	return tx.ProcessRequestBody()
}

func hostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return host
}

// The CRS numbers its setup and initialization rules from 900000 to
// 909999, and they match every request. The rules of rules.conf below
// 900000 are detections.
const (
	firstSetupRule     = 900000
	firstDetectionRule = 910000
)

// ruleIDs lists the detection rules that matched. Rules without a message
// are flow control, such as skipping higher paranoia levels.
func ruleIDs(rules []types.MatchedRule) []string {
	var ids []string
	for _, rule := range rules {
		id := rule.Rule().ID()
		if (id >= firstSetupRule && id < firstDetectionRule) || rule.Message() == "" {
			continue
		}
		if name := strconv.Itoa(id); !slices.Contains(ids, name) {
			ids = append(ids, name)
		}
	}
	return ids
}
