// Package waf screens Gateway requests with selected OWASP CRS rules before
// they reach rate limits and handlers (docs/gateway/waf.md).
package waf

import (
	_ "embed"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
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
	// slots inspections run at once; a request waits up to wait for one.
	// At most waiting requests wait, waitingPerSource of them from one
	// source.
	slots                     int
	wait                      time.Duration
	waiting, waitingPerSource int
	// Each source may spend perSecond of inspection time every second and
	// save up burst. sources bounds the table of budgets.
	perSecond, burst time.Duration
	sources          int
}

// An inspection costs about 0.3 ms when a client sends its usual headers
// and up to about 6 ms when the headers are shaped against the rules. A
// source gets 100 usual requests a second and 500 at once, or about a tenth
// of a core of shaped ones.
func defaultLimits() limits {
	return limits{
		// Half the cores: WebSocket connections and handlers keep the rest.
		slots: max(1, runtime.GOMAXPROCS(0)/2),
		wait:  time.Second,
		// A waiting request holds its headers and goroutine, about 11 KiB
		// over HTTP/2, so all of them take about 12 MiB. A page load of
		// the web client asks for its 35 modules at once.
		waiting:          1024,
		waitingPerSource: 64,
		perSecond:        100 * time.Millisecond,
		burst:            500 * time.Millisecond,
		sources:          65536,
	}
}

// unit is the inspection time one budget token pays for. Every request
// takes at least one, so scheduling and garbage collection noise in a usual
// inspection costs nothing.
const unit = time.Millisecond

// Firewall inspects requests with the rules of rules.conf.
type Firewall struct {
	waf    coraza.WAF
	mode   Mode
	logger *slog.Logger
	wait   time.Duration
	queue  *queue
	budget *ratelimit.MemoryLimiter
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
	return &Firewall{
		waf: waf, mode: mode, logger: logger, wait: l.wait,
		queue:  newQueue(l.slots, l.waiting, l.waitingPerSource),
		budget: ratelimit.NewMemoryLimiter(unit*time.Second/max(l.perSecond, 1), int(l.burst/unit), l.sources),
	}, nil
}

// Middleware inspects the request line and headers before next sees the
// request. The body is left to next unread. The transaction ends before next
// runs, so a long upload or WebSocket keeps no firewall state.
//
// Inspection runs before every rate limit, so it has budgets of its own: a
// source whose inspections used up its time, or that has too many requests
// waiting, gets 429, and a request that finds no free slot in time gets
// 503. They apply in either mode.
func (f *Firewall) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := middleware.ByClientIP(r)
		admitted, err := f.budget.Allow(r.Context(), source)
		if err != nil {
			return // the client is gone
		}
		if !admitted.Allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(admitted.RetryAfter.Seconds()))))
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		switch f.queue.acquire(r.Context(), source, f.wait) {
		case granted:
		case sourceFull:
			// Not inspected: the token goes back.
			f.budget.Charge(r.Context(), source, -1)
			w.Header().Set("Retry-After", "1")
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		default:
			f.budget.Charge(r.Context(), source, -1)
			w.Header().Set("Retry-After", "1")
			response.Error(w, http.StatusServiceUnavailable, "unavailable", "server busy, retry later")
			return
		}
		// Requests of the source that ran while this one waited may have
		// spent its budget: Allow cannot know their cost in advance.
		if owed := f.budget.Owed(r.Context(), source); owed > 0 {
			f.queue.release()
			f.budget.Charge(r.Context(), source, -1)
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(owed.Seconds()))))
			response.Error(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		start := time.Now()
		interruption, matched, err := f.screen(r)
		// Allow took the first token in advance.
		if extra := float64(time.Since(start))/float64(unit) - 1; extra > 0 {
			f.budget.Charge(r.Context(), source, extra)
		}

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

// screen inspects r in the slot that acquire took and frees it even if
// Coraza panics, so a panic cannot leak a slot.
func (f *Firewall) screen(r *http.Request) (*types.Interruption, []string, error) {
	defer f.queue.release()
	tx := f.waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	interruption, err := inspect(tx, r)
	matched := ruleIDs(tx.MatchedRules())
	tx.ProcessLogging()
	return interruption, matched, err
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
