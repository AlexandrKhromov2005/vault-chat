package waf

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/ratelimit"
)

// NewWithLimits builds a firewall with test budgets: slots inspections at
// once, waiting up to wait, and perSecond of inspection time per source
// with burst saved up.
func NewWithLimits(mode Mode, logger *slog.Logger, slots int, wait, perSecond, burst time.Duration) (*Firewall, error) {
	return newFirewall(mode, logger, limits{
		slots: slots, wait: wait, perSecond: perSecond, burst: burst, sources: 1024,
		queueWaiters: max(512, 64*max(1, slots)),
	})
}

// NewWithWaiters also sets the global inspection-slot waiter limit, so tests
// can exercise the bound with a small number of requests.
func NewWithWaiters(mode Mode, logger *slog.Logger, slots int, wait, perSecond, burst time.Duration, queueWaiters int) (*Firewall, error) {
	return newFirewall(mode, logger, limits{
		slots: slots, wait: wait, perSecond: perSecond, burst: burst, sources: 1024,
		queueWaiters: queueWaiters,
	})
}

// HoldSlot takes one inspection slot until release is called.
func (f *Firewall) HoldSlot() (release func()) {
	f.holdSlots(1)
	return func() { f.releaseHeldSlots(1) }
}

// HoldSlots takes every inspection slot until release is called.
func (f *Firewall) HoldSlots() (release func()) {
	n := f.slotLimit
	f.holdSlots(n)
	return func() { f.releaseHeldSlots(n) }
}

// TestHooks installs nil-default instrumentation used by behavioral tests.
type TestHooks struct {
	Now            func() time.Time
	NewTimer       func(time.Duration) (<-chan time.Time, func())
	WaitStarted    func(*http.Request)
	WaitFinished   func(*http.Request)
	InspectStarted func(*http.Request)
}

// SetTestHooks installs instrumentation before the firewall serves requests.
func (f *Firewall) SetTestHooks(h TestHooks) {
	f.now = h.Now
	f.newTimer = h.NewTimer
	f.waitStarted = h.WaitStarted
	f.waitFinished = h.WaitFinished
	f.inspectStarted = h.InspectStarted
}

// NewWithBudgetClock uses the production limits but drives inspection and
// token refill from the same clock, so denial/refill boundaries are exact.
func NewWithBudgetClock(mode Mode, logger *slog.Logger, now func() time.Time, inspectStarted func(*http.Request)) (*Firewall, error) {
	l := defaultLimits()
	f, err := newFirewall(mode, logger, l)
	if err != nil {
		return nil, err
	}
	f.budget = ratelimit.NewMemoryLimiterWithClock(unit*time.Second/max(l.perSecond, 1), int(l.burst/unit), l.sources, now)
	f.now = now
	f.inspectStarted = inspectStarted
	return f, nil
}
