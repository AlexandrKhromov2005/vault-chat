package waf

import (
	"log/slog"
	"net/http"
	"time"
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
	f.slots <- struct{}{}
	return func() { <-f.slots }
}

// HoldSlots takes every inspection slot until release is called.
func (f *Firewall) HoldSlots() (release func()) {
	for range cap(f.slots) {
		f.slots <- struct{}{}
	}
	return func() {
		for range cap(f.slots) {
			<-f.slots
		}
	}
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
