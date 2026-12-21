package waf

import (
	"context"
	"log/slog"
	"time"
)

// NewWithLimits builds a firewall with test budgets: slots inspections at
// once, waiting up to wait, and perSecond of inspection time per source
// with burst saved up.
func NewWithLimits(mode Mode, logger *slog.Logger, slots int, wait, perSecond, burst time.Duration) (*Firewall, error) {
	l := defaultLimits()
	l.slots, l.wait, l.perSecond, l.burst, l.sources = slots, wait, perSecond, burst, 1024
	return newFirewall(mode, logger, l)
}

// HoldSlots takes every inspection slot until release is called.
func (f *Firewall) HoldSlots() (release func()) {
	held := 0
	for f.queue.acquire(context.Background(), "held by the test", 0) == granted {
		held++
	}
	return func() {
		for range held {
			f.queue.release()
		}
	}
}
