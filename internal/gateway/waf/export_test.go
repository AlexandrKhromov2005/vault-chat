package waf

import (
	"log/slog"
	"time"
)

// NewWithLimits builds a firewall with test budgets: slots inspections at
// once, waiting up to wait, and perSecond of inspection time per source
// with burst saved up.
func NewWithLimits(mode Mode, logger *slog.Logger, slots int, wait, perSecond, burst time.Duration) (*Firewall, error) {
	return newFirewall(mode, logger, limits{slots: slots, wait: wait, perSecond: perSecond, burst: burst, sources: 1024})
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
