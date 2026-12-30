// Package ratelimit provides bounded, process-local request admission.
package ratelimit

import (
	"context"
	"math"
	"sync"
	"time"
)

// Result describes the quota remaining after an admission attempt.
type Result struct {
	Allowed    bool
	Limit      int
	Remaining  int
	RetryAfter time.Duration
}

type bucket struct {
	tokens       float64
	updated      time.Time
	reservations int
}

// MemoryLimiter keeps at most maxKeys buckets. Only fully refilled buckets
// without reservations may be removed: key flooding cannot reset an existing
// client's quota.
type MemoryLimiter struct {
	mu          sync.Mutex
	buckets     map[string]bucket
	interval    time.Duration
	burst       int
	maxKeys     int
	nextCleanup time.Time
	now         func() time.Time
}

// NewMemoryLimiter grants burst attempts and refills one per interval.
// Nonpositive settings are clamped to their smallest positive values.
func NewMemoryLimiter(interval time.Duration, burst, maxKeys int) *MemoryLimiter {
	return NewMemoryLimiterWithClock(interval, burst, maxKeys, time.Now)
}

// NewMemoryLimiterWithClock allows deterministic time-dependent behavioral
// tests. Production callers use NewMemoryLimiter with the monotonic clock.
func NewMemoryLimiterWithClock(interval time.Duration, burst, maxKeys int, now func() time.Time) *MemoryLimiter {
	if now == nil {
		now = time.Now
	}
	return &MemoryLimiter{
		buckets: make(map[string]bucket), interval: max(interval, time.Nanosecond),
		burst: max(burst, 1), maxKeys: max(maxKeys, 1), now: now,
	}
}

// Allow rejects new keys when the table is full, rather than evicting quotas.
func (l *MemoryLimiter) Allow(ctx context.Context, key string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, exists := l.buckets[key]
	if !exists {
		if len(l.buckets) >= l.maxKeys && !now.Before(l.nextCleanup) {
			for k, v := range l.buckets {
				if v.reservations == 0 && l.refill(v, now).tokens >= float64(l.burst) {
					delete(l.buckets, k)
				}
			}
			l.nextCleanup = now.Add(l.interval)
		}
		if len(l.buckets) >= l.maxKeys {
			return Result{Limit: l.burst, RetryAfter: l.interval}, nil
		}
		b = bucket{tokens: float64(l.burst), updated: now}
	}
	b = l.refill(b, now)
	result := Result{Limit: l.burst}
	if b.tokens >= 1 {
		b.tokens--
		result.Allowed = true
	} else {
		result.RetryAfter = time.Duration(math.Ceil((1 - b.tokens) * float64(l.interval)))
	}
	result.Remaining = int(b.tokens)
	l.buckets[key] = b
	return result, nil
}

// Refund returns one token taken from the bucket of key by Allow, up to the
// burst. A bucket that is gone was full already, so nothing is created.
func (l *MemoryLimiter) Refund(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, exists := l.buckets[key]; exists {
		b = l.refill(b, l.now())
		b.tokens = min(float64(l.burst), b.tokens+1)
		l.buckets[key] = b
	}
	return nil
}

// Charge takes n more tokens from the bucket of key, for a cost known only
// after Allow admitted the attempt; a negative n returns tokens. The bucket
// stays between -burst and burst, so one expensive attempt delays the next
// ones by at most twice the burst. A bucket that is gone was full already,
// so nothing is created.
func (l *MemoryLimiter) Charge(_ context.Context, key string, n float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, exists := l.buckets[key]; exists {
		b = l.refill(b, l.now())
		b.tokens = min(float64(l.burst), max(-float64(l.burst), b.tokens-n))
		l.buckets[key] = b
	}
}

func (l *MemoryLimiter) refill(b bucket, now time.Time) bucket {
	if now.After(b.updated) {
		b.tokens = min(float64(l.burst), b.tokens+float64(now.Sub(b.updated))/float64(l.interval))
		b.updated = now
	}
	return b
}

// Reservation is one admitted request whose actual cost is known only after
// it finishes. Until Commit or Release it holds one token of the bucket's
// budget without removing it, so concurrent requests cannot spend the same
// tokens. Both methods resolve it exactly once; later calls do nothing.
type Reservation struct {
	limiter *MemoryLimiter
	key     string
	mu      sync.Mutex
	settled bool
}

// Reserve admits an attempt if one token remains after every outstanding
// reservation. It does not take tokens from the bucket: Commit charges the
// actual cost, and Release merely drops the reservation. Denied keys are not
// created, and only buckets without reservations may be cleaned up. A limiter
// using reservations must not mix them with Allow, Refund or Charge, which do
// not account for outstanding reservations.
func (l *MemoryLimiter) Reserve(ctx context.Context, key string) (*Reservation, Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, Result{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, exists := l.buckets[key]
	if !exists {
		if len(l.buckets) >= l.maxKeys && !now.Before(l.nextCleanup) {
			for k, v := range l.buckets {
				if v.reservations == 0 && l.refill(v, now).tokens >= float64(l.burst) {
					delete(l.buckets, k)
				}
			}
			l.nextCleanup = now.Add(l.interval)
		}
		if len(l.buckets) >= l.maxKeys {
			return nil, Result{Limit: l.burst, RetryAfter: l.interval}, nil
		}
		b = bucket{tokens: float64(l.burst), updated: now}
	}
	b = l.refill(b, now)
	available := b.tokens - float64(b.reservations)
	result := Result{Limit: l.burst}
	if available >= 1 {
		b.reservations++
		result.Allowed = true
		result.Remaining = int(b.tokens - float64(b.reservations))
		l.buckets[key] = b
		return &Reservation{limiter: l, key: key}, result, nil
	}
	result.Remaining = int(available)
	result.RetryAfter = time.Duration(math.Ceil((1 - available) * float64(l.interval)))
	l.buckets[key] = b
	return nil, result, nil
}

// Ready reports whether the bucket still covers all outstanding reservations,
// including this one. It refills and never lowers tokens, so waiting can only
// make the answer more favourable until someone commits a cost.
func (r *Reservation) Ready() Result {
	if r == nil || r.limiter == nil {
		return Result{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled {
		return Result{}
	}
	l := r.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	b, exists := l.buckets[r.key]
	if !exists {
		return Result{Limit: l.burst, RetryAfter: l.interval}
	}
	b = l.refill(b, l.now())
	l.buckets[r.key] = b
	result := Result{
		Limit:     l.burst,
		Remaining: int(b.tokens - float64(b.reservations)),
	}
	if b.tokens >= float64(b.reservations) {
		result.Allowed = true
		return result
	}
	result.RetryAfter = time.Duration(math.Ceil((float64(b.reservations) - b.tokens) * float64(l.interval)))
	return result
}

// Commit resolves the reservation and charges cost tokens, at least one.
// Charges saturate at the bucket's debt floor, like Charge.
func (r *Reservation) Commit(cost float64) {
	if r == nil || r.limiter == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled {
		return
	}
	r.settled = true
	l := r.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	b, exists := l.buckets[r.key]
	if !exists {
		return
	}
	b = l.refill(b, l.now())
	if b.reservations > 0 {
		b.reservations--
	}
	cost = max(1, cost)
	b.tokens = min(float64(l.burst), max(-float64(l.burst), b.tokens-cost))
	l.buckets[r.key] = b
}

// Release resolves an unused reservation without changing tokens, refill
// state or negative debt. A missing bucket is ignored.
func (r *Reservation) Release() {
	if r == nil || r.limiter == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled {
		return
	}
	r.settled = true
	l := r.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	b, exists := l.buckets[r.key]
	if !exists {
		return
	}
	if b.reservations > 0 {
		b.reservations--
	}
	l.buckets[r.key] = b
}
