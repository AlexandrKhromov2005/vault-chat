package presence

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultMaxPending bounds pending changes when no limit is configured.
	defaultMaxPending = 10000
	// batchSize bounds the users of one write; a refresh writes in batches.
	batchSize = 256
	// writeTimeout bounds each batch. With the shared Redis client every
	// command is cut off at its 250 ms read timeout well before it.
	writeTimeout = 2 * time.Second
)

// StopTimeout bounds the removal of this instance's records once Run's
// context ends; the shutdown budget must leave room for it.
const StopTimeout = 2 * time.Second

// Writer records presence; Store implements it.
type Writer interface {
	Apply(ctx context.Context, instance string, online, offline []string) error
}

// TrackerOptions configure a Tracker; zero values take the defaults.
type TrackerOptions struct {
	// Instance identifies this Gateway process in Redis; empty means random.
	Instance string
	// Interval is the refresh interval, RefreshInterval by default.
	Interval time.Duration
	// MaxPending bounds the changes awaiting a write, 10000 by default.
	MaxPending int
	// Logger receives write failures, without user IDs; nil discards them.
	Logger *slog.Logger
}

// Tracker counts the connections of each user on this instance and writes
// who is connected to Redis in the background. Connect and Disconnect never
// wait for Redis; one goroutine, Run, writes in order.
type Tracker struct {
	store      Writer
	instance   string
	interval   time.Duration
	maxPending int
	logger     *slog.Logger

	mu sync.Mutex
	// conns counts the connections of each user on this instance.
	conns map[string]int
	// pending holds the latest state of each user whose first connection
	// opened or last one closed since the last write: true is online.
	pending map[string]bool
	// wake asks Run to write pending changes.
	wake chan struct{}

	// held maps every user whose record this instance may have written,
	// and not yet removed with a confirmed write, to the deadline of that
	// record; Run only. A stop removes them all, including users whose
	// removal was cut short or failed. Entries past their deadline no
	// longer count in Redis and are dropped at each refresh, so held stays
	// within the users written during the last TTL and interval.
	held map[string]time.Time

	writes, failures, dropped atomic.Uint64
	// lastWarning limits failure logs to one per interval; Run only.
	lastWarning time.Time
}

// NewTracker creates a tracker; Run must be running for it to write.
func NewTracker(store Writer, options TrackerOptions) *Tracker {
	t := &Tracker{store: store, instance: options.Instance, interval: options.Interval, maxPending: options.MaxPending,
		logger: options.Logger, conns: make(map[string]int), pending: make(map[string]bool), held: make(map[string]time.Time),
		wake: make(chan struct{}, 1)}
	if t.instance == "" {
		t.instance = rand.Text()
	}
	if t.interval <= 0 {
		t.interval = RefreshInterval
	}
	if t.maxPending <= 0 {
		t.maxPending = defaultMaxPending
	}
	if t.logger == nil {
		t.logger = slog.New(slog.DiscardHandler)
	}
	return t
}

// Instance returns the identifier of this instance in Redis.
func (t *Tracker) Instance() string { return t.instance }

// Connect counts a new connection of userID; the first one makes the user
// online.
func (t *Tracker) Connect(userID string) {
	t.mu.Lock()
	t.conns[userID]++
	first := t.conns[userID] == 1
	if first {
		t.queue(userID, true)
	}
	t.mu.Unlock()
	if first {
		t.signal()
	}
}

// Disconnect counts a closed connection of userID; the last one makes the
// user offline. A disconnection without a connection is ignored.
func (t *Tracker) Disconnect(userID string) {
	t.mu.Lock()
	n, ok := t.conns[userID]
	last := ok && n == 1
	switch {
	case last:
		delete(t.conns, userID)
		t.queue(userID, false)
	case ok:
		t.conns[userID] = n - 1
	}
	t.mu.Unlock()
	if last {
		t.signal()
	}
}

// queue records the latest state of userID for the next write; t.mu must be
// held. A new entry beyond MaxPending is dropped: a refresh restores an
// online user within one interval and a deadline ends an offline one.
func (t *Tracker) queue(userID string, online bool) {
	if _, queued := t.pending[userID]; !queued && len(t.pending) >= t.maxPending {
		t.dropped.Add(1)
		return
	}
	t.pending[userID] = online
}

// signal wakes Run without blocking; one wake covers every change so far.
func (t *Tracker) signal() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// Run writes changes as they come and refreshes every connected user each
// interval until ctx ends, then removes this instance's records.
func (t *Tracker) Run(ctx context.Context) {
	ticker := time.NewTicker(t.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.remove()
			return
		case <-t.wake:
			t.flush(ctx, false)
		case <-ticker.C:
			t.flush(ctx, true)
		}
	}
}

// flush writes pending changes and, on refresh, every connected user. The
// changes and the connected users are taken at one moment, so a later
// change is always written after them.
func (t *Tracker) flush(ctx context.Context, refresh bool) {
	t.mu.Lock()
	pending := t.pending
	t.pending = make(map[string]bool)
	var online, offline []string
	for user, isOnline := range pending {
		if isOnline {
			online = append(online, user)
		} else {
			offline = append(offline, user)
		}
	}
	if refresh {
		online = slices.AppendSeq(online[:0], maps.Keys(t.conns))
	}
	t.mu.Unlock()
	if refresh {
		now := time.Now()
		maps.DeleteFunc(t.held, func(_ string, deadline time.Time) bool { return now.After(deadline) })
	}
	t.write(ctx, online, offline)
}

// remove deletes the records of every user still counted, pending or held,
// as the instance is stopping, within StopTimeout. A write that the stop
// canceled is covered, since its users are still held.
func (t *Tracker) remove() {
	t.mu.Lock()
	users := make(map[string]struct{}, len(t.held)+len(t.conns)+len(t.pending))
	for user := range t.pending {
		users[user] = struct{}{}
	}
	for user := range t.conns {
		users[user] = struct{}{}
	}
	t.pending = make(map[string]bool)
	t.mu.Unlock()
	now := time.Now()
	for user, deadline := range t.held {
		if !now.After(deadline) {
			users[user] = struct{}{}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), StopTimeout)
	defer cancel()
	t.lastWarning = time.Time{} // a failure here is always logged
	t.write(ctx, nil, slices.Collect(maps.Keys(users)))
}

// write applies the changes in batches, disconnections first and on their
// own: a lost connection heals at the next refresh, a lost disconnection
// only at its deadline. The first failed batch ends the write: the rest is
// dropped, not retried, so an outage costs one attempt per change or
// interval and queues nothing. A write canceled by the stop is no failure.
func (t *Tracker) write(ctx context.Context, online, offline []string) {
	for batch := range slices.Chunk(offline, batchSize) {
		if !t.apply(ctx, nil, batch, len(online)+len(offline)) {
			return
		}
		for _, user := range batch {
			delete(t.held, user)
		}
	}
	for batch := range slices.Chunk(online, batchSize) {
		// Held before the write: Redis may apply a write whose answer is lost.
		deadline := time.Now().Add(TTL)
		for _, user := range batch {
			t.held[user] = deadline
		}
		if !t.apply(ctx, batch, nil, len(online)) {
			return
		}
	}
}

// apply writes one batch and reports whether it succeeded; users is the
// size of the whole write, for the log.
func (t *Tracker) apply(ctx context.Context, online, offline []string, users int) bool {
	batchCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	err := t.store.Apply(batchCtx, t.instance, online, offline)
	cancel()
	switch {
	case err == nil:
		t.writes.Add(1)
		return true
	case !errors.Is(ctx.Err(), context.Canceled):
		t.failures.Add(1)
		t.warn(err, users)
	}
	return false
}

// warn logs a failed write at most once per interval, without user IDs.
func (t *Tracker) warn(err error, users int) {
	now := time.Now()
	if now.Sub(t.lastWarning) < t.interval {
		return
	}
	t.lastWarning = now
	t.logger.Warn("presence write failed; records expire or are rewritten by the next refresh",
		"error", err, "users", users, "failures", t.failures.Load())
}

// Users returns how many users have a connection on this instance.
func (t *Tracker) Users() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

// Counts returns the write batches that succeeded and failed and the changes
// dropped because too many were pending.
func (t *Tracker) Counts() (writes, failures, dropped uint64) {
	return t.writes.Load(), t.failures.Load(), t.dropped.Load()
}
