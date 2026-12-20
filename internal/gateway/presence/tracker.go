package presence

import (
	"context"
	"log/slog"
	"time"
)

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
	// Logger receives write failures, without user IDs.
	Logger *slog.Logger
}

// Tracker counts the connections of each user on this instance and writes
// who is connected to Redis in the background. Connect and Disconnect never
// wait for Redis.
type Tracker struct {
	store    Writer
	instance string
}

// NewTracker creates a tracker; Run must be running for it to write.
func NewTracker(store Writer, options TrackerOptions) *Tracker {
	return &Tracker{store: store, instance: options.Instance}
}

// Instance returns the identifier of this instance in Redis.
func (t *Tracker) Instance() string { return t.instance }

// Connect counts a new connection of userID.
func (t *Tracker) Connect(string) {}

// Disconnect counts a closed connection of userID.
func (t *Tracker) Disconnect(string) {}

// Run writes changes and refreshes until ctx ends, then removes this
// instance's records.
func (t *Tracker) Run(ctx context.Context) {
	<-ctx.Done()
}

// Users returns how many users have a connection on this instance.
func (t *Tracker) Users() int { return 0 }

// Counts returns the write batches that succeeded and failed and the changes
// dropped because too many were pending.
func (t *Tracker) Counts() (writes, failures, dropped uint64) { return 0, 0, 0 }
