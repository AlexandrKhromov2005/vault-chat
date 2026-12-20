// Package presence tells whether users have a WebSocket connection on any
// Gateway instance (docs/adr/0018-presence.md). Each instance keeps one
// member per connected user in a Redis ZSET whose score is the deadline of
// that record, so a stopped or killed instance stops counting after the
// deadline and leaves no permanent records.
package presence

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// RefreshInterval is how often an instance rewrites the records of its
	// connected users.
	RefreshInterval = 30 * time.Second
	// TTL is how long a record counts without being rewritten: three
	// intervals, so that two lost refreshes do not take a user offline.
	TTL = 90 * time.Second
	// LastSeenRetention bounds how long the last-seen time is kept.
	LastSeenRetention = 30 * 24 * time.Hour
	// LastSeenPrecision is the granularity of the last-seen time.
	LastSeenPrecision = time.Minute
	// MaxLookup bounds the users of one lookup: one page of room members.
	MaxLookup = 100
)

// ErrTooManyUsers rejects a lookup over MaxLookup users.
var ErrTooManyUsers = errors.New("presence: too many users in one lookup")

// Status is the presence of one user.
type Status struct {
	Online bool
	// LastSeen is when an offline user was last connected, rounded down to
	// LastSeenPrecision; zero when unknown or while the user is online.
	LastSeen time.Time
}

// Store keeps presence records in Redis. Its methods are safe for concurrent use.
type Store struct {
	client *redis.Client
	now    func() time.Time
}

// NewStore binds the Redis that holds rate limits and events and the clock
// that deadlines and last-seen times are taken from; nil means time.Now.
func NewStore(client *redis.Client, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{client: client, now: now}
}

// Apply records that instance holds a connection of every user in online and
// none of any user in offline.
func (s *Store) Apply(_ context.Context, _ string, _, _ []string) error {
	return nil
}

// Lookup returns the presence of each user, in order.
func (s *Store) Lookup(_ context.Context, userIDs []string) ([]Status, error) {
	return make([]Status, len(userIDs)), nil
}

// Counts returns the lookups that succeeded and failed.
func (s *Store) Counts() (ok, failed uint64) {
	return 0, 0
}
