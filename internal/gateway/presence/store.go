// Package presence tells whether users have a WebSocket connection on any
// Gateway instance (docs/adr/0018-presence.md). Each instance keeps one
// member per connected user in a Redis ZSET whose score is the deadline of
// that record, so a stopped or killed instance stops counting after the
// deadline and leaves no permanent records.
package presence

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// RefreshInterval is how often an instance rewrites the records of its
	// connected users.
	RefreshInterval = 30 * time.Second
	// refreshSchedulingMargin leaves time for timer and scheduler delay
	// beyond the third refresh write timeout.
	refreshSchedulingMargin = 5 * time.Second
	// TTL is how long a record counts without being rewritten: three
	// intervals plus the write timeout of the third refresh and a scheduling
	// margin, so two missed refreshes still leave a full write budget for the
	// third instead of expiring while it runs.
	TTL = 3*RefreshInterval + writeTimeout + refreshSchedulingMargin
	// LastSeenRetention bounds how long the last-seen time is kept.
	LastSeenRetention = 30 * 24 * time.Hour
	// LastSeenPrecision is the granularity of the last-seen time.
	LastSeenPrecision = time.Minute
	// MaxLookup bounds the users of one lookup: one page of room members.
	MaxLookup = 100

	// lookupTimeout bounds a lookup within the request deadline.
	lookupTimeout = time.Second

	onlinePrefix   = "presence:"
	lastSeenPrefix = "last_seen:"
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
	client         *redis.Client
	now            func() time.Time
	lookups, fails atomic.Uint64
}

// NewStore binds the Redis that holds rate limits and events and the clock
// that deadlines and last-seen times are taken from; nil means time.Now.
// Instances sharing a Redis need clocks synchronized well within TTL minus
// RefreshInterval and its refresh budget.
func NewStore(client *redis.Client, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{client: client, now: now}
}

// Apply records in one round trip that instance holds a connection of every
// user in online and none of any user in offline. Records of online users
// get a new deadline and prune the expired records of other instances;
// every listed user's last-seen time becomes now. The write is one
// MULTI/EXEC transaction: a connection lost in the middle applies nothing,
// so no record is ever stored in a key without its TTL.
func (s *Store) Apply(ctx context.Context, instance string, online, offline []string) error {
	if len(online) == 0 && len(offline) == 0 {
		return nil
	}
	now := s.now()
	deadline := float64(now.Add(TTL).UnixMilli())
	expired := "(" + strconv.FormatInt(now.UnixMilli(), 10)
	seen := now.Truncate(LastSeenPrecision).Unix()
	_, err := s.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		for _, user := range online {
			key := onlinePrefix + user
			pipe.ZAdd(ctx, key, redis.Z{Score: deadline, Member: instance})
			pipe.ZRemRangeByScore(ctx, key, "-inf", expired)
			pipe.PExpire(ctx, key, TTL)
			pipe.Set(ctx, lastSeenPrefix+user, seen, LastSeenRetention)
		}
		for _, user := range offline {
			pipe.ZRem(ctx, onlinePrefix+user, instance)
			pipe.Set(ctx, lastSeenPrefix+user, seen, LastSeenRetention)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("write presence: %w", err)
	}
	return nil
}

// Lookup returns the presence of each user, in order, in one round trip. A
// user is online while a record's deadline is ahead. Without Redis it fails
// rather than report everyone offline.
func (s *Store) Lookup(ctx context.Context, userIDs []string) ([]Status, error) {
	if len(userIDs) > MaxLookup {
		return nil, ErrTooManyUsers
	}
	statuses := make([]Status, len(userIDs))
	if len(userIDs) == 0 {
		return statuses, nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	now := s.now()
	alive := "(" + strconv.FormatInt(now.UnixMilli(), 10)
	counts := make([]*redis.IntCmd, len(userIDs))
	seenKeys := make([]string, len(userIDs))
	var seen *redis.SliceCmd
	_, err := s.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, user := range userIDs {
			counts[i] = pipe.ZCount(ctx, onlinePrefix+user, alive, "+inf")
			seenKeys[i] = lastSeenPrefix + user
		}
		seen = pipe.MGet(ctx, seenKeys...)
		return nil
	})
	if err != nil {
		s.fails.Add(1)
		return nil, fmt.Errorf("read presence: %w", err)
	}
	s.lookups.Add(1)
	values := seen.Val()
	for i := range userIDs {
		statuses[i].Online = counts[i].Val() > 0
		if !statuses[i].Online && i < len(values) {
			statuses[i].LastSeen = lastSeen(values[i], now)
		}
	}
	return statuses, nil
}

// lastSeen parses a stored last-seen time; anything malformed or
// nonpositive is unknown. A time ahead of now, written by an instance whose
// clock runs ahead, is capped at now.
func lastSeen(value any, now time.Time) time.Time {
	text, ok := value.(string)
	if !ok {
		return time.Time{}
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	seconds = min(seconds, now.Truncate(LastSeenPrecision).Unix())
	return time.Unix(seconds, 0).UTC()
}

// Counts returns the lookups that succeeded and failed.
func (s *Store) Counts() (ok, failed uint64) {
	return s.lookups.Load(), s.fails.Load()
}
