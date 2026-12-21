package waf

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// wait starts a request of source that waits for a slot for up to a minute
// and returns once it waits, with how its wait ends.
func wait(ctx context.Context, t *testing.T, q *queue, source string) <-chan grant {
	t.Helper()
	before := length(q, source)
	done := make(chan grant, 1)
	go func() { done <- q.acquire(ctx, source, time.Minute) }()
	require.Eventually(t, func() bool { return length(q, source) > before }, time.Second, time.Millisecond)
	return done
}

func length(q *queue, source string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if l := q.sources[source]; l != nil {
		return l.waiters.Len()
	}
	return 0
}

func waiting(q *queue) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.waiting
}

func TestQueueGivesTurnsBySource(t *testing.T) {
	q := newQueue(1, 16, 16)
	ctx := context.Background()
	require.Equal(t, granted, q.acquire(ctx, "held", time.Second))

	type request struct {
		name string
		done <-chan grant
	}
	var requests []request
	for _, source := range []string{"a", "a", "a", "b", "c"} {
		requests = append(requests, request{source, wait(ctx, t, q, source)})
	}
	// Each source gets a turn before a source gets its second.
	var order []string
	for range requests {
		q.release()
		got := ""
		for got == "" {
			for i, r := range requests {
				select {
				case g := <-r.done:
					require.Equal(t, granted, g)
					got = r.name
					requests[i].done = nil
				default:
				}
			}
		}
		order = append(order, got)
	}
	require.Equal(t, []string{"a", "b", "c", "a", "a"}, order)
	q.release()
	require.Equal(t, 1, q.free, "the last release frees the slot")
	require.Empty(t, q.sources)
	require.Zero(t, q.turns.Len())
}

func TestQueueBoundsTheRequestsOfOneSource(t *testing.T) {
	q := newQueue(1, 16, 2)
	ctx := context.Background()
	require.Equal(t, granted, q.acquire(ctx, "a", time.Second))
	first, second := wait(ctx, t, q, "a"), wait(ctx, t, q, "a")
	require.Equal(t, sourceFull, q.acquire(ctx, "a", time.Minute), "refused at once, not queued")
	other := wait(ctx, t, q, "b")
	for range 3 {
		q.release()
	}
	for _, done := range []<-chan grant{first, other, second} {
		require.Equal(t, granted, <-done)
	}
}

// A full queue makes room for a source with a shorter line by pushing out
// the newest request of the longest line, so filling it does not keep other
// sources out.
func TestFullQueuePushesOutTheLongestLine(t *testing.T) {
	q := newQueue(1, 4, 8)
	ctx := context.Background()
	require.Equal(t, granted, q.acquire(ctx, "held", time.Second))
	var long []<-chan grant
	for range 4 {
		long = append(long, wait(ctx, t, q, "a"))
	}
	require.Equal(t, busy, q.acquire(ctx, "a", time.Minute), "the longest line cannot push out its own")

	user := wait(ctx, t, q, "b")
	require.Equal(t, busy, <-long[3], "the newest of the longest line left")
	require.Equal(t, 4, waiting(q))

	// With lines of 2 and 2, b cannot take a place from a line no longer
	// than its own would be.
	second := wait(ctx, t, q, "b")
	require.Equal(t, busy, <-long[2])
	require.Equal(t, busy, q.acquire(ctx, "b", time.Minute))

	q.release()
	require.Equal(t, granted, <-long[0])
	q.release()
	require.Equal(t, granted, <-user, "b waits one turn, not the line of a")
	q.release()
	require.Equal(t, granted, <-long[1])
	q.release()
	require.Equal(t, granted, <-second)
}

func TestQueueWaitEnds(t *testing.T) {
	q := newQueue(1, 16, 16)
	require.Equal(t, granted, q.acquire(context.Background(), "held", time.Second))

	start := time.Now()
	require.Equal(t, busy, q.acquire(context.Background(), "a", 20*time.Millisecond))
	require.GreaterOrEqual(t, time.Since(start), 20*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	gone := wait(ctx, t, q, "a")
	cancel()
	require.Equal(t, busy, <-gone)

	// Requests that stopped waiting leave nothing behind, and the slot goes
	// back free.
	require.Zero(t, waiting(q))
	require.Empty(t, q.sources)
	q.release()
	require.Equal(t, 1, q.free)
	require.Equal(t, granted, q.acquire(context.Background(), "a", 0))
}
