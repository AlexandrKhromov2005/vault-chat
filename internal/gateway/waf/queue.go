package waf

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// grant is how a request's wait for an inspection slot ended.
type grant int

const (
	// granted: the request holds a slot and must release it.
	granted grant = iota
	// busy: no slot in time, or the queue of all sources was full.
	busy
	// sourceFull: its source already has as many requests waiting as it
	// may.
	sourceFull
)

// queue hands inspection slots to waiting requests one source at a time,
// so a source whose requests wait in a long line delays the request of
// another source by one turn, not by its whole line. It bounds how many
// requests wait: perSource for one source and total for all of them. When
// the queue is full, a request of a source with a shorter line takes the
// place of the newest request of the longest line, so filling the queue
// does not keep other sources out (docs/gateway/waf.md).
type queue struct {
	mu        sync.Mutex
	free      int // slots no request holds; nobody waits while free > 0
	waiting   int
	total     int
	perSource int
	sources   map[string]*line
	turns     list.List // of *line with a request waiting, next turn first
}

// line is the requests of one source waiting for a slot.
type line struct {
	source  string
	waiters list.List // of *waiter, oldest first
	turn    *list.Element
}

type waiter struct {
	ready   chan struct{} // closed when granted a slot or pushed out
	granted bool
	line    *line
	element *list.Element // nil once the waiter left its line
}

func newQueue(slots, total, perSource int) *queue {
	return &queue{
		free: max(1, slots), total: max(1, total), perSource: max(1, perSource),
		sources: map[string]*line{},
	}
}

// acquire takes a slot for a request of source, waiting up to wait.
func (q *queue) acquire(ctx context.Context, source string, wait time.Duration) grant {
	q.mu.Lock()
	if q.free > 0 {
		q.free--
		q.mu.Unlock()
		return granted
	}
	l := q.sources[source]
	length := 0
	if l != nil {
		length = l.waiters.Len()
	}
	if length >= q.perSource {
		q.mu.Unlock()
		return sourceFull
	}
	if q.waiting >= q.total {
		longest := q.longest()
		// This source stays shorter than the line it takes a place from.
		if longest.waiters.Len() <= length+1 {
			q.mu.Unlock()
			return busy
		}
		q.leave(longest.waiters.Back().Value.(*waiter))
	}
	if l == nil {
		l = &line{source: source}
		l.turn = q.turns.PushBack(l)
		q.sources[source] = l
	}
	w := &waiter{ready: make(chan struct{}), line: l}
	w.element = l.waiters.PushBack(w)
	q.waiting++
	q.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-w.ready:
	case <-timer.C:
	case <-ctx.Done():
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if w.granted {
		// Granted as the wait ended: the slot is the request's to release.
		return granted
	}
	if w.element != nil {
		q.leave(w)
	}
	return busy
}

// release gives the slot to the oldest request of the source whose turn it
// is, and moves that source to the end of the turns.
func (q *queue) release() {
	q.mu.Lock()
	defer q.mu.Unlock()
	next := q.turns.Front()
	if next == nil {
		q.free++
		return
	}
	l := next.Value.(*line)
	w := l.waiters.Front().Value.(*waiter)
	w.granted = true
	q.leave(w)
	if l.waiters.Len() > 0 {
		q.turns.MoveToBack(l.turn)
	}
}

// leave takes w out of its line and wakes it. A line left empty loses its
// turn.
func (q *queue) leave(w *waiter) {
	l := w.line
	l.waiters.Remove(w.element)
	w.element = nil
	close(w.ready)
	q.waiting--
	if l.waiters.Len() == 0 {
		q.turns.Remove(l.turn)
		delete(q.sources, l.source)
	}
}

// longest is the line with the most requests waiting. It runs only when
// the queue is full, over at most total lines.
func (q *queue) longest() *line {
	var longest *line
	for _, l := range q.sources {
		if longest == nil || l.waiters.Len() > longest.waiters.Len() {
			longest = l
		}
	}
	return longest
}
