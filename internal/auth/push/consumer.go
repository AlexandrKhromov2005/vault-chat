package push

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/eventbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
)

// ConsumerConfig tunes a Consumer; zero fields take the defaults.
type ConsumerConfig struct {
	// RetryDelays are the delays before the redeliveries of a signal that
	// failed temporarily, by the number of the failed delivery. A failure
	// of a later delivery terminates the signal; with pushbus.MaxDeliver
	// deliveries there are four delays.
	RetryDelays []time.Duration
	// Progress is how often a signal in work extends its acknowledgement
	// deadline, so that one waiting in the collapsing window or for a slow
	// provider is not redelivered. It must be well inside pushbus.AckWait.
	Progress time.Duration
}

// DefaultRetryDelays are the delays of ADR 0003: 5 s, 30 s, 2 min, 10 min.
var DefaultRetryDelays = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute}

const (
	defaultProgress = 10 * time.Second
	// fetchWait bounds a pull, and with it how long a stop waits.
	fetchWait    = time.Second
	capacityPoll = 100 * time.Millisecond
)

// HealthFreshness bounds how old a conclusive health observation may be.
// Older evidence is reported as unknown and is never treated as ready.
const HealthFreshness = 30 * time.Second

type evidenceStatus uint8

const (
	evidenceUnknown evidenceStatus = iota
	evidenceHealthy
	evidenceUnhealthy
)

func evidenceFresh(status evidenceStatus, observedAt, now time.Time) bool {
	if status == evidenceUnknown || observedAt.IsZero() {
		return false
	}
	age := now.Sub(observedAt)
	return age >= 0 && age <= HealthFreshness
}

// ConsumerHealth is a snapshot of pull health. Fresh means a conclusive pull
// result (success or error) is within HealthFreshness; Unknown means no
// conclusive result is current. Ready requires Run active and a fresh
// successful pull: an actual signal or a protocol-confirmed ErrNoMessages,
// never an ambiguous context deadline or timeout. Errors, stop and ambiguous
// results do not claim readiness.
type ConsumerHealth struct {
	Running     bool
	Ready       bool
	Fresh       bool
	Unknown     bool
	LastSuccess time.Time
}

type consumerHealthState struct {
	running       bool
	status        evidenceStatus
	observedAt    time.Time
	lastSuccess   time.Time
	lastIdleCheck time.Time
}

// Source yields stored signals; a jetstream.Consumer is one.
type Source interface {
	Next(opts ...jetstream.FetchOpt) (jetstream.Msg, error)
}

// idleVerifier gets independent authenticated broker evidence from the same
// declaring source. A timeout alone does not establish an empty healthy pull.
type idleVerifier interface {
	VerifyIdle(ctx context.Context) error
}

// Consumer feeds stored push signals to a Dispatcher and acknowledges each
// when all its recipients are handled (docs/adr/0003-push-signals-jetstream.md).
type Consumer struct {
	source Source
	d      *Dispatcher
	marks  Marks
	logger *slog.Logger
	cfg    ConsumerConfig
	now    func() time.Time

	mu     sync.Mutex
	inWork map[jetstream.Msg]struct{}

	healthMu sync.Mutex
	health   consumerHealthState

	received, acked, retried, terminated, exhausted, expired atomic.Uint64
	lastWarn                                                 atomic.Int64
}

// NewConsumer binds a source of signals to d. Marks are the same store d
// records into.
func NewConsumer(source Source, d *Dispatcher, marks Marks, logger *slog.Logger, cfg ConsumerConfig) *Consumer {
	if len(cfg.RetryDelays) == 0 {
		cfg.RetryDelays = DefaultRetryDelays
	}
	if cfg.Progress <= 0 {
		cfg.Progress = defaultProgress
	}
	return &Consumer{source: source, d: d, marks: marks, logger: logger, cfg: cfg, now: time.Now, inWork: map[jetstream.Msg]struct{}{}}
}

// Run fetches signals until ctx ends. A signal is fetched only when the
// dispatcher has room for all its recipients and fewer than
// pushbus.MaxAckPending are in work. On return, the signals still in work
// are given back for immediate redelivery; recipients already handled keep
// their marks.
func (c *Consumer) Run(ctx context.Context) {
	// Progress has its own ticker: a pull takes about as long as fetchWait
	// whatever it is given, and must not delay the extensions.
	var progress sync.WaitGroup
	progressCtx, stopProgress := context.WithCancel(ctx)
	progress.Go(func() {
		tick := time.NewTicker(c.cfg.Progress)
		defer tick.Stop()
		for {
			select {
			case <-progressCtx.Done():
				return
			case <-tick.C:
				c.progress()
			}
		}
	})
	defer func() {
		stopProgress()
		progress.Wait()
		c.giveBack()
	}()
	c.markRunning()
	defer c.markStopped()
	for ctx.Err() == nil {
		if c.d.Free() < eventbus.MaxPushSignalRecipients || c.working() >= pushbus.MaxAckPending {
			select {
			case <-ctx.Done():
			case <-time.After(capacityPoll):
			}
			continue
		}
		msg, err := c.source.Next(jetstream.FetchMaxWait(fetchWait))
		if err == nil && msg == nil {
			err = errors.New("push source returned no message without a protocol result")
		}
		c.observePullResult(ctx, err)
		if err != nil {
			if !errors.Is(err, jetstream.ErrNoMessages) && !errors.Is(err, context.DeadlineExceeded) {
				c.warn(ctx, "fetch push signal failed", err)
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
				}
			}
			continue
		}
		c.handle(ctx, msg)
	}
}

// markRunning starts a new run with no pull evidence yet.
func (c *Consumer) markRunning() {
	c.healthMu.Lock()
	c.health = consumerHealthState{running: true}
	c.healthMu.Unlock()
}

// markStopped clears all current evidence: a stopped consumer is unknown and
// never ready.
func (c *Consumer) markStopped() {
	c.healthMu.Lock()
	c.health = consumerHealthState{}
	c.healthMu.Unlock()
}

// pullHealth classifies one pull result. Only a real signal (err == nil) or an
// unambiguous protocol ErrNoMessages is a successful observation. Context
// deadlines, cancellations and timeouts are ambiguous and unknown; other
// errors are conclusive failures.
func pullHealth(err error) evidenceStatus {
	if err == nil {
		return evidenceHealthy
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, nats.ErrTimeout) {
		return evidenceUnknown
	}
	if errors.Is(err, jetstream.ErrNoMessages) {
		return evidenceHealthy
	}
	return evidenceUnhealthy
}

// observePullResult keeps idle streams from becoming permanently ambiguous:
// nats.go Next folds its no-message replies and local expiry into ErrTimeout.
// On that exact ambiguous result we require an independent fresh authenticated
// ConsumerInfo response from the same source, confirming an empty consumer.
// This is loop/broker health, not proof of delivery. Queries are bounded and
// limited to one per five seconds; a conclusive error clears positive evidence.
func (c *Consumer) observePullResult(ctx context.Context, err error) {
	if !errors.Is(err, nats.ErrTimeout) || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		c.observePull(err)
		return
	}
	source, ok := c.source.(idleVerifier)
	if !ok {
		c.observePull(err)
		return
	}
	c.healthMu.Lock()
	now := c.now()
	recent := evidenceFresh(c.health.status, c.health.observedAt, now) &&
		c.health.status == evidenceHealthy && now.Sub(c.health.observedAt) < 5*time.Second
	sinceCheck := now.Sub(c.health.lastIdleCheck)
	throttled := !c.health.lastIdleCheck.IsZero() && sinceCheck >= 0 && sinceCheck < 5*time.Second
	if !recent && !throttled {
		c.health.lastIdleCheck = now
	}
	c.healthMu.Unlock()
	if recent || throttled {
		return // Preserve only the existing evidence; never extend its time.
	}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if checkErr := source.VerifyIdle(checkCtx); checkErr != nil || checkCtx.Err() != nil {
		c.observePull(err)
		return
	}
	c.observePull(nil) // Positive authenticated idle check, not a successful message delivery.
}

func (c *Consumer) observePull(err error) {
	status := pullHealth(err)
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	if !c.health.running {
		return
	}
	now := c.now()
	c.health.status = status
	c.health.observedAt = now
	if status == evidenceHealthy {
		c.health.lastSuccess = now
	} else {
		c.health.lastSuccess = time.Time{}
	}
}

// Health reports pull health using the consumer's injected clock.
func (c *Consumer) Health() ConsumerHealth {
	return c.HealthAt(c.now())
}

// HealthAt is pure: it evaluates a synchronized snapshot at now without side
// effects. Stale evidence becomes unknown, never healthy.
func (c *Consumer) HealthAt(now time.Time) ConsumerHealth {
	c.healthMu.Lock()
	state := c.health
	c.healthMu.Unlock()
	fresh := evidenceFresh(state.status, state.observedAt, now)
	return ConsumerHealth{
		Running:     state.running,
		Ready:       state.running && state.status == evidenceHealthy && fresh,
		Fresh:       fresh,
		Unknown:     !fresh,
		LastSuccess: state.lastSuccess,
	}
}

func (c *Consumer) working() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.inWork)
}

// handle checks one stored signal and hands its unhandled recipients to the
// dispatcher. Anyone with publish permission could have written it.
func (c *Consumer) handle(ctx context.Context, msg jetstream.Msg) {
	c.received.Add(1)
	meta, err := msg.Metadata()
	if err != nil {
		c.terminate(ctx, msg, "push signal without metadata terminated")
		return
	}
	id := first(msg.Headers().Values(jetstream.MsgIDHeader))
	signal, err := eventbus.DecodePushSignal(msg.Data())
	if err != nil || !pushbus.ValidSignalID(id) {
		c.d.malformed.Add(1)
		c.terminate(ctx, msg, "malformed push signal terminated")
		return
	}
	expires := meta.Timestamp.Add(pushbus.MaxAge)
	if !c.now().Before(expires) {
		c.expired.Add(1)
		c.ack(ctx, msg)
		return
	}
	users, err := c.marks.UnmarkedPushRecipients(ctx, id, signal.UserIDs)
	if err != nil {
		c.warn(ctx, "load push marks failed", err)
		c.retry(ctx, msg, meta)
		return
	}
	if len(users) == 0 {
		c.ack(ctx, msg)
		return
	}
	c.mu.Lock()
	c.inWork[msg] = struct{}{}
	c.mu.Unlock()
	c.d.Submit(&Delivery{ID: id, RoomID: signal.RoomID, UserIDs: users, Expires: expires, Done: func(retry bool) {
		c.mu.Lock()
		_, ok := c.inWork[msg]
		delete(c.inWork, msg)
		c.mu.Unlock()
		if !ok {
			return // given back on shutdown
		}
		if retry {
			c.retry(ctx, msg, meta)
			return
		}
		c.ack(ctx, msg)
	}})
}

func first(values []string) string {
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func (c *Consumer) ack(ctx context.Context, msg jetstream.Msg) {
	if err := msg.Ack(); err != nil {
		// Redelivered after AckWait; the marks make it a no-op.
		c.warn(ctx, "acknowledge push signal failed", err)
		return
	}
	c.acked.Add(1)
}

// retry returns a signal after the delay for its delivery number, or
// terminates it after the last delivery.
func (c *Consumer) retry(ctx context.Context, msg jetstream.Msg, meta *jetstream.MsgMetadata) {
	n := int(meta.NumDelivered)
	if n < 1 || n > len(c.cfg.RetryDelays) {
		c.exhausted.Add(1)
		c.terminate(ctx, msg, "push signal exhausted its deliveries")
		return
	}
	if err := msg.NakWithDelay(c.cfg.RetryDelays[n-1]); err != nil {
		c.warn(ctx, "return push signal failed", err)
		return
	}
	c.retried.Add(1)
}

func (c *Consumer) terminate(ctx context.Context, msg jetstream.Msg, reason string) {
	if err := msg.Term(); err != nil {
		c.warn(ctx, "terminate push signal failed", err)
		return
	}
	total := c.terminated.Add(1)
	if c.throttled() {
		return
	}
	c.logger.WarnContext(ctx, reason, "terminated_total", total)
}

// progress extends the acknowledgement deadline of every signal in work.
func (c *Consumer) progress() {
	c.mu.Lock()
	msgs := make([]jetstream.Msg, 0, len(c.inWork))
	for msg := range c.inWork {
		msgs = append(msgs, msg)
	}
	c.mu.Unlock()
	for _, msg := range msgs {
		_ = msg.InProgress()
	}
}

// giveBack returns the signals in work at once, so that the next run
// delivers them without waiting for AckWait.
func (c *Consumer) giveBack() {
	c.mu.Lock()
	msgs := make([]jetstream.Msg, 0, len(c.inWork))
	for msg := range c.inWork {
		msgs = append(msgs, msg)
	}
	clear(c.inWork)
	c.mu.Unlock()
	for _, msg := range msgs {
		_ = msg.NakWithDelay(0)
	}
}

func (c *Consumer) warn(ctx context.Context, message string, err error) {
	if c.throttled() {
		return
	}
	c.logger.WarnContext(ctx, message, "error", err)
}

func (c *Consumer) throttled() bool {
	now := c.now().UnixNano()
	last := c.lastWarn.Load()
	return (last != 0 && now-last < int64(warnInterval)) || !c.lastWarn.CompareAndSwap(last, now)
}

// ConsumerStats counts deliveries of stored signals since start and their
// outcomes: Exhausted ones were terminated after their last delivery,
// Expired ones acknowledged unsent after their hour.
type ConsumerStats struct {
	InWork                                                   int
	Received, Acked, Retried, Terminated, Exhausted, Expired uint64
}

// Stats returns counters since start.
func (c *Consumer) Stats() ConsumerStats {
	return ConsumerStats{InWork: c.working(), Received: c.received.Load(), Acked: c.acked.Load(), Retried: c.retried.Load(), Terminated: c.terminated.Load(),
		Exhausted: c.exhausted.Load(), Expired: c.expired.Load()}
}
