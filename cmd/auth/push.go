package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/redis/go-redis/v9"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/push"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/config"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/telemetry"
)

// startPush runs the push dispatcher and the consumer of the signal stream
// when FCM credentials are configured (docs/push.md). The broker is not a
// startup dependency: the connection and the declaration of the stream
// keep retrying. The returned function stops the dispatcher, JetStream consumer
// and Redis Calls subscription, gives back signals in work and waits for sends
// in progress, at most 15 seconds.
func startPush(ctx context.Context, cfg *config.Config, sessions *repository.SessionRepository, redisClient *redis.Client, rpcTLS *rpctls.Config,
	metrics *telemetry.Metrics, logger *slog.Logger) (func(), error) {
	if cfg.PushFCMCredentialsFile == "" {
		logger.Info("push notifications disabled")
		return func() {}, nil
	}
	replicas := cfg.PushBrokerReplicas
	if replicas == 0 {
		replicas = 1
	}
	if replicas != 1 && replicas != 3 {
		return nil, errors.New("AUTH_PUSH_NATS_REPLICAS must be 1 or 3")
	}
	data, err := privateFile(cfg.PushFCMCredentialsFile, push.MaxCredentialsBytes)
	if err != nil {
		return nil, errors.New("AUTH_PUSH_FCM_CREDENTIALS_FILE must be a private readable file")
	}
	provider, err := push.NewFCM(data)
	clear(data)
	if err != nil {
		return nil, fmt.Errorf("AUTH_PUSH_FCM_CREDENTIALS_FILE: %w", err)
	}
	conn, err := pushbus.Connect(cfg.PushBrokerURL, "auth", rpcTLS, logger)
	if err != nil {
		return nil, err
	}
	js, err := jetstream.New(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("push signal broker: %w", err)
	}
	dispatcher := push.NewDispatcher(provider, sessions, sessions, logger, push.Config{})
	consumer := push.NewConsumer(push.NewDeclaringSourceWithReplicas(js, replicas), dispatcher, sessions, logger, push.ConsumerConfig{})
	stream := watchStream(ctx, js, conn.IsConnected, logger)
	registerPushMetrics(metrics, dispatcher, provider, consumer)
	metrics.Gauge("vault_push_stream_pending", "Push signals stored and not yet delivered to Auth, -1 when unknown.", func() float64 { return float64(stream.pending.Load()) })
	metrics.Gauge("vault_push_stream_ack_pending", "Push signals delivered to Auth and not yet acknowledged, -1 when unknown.", func() float64 { return float64(stream.ackPending.Load()) })
	registerStreamHealthMetrics(metrics, stream)

	runCtx, cancel := context.WithCancel(ctx)
	var running sync.WaitGroup
	running.Go(func() { dispatcher.Run(runCtx) })
	running.Go(func() { consumer.Run(runCtx) })
	running.Go(func() {
		// Calls hints remain best effort; Redis reconnects are retried forever.
		for runCtx.Err() == nil {
			if err := push.Subscribe(runCtx, redisClient, dispatcher, logger); err != nil && runCtx.Err() == nil {
				logger.Warn("Calls push subscription failed", "error", err)
			}
			select {
			case <-runCtx.Done():
			case <-time.After(time.Second):
			}
		}
	})
	running.Go(func() { push.CleanMarks(runCtx, sessions, time.Minute, logger) })
	logger.Info("push notifications enabled", "provider", "fcm")
	return func() {
		cancel()
		done := make(chan struct{})
		go func() { running.Wait(); close(done) }()
		workersStopped := false
		select {
		case <-done:
			workersStopped = true
		case <-time.After(15 * time.Second):
		}
		// Send acknowledgements and NAKs before close. On ordinary shutdown,
		// nonzero pending work remains in JetStream; never claim it drained.
		flushOK := conn.FlushTimeout(2*time.Second) == nil
		var finalInfo *jetstream.ConsumerInfo
		if workersStopped && flushOK {
			// The signal context is already canceled. A fresh bounded request
			// is necessary; the stopped metrics watcher is not evidence.
			infoCtx, stopInfo := context.WithTimeout(context.Background(), 2*time.Second)
			finalInfo, _ = consumerInfo(infoCtx, js)
			stopInfo()
		}
		emitAuthPushShutdown(logger, ctx.Err() != nil, workersStopped, flushOK,
			dispatcher.Stats(), consumer.Stats(), finalInfo, provider.Health())
		conn.Close()
	}, nil
}

// emitAuthPushShutdown is deliberately not a broker migration authorization.
// A clean application receipt is only a local component of the later operator
// proof (exact Pod, exit status, counter comparison and direct broker zero).
func emitAuthPushShutdown(logger *slog.Logger, shutdownRequested, workersStopped, flushOK bool,
	d push.Stats, c push.ConsumerStats, info *jetstream.ConsumerInfo, provider push.ProviderHealth) {
	known := info != nil && info.Stream == pushbus.StreamName && info.Name == pushbus.ConsumerName &&
		info.NumAckPending >= 0 && info.NumRedelivered >= 0 && info.NumPending <= uint64(^uint64(0)>>1)
	pending, ackPending, redelivered := int64(-1), int64(-1), int64(-1)
	if known {
		pending, ackPending, redelivered = int64(info.NumPending), int64(info.NumAckPending), int64(info.NumRedelivered)
	}
	drained := shutdownRequested && workersStopped && flushOK && known && d.Pending == 0 && c.InWork == 0 &&
		pending == 0 && ackPending == 0 && redelivered == 0
	lastSuccess := int64(0)
	if !provider.LastSuccess.IsZero() {
		lastSuccess = provider.LastSuccess.UnixNano()
	}
	attrs := []any{"receipt_version", 2, "sent_total", d.Sent,
		"provider_last_success_unix_nanos", lastSuccess, "shutdown_requested", shutdownRequested,
		"workers_stopped", workersStopped, "broker_flush_ok", flushOK, "broker_info_verified", known,
		"dispatcher_pending", d.Pending, "consumer_in_work", c.InWork,
		"stream_pending", pending, "stream_ack_pending", ackPending, "stream_redelivered", redelivered,
		"failed_total", d.Failed, "dropped_total", d.Dropped, "invalid_tokens_total", d.Invalid,
		"malformed_total", d.Malformed, "skipped_total", d.Skipped, "expired_total", d.Expired,
		"deliveries_total", c.Received, "acked_total", c.Acked, "retried_total", c.Retried,
		"terminated_total", c.Terminated, "exhausted_total", c.Exhausted, "consumer_expired_total", c.Expired}
	if drained {
		logger.Info("auth push workers drained", attrs...)
	} else {
		logger.Warn("auth push workers not drained", attrs...)
	}
}

func registerPushMetrics(metrics *telemetry.Metrics, dispatcher *push.Dispatcher, provider *push.FCM, consumer *push.Consumer) {
	stats := func(f func(push.Stats) float64) func() float64 {
		return func() float64 { return f(dispatcher.Stats()) }
	}
	metrics.Gauge("vault_push_pending", "User and room pairs waiting in the push collapsing window.", stats(func(s push.Stats) float64 { return float64(s.Pending) }))
	metrics.Counter("vault_push_sent_total", "Push messages accepted by the provider.", stats(func(s push.Stats) float64 { return float64(s.Sent) }))
	metrics.Counter("vault_push_failures_total", "Push sends, token loads or marks that failed.", stats(func(s push.Stats) float64 { return float64(s.Failed) }))
	metrics.Counter("vault_push_dropped_total", "Recipients refused because too many pairs were pending; their signal is retried.", stats(func(s push.Stats) float64 { return float64(s.Dropped) }))
	metrics.Counter("vault_push_invalid_tokens_total", "Device tokens deleted after the provider rejected them.", stats(func(s push.Stats) float64 { return float64(s.Invalid) }))
	metrics.Counter("vault_push_malformed_signals_total", "Push signals terminated as malformed.", stats(func(s push.Stats) float64 { return float64(s.Malformed) }))
	metrics.Counter("vault_push_skipped_total", "Push sends not started because the device left an active login meanwhile.", stats(func(s push.Stats) float64 { return float64(s.Skipped) }))
	metrics.Counter("vault_push_expired_total", "Pushes not sent because their signals were older than an hour.", stats(func(s push.Stats) float64 { return float64(s.Expired) }))
	providerHealth := func() push.ProviderHealth { return provider.Health() }
	metrics.Gauge("vault_push_provider_ready", "1 only when the latest FCM Send result was HTTP 200 within the health freshness bound; 0 otherwise. Provider acceptance only, not device delivery or an end-to-end guarantee.", func() float64 { return boolMetric(providerHealth().Ready) })
	metrics.Gauge("vault_push_provider_fresh", "1 when a conclusive FCM Send result (HTTP 200 or failure) is within the health freshness bound; 0 when unobserved or stale.", func() float64 { return boolMetric(providerHealth().Fresh) })
	metrics.Gauge("vault_push_provider_unknown", "1 when FCM provider health has no conclusive current Send result: initial, idle/stale, or no Send observed; 0 otherwise.", func() float64 { return boolMetric(providerHealth().Unknown) })
	metrics.Gauge("vault_push_provider_last_success_timestamp_seconds", "Unix seconds of the latest FCM Send HTTP 200 not invalidated by a later failure; 0 when none.", func() float64 { return timestampMetric(providerHealth().LastSuccess) })
	consumed := func(f func(push.ConsumerStats) float64) func() float64 {
		return func() float64 { return f(consumer.Stats()) }
	}
	metrics.Gauge("vault_push_signals_in_work", "Push signals Auth holds unacknowledged.", consumed(func(s push.ConsumerStats) float64 { return float64(s.InWork) }))
	metrics.Counter("vault_push_signal_deliveries_total", "Deliveries of push signals from the stream, redeliveries included.", consumed(func(s push.ConsumerStats) float64 { return float64(s.Received) }))
	metrics.Counter("vault_push_signals_acked_total", "Push signals acknowledged: every recipient handled.", consumed(func(s push.ConsumerStats) float64 { return float64(s.Acked) }))
	metrics.Counter("vault_push_signals_retried_total", "Push signals returned for a delayed redelivery after a temporary failure.", consumed(func(s push.ConsumerStats) float64 { return float64(s.Retried) }))
	metrics.Counter("vault_push_signals_terminated_total", "Push signals terminated: malformed or out of deliveries.", consumed(func(s push.ConsumerStats) float64 { return float64(s.Terminated) }))
	metrics.Counter("vault_push_signals_expired_total", "Push signals discarded by the consumer after their maximum age.", consumed(func(s push.ConsumerStats) float64 { return float64(s.Expired) }))
	metrics.Counter("vault_push_signals_exhausted_total", "Push signals terminated after their last delivery failed.", consumed(func(s push.ConsumerStats) float64 { return float64(s.Exhausted) }))
	consumerHealth := func() push.ConsumerHealth { return consumer.Health() }
	metrics.Gauge("vault_push_consumer_running", "1 while the push consumer Run loop is active; 0 otherwise.", func() float64 { return boolMetric(consumerHealth().Running) })
	metrics.Gauge("vault_push_consumer_ready", "1 only when the push consumer is running and its latest actual signal, protocol-confirmed no-message pull or independently verified empty consumer is fresh; 0 otherwise.", func() float64 { return boolMetric(consumerHealth().Ready) })
	metrics.Gauge("vault_push_consumer_fresh", "1 when a conclusive push consumer pull result (success or error) is within the health freshness bound; 0 when unobserved, ambiguous or stale.", func() float64 { return boolMetric(consumerHealth().Fresh) })
	metrics.Gauge("vault_push_consumer_unknown", "1 when push consumer pull health is unknown: initial, stopped, ambiguous timeout, or older than the health freshness bound; 0 otherwise.", func() float64 { return boolMetric(consumerHealth().Unknown) })
	metrics.Gauge("vault_push_consumer_last_success_timestamp_seconds", "Unix seconds of the latest confirmed signal or independently verified idle observation not invalidated by a later error, stop or ambiguous result; 0 when none.", func() float64 { return timestampMetric(consumerHealth().LastSuccess) })
}

func registerStreamHealthMetrics(metrics *telemetry.Metrics, stream *streamState) {
	brokerHealth := func() BrokerHealth { return stream.Health() }
	metrics.Gauge("vault_push_broker_consumer_info_ready", "1 only when a fresh broker ConsumerInfo fetch succeeded within the health freshness bound; 0 otherwise.", func() float64 { return boolMetric(brokerHealth().ConsumerInfoReady) })
	metrics.Gauge("vault_push_broker_consumer_info_fresh", "1 when the latest broker ConsumerInfo fetch result (success or error) is within the health freshness bound; 0 when unobserved or stale.", func() float64 { return boolMetric(brokerHealth().ConsumerInfoFresh) })
	metrics.Gauge("vault_push_broker_consumer_info_unknown", "1 when broker ConsumerInfo health is unknown: initial, stopped, or older than the health freshness bound; 0 otherwise.", func() float64 { return boolMetric(brokerHealth().ConsumerInfoUnknown) })
	metrics.Gauge("vault_push_broker_consumer_info_last_success_timestamp_seconds", "Unix seconds of the latest successful broker ConsumerInfo fetch not invalidated by a later error, stop or stale observation; 0 when none.", func() float64 { return timestampMetric(brokerHealth().ConsumerInfoLastSuccess) })
	metrics.Gauge("vault_push_broker_connection_ready", "1 only when the broker connection was observed connected within the health freshness bound; 0 otherwise.", func() float64 { return boolMetric(brokerHealth().ConnectionReady) })
	metrics.Gauge("vault_push_broker_connection_fresh", "1 when the latest broker connection observation is within the health freshness bound; 0 when unobserved or stale.", func() float64 { return boolMetric(brokerHealth().ConnectionFresh) })
	metrics.Gauge("vault_push_broker_connection_unknown", "1 when broker connection health is unknown: initial, stopped, or older than the health freshness bound; 0 otherwise.", func() float64 { return boolMetric(brokerHealth().ConnectionUnknown) })
	metrics.Gauge("vault_push_broker_connection_last_success_timestamp_seconds", "Unix seconds of the latest connected broker observation not invalidated by a later disconnected observation or stop; 0 when none.", func() float64 { return timestampMetric(brokerHealth().ConnectionLastSuccess) })
}

func boolMetric(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func timestampMetric(value time.Time) float64 {
	if value.IsZero() {
		return 0
	}
	return float64(value.UnixNano()) / float64(time.Second)
}

// streamState is the consumer's view of the stream, refreshed in the
// background so that a scrape never waits for the broker. -1 means unknown.
// Broker ConsumerInfo and connection state are tracked independently with
// bounded freshness; neither is inferred from the other or from queue counts.
type streamState struct {
	pending, ackPending atomic.Int64

	now        func() time.Time
	mu         sync.Mutex
	info       brokerEvidence
	connection brokerEvidence
}

type brokerEvidence struct {
	observed    bool
	healthy     bool
	observedAt  time.Time
	lastSuccess time.Time
}

func newStreamState(now func() time.Time) *streamState {
	if now == nil {
		now = time.Now
	}
	state := &streamState{now: now}
	state.pending.Store(-1)
	state.ackPending.Store(-1)
	return state
}

// BrokerHealth is the independent freshness/readiness view of broker evidence.
// Ready is true only for a healthy, fresh observation; Fresh is true for any
// conclusive fresh observation (success or failure); Unknown is true when the
// evidence is initial, stopped or stale. Queue counts are not health.
type BrokerHealth struct {
	ConsumerInfoReady       bool
	ConsumerInfoFresh       bool
	ConsumerInfoUnknown     bool
	ConsumerInfoLastSuccess time.Time
	ConnectionReady         bool
	ConnectionFresh         bool
	ConnectionUnknown       bool
	ConnectionLastSuccess   time.Time
}

func evidenceHealth(evidence brokerEvidence, now time.Time) (ready, fresh, unknown bool) {
	if !evidence.observed || evidence.observedAt.IsZero() {
		return false, false, true
	}
	age := now.Sub(evidence.observedAt)
	if age < 0 || age > push.HealthFreshness {
		return false, false, true
	}
	return evidence.healthy, true, false
}

func (s *streamState) observeInfo(info *jetstream.ConsumerInfo, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if err != nil || info == nil {
		s.pending.Store(-1)
		s.ackPending.Store(-1)
		s.info = brokerEvidence{observed: true, observedAt: now}
		return
	}
	s.pending.Store(int64(info.NumPending))
	s.ackPending.Store(int64(info.NumAckPending))
	s.info = brokerEvidence{observed: true, healthy: true, observedAt: now, lastSuccess: now}
}

func (s *streamState) observeConnection(connected bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.connection = brokerEvidence{observed: true, healthy: connected, observedAt: now}
	if connected {
		s.connection.lastSuccess = now
	}
}

func (s *streamState) stop() {
	s.mu.Lock()
	s.info = brokerEvidence{}
	s.connection = brokerEvidence{}
	s.pending.Store(-1)
	s.ackPending.Store(-1)
	s.mu.Unlock()
}

// Health reports broker health using the state's injected clock.
func (s *streamState) Health() BrokerHealth {
	return s.HealthAt(s.now())
}

// HealthAt is pure: it evaluates a synchronized snapshot at now without side
// effects. Stale evidence becomes unknown, never healthy.
func (s *streamState) HealthAt(now time.Time) BrokerHealth {
	s.mu.Lock()
	info, connection := s.info, s.connection
	s.mu.Unlock()
	infoReady, infoFresh, infoUnknown := evidenceHealth(info, now)
	connectionReady, connectionFresh, connectionUnknown := evidenceHealth(connection, now)
	return BrokerHealth{
		ConsumerInfoReady: infoReady, ConsumerInfoFresh: infoFresh, ConsumerInfoUnknown: infoUnknown,
		ConsumerInfoLastSuccess: info.lastSuccess,
		ConnectionReady:         connectionReady, ConnectionFresh: connectionFresh, ConnectionUnknown: connectionUnknown,
		ConnectionLastSuccess: connection.lastSuccess,
	}
}

func watchStream(ctx context.Context, js jetstream.JetStream, connected func() bool, logger *slog.Logger) *streamState {
	state := newStreamState(time.Now)
	go watchStreamLoop(ctx, state, 15*time.Second, func(ctx context.Context) (*jetstream.ConsumerInfo, error) {
		return consumerInfo(ctx, js)
	}, connected, logger)
	return state
}

func watchStreamLoop(ctx context.Context, state *streamState, refresh time.Duration,
	readInfo func(context.Context) (*jetstream.ConsumerInfo, error), connected func() bool, logger *slog.Logger) {
	defer state.stop()
	tick := time.NewTicker(refresh)
	defer tick.Stop()
	for {
		infoCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		info, err := readInfo(infoCtx)
		cancel()
		state.observeInfo(info, err)
		isConnected := false
		if connected != nil {
			isConnected = connected()
		}
		state.observeConnection(isConnected)
		if err != nil && ctx.Err() == nil {
			logger.Debug("push signal stream state unavailable", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func consumerInfo(ctx context.Context, js jetstream.JetStream) (*jetstream.ConsumerInfo, error) {
	consumer, err := js.Consumer(ctx, pushbus.StreamName, pushbus.ConsumerName)
	if err != nil {
		return nil, err
	}
	if consumer == nil {
		return nil, errors.New("push signal consumer missing")
	}
	info, err := consumer.Info(ctx)
	if err != nil {
		return nil, err
	}
	if info == nil || info.Stream != pushbus.StreamName || info.Name != pushbus.ConsumerName ||
		info.Config.FilterSubject != pushbus.Subject || info.NumAckPending < 0 || info.NumRedelivered < 0 {
		return nil, errors.New("push signal consumer info missing or inconsistent")
	}
	return info, nil
}
