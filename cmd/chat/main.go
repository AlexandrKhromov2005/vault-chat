// Command chat runs the authenticated Vault Chat room service.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	mediav1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/media/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/events"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	chatmedia "github.com/AlexandrKhromov2005/vault-chat/internal/chat/media"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/config"
	sharedlogger "github.com/AlexandrKhromov2005/vault-chat/internal/shared/logger"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/telemetry"
)

func main() {
	if err := run(); err != nil {
		slog.Error("chat service failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadChat()
	if err != nil {
		return fmt.Errorf("load chat config: %w", err)
	}
	logger := sharedlogger.New(cfg.LogLevel)
	slog.SetDefault(logger)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	metrics := telemetry.New("chat")
	stopMetrics, err := metrics.Listen(ctx, os.Getenv("CHAT_METRICS_ADDR"))
	if err != nil {
		return fmt.Errorf("listen metrics: %w", err)
	}
	defer stopMetrics()
	rpcTLS, err := rpctls.Load("chat")
	if err != nil {
		return fmt.Errorf("configure RPC TLS: %w", err)
	}
	metrics.Gauge("vault_rpc_mtls_enabled", "Whether internal RPC requires mutual TLS.", func() float64 {
		if rpcTLS.Enabled() {
			return 1
		}
		return 0
	})
	metrics.Gauge("vault_rpc_certificate_not_after_timestamp_seconds", "Loaded internal certificate expiry; zero if mTLS is off.", rpcTLS.CertificateExpiry)
	startup, cancel := context.WithTimeout(ctx, cfg.RequestTimeout)
	defer cancel()
	pool, err := pgxpool.New(startup, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("create chat database pool: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(startup); err != nil {
		return fmt.Errorf("connect chat database: %w", err)
	}
	// Each client pins the expected service identity when mTLS is enabled.
	authConn, err := rpcTLS.Dial(cfg.AuthGRPCAddr, "auth")
	if err != nil {
		return fmt.Errorf("create chat auth client: %w", err)
	}
	defer func() { _ = authConn.Close() }()
	listener, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		return fmt.Errorf("listen chat: %w", err)
	}
	defer func() { _ = listener.Close() }()
	// Redis is not a startup or readiness dependency: publishing is best effort
	// and clients recover missed events through catch-up.
	redisClient := events.NewRedisClient(cfg.RedisAddr, cfg.RedisPassword)
	defer func() { _ = redisClient.Close() }()
	eventOptions := []events.Option{events.WithQueueSize(cfg.EventQueueSize), events.WithPublishTimeout(cfg.EventPublishTimeout)}
	if cfg.PushBrokerURL != "" {
		// Like Redis, the broker is not a startup or readiness dependency:
		// the connection keeps retrying and signals meanwhile are counted
		// lost. It needs mTLS; there is no plaintext fallback.
		conn, err := pushbus.Connect(cfg.PushBrokerURL, "chat", rpcTLS, logger)
		if err != nil {
			return fmt.Errorf("configure push signals: %w", err)
		}
		// Closed after the publisher below has drained.
		defer conn.Close()
		signals, err := pushbus.NewPublisher(conn)
		if err != nil {
			return fmt.Errorf("configure push signals: %w", err)
		}
		eventOptions = append(eventOptions, events.WithPushSignals(signals))
	}
	publisher := events.NewPublisher(redisClient, logger, eventOptions...)
	metrics.Counter("vault_push_signals_stored_total", "Push signals the stream acknowledged.", func() float64 { return float64(publisher.Stats().SignalsStored) })
	metrics.Counter("vault_push_signals_lost_total", "Push signals not stored: broker or stream unavailable, stream full or change dropped.", func() float64 { return float64(publisher.Stats().SignalsLost) })
	metrics.Counter("vault_push_signal_encoding_failures_total", "Push signal batches not encoded.", func() float64 { return float64(publisher.Stats().SignalEncodingFailures) })
	metrics.Gauge("vault_event_queue_pending", "Committed changes waiting for publication.", func() float64 { return float64(publisher.Stats().Pending) })
	metrics.Gauge("vault_event_queue_capacity", "Maximum queued committed changes.", func() float64 { return float64(publisher.Stats().Capacity) })
	metrics.Counter("vault_events_dropped_total", "Events discarded by queue overflow or shutdown.", func() float64 { return float64(publisher.Stats().Dropped) })
	metrics.Counter("vault_events_publish_failures_total", "Events whose Redis pipeline failed; delivery may be partial.", func() float64 { return float64(publisher.Stats().Failed) })
	metrics.Counter("vault_events_published_total", "Events successfully published to their recipients.", func() float64 { return float64(publisher.Stats().Published) })
	metrics.Counter("vault_events_encoding_failures_total", "Invalid events that could not be encoded.", func() float64 { return float64(publisher.Stats().EncodingFailures) })
	// Runs after the gRPC server stopped, so no request enqueues events any more.
	rpcGraceful := false
	defer func() { closePublisher(publisher, cfg.EventDrainTimeout, rpcGraceful, logger) }()
	rooms := repository.NewRoomRepository(pool, repository.WithNotifier(publisher))
	server := grpc.NewServer(rpcTLS.ServerOption(), grpc.ChainStreamInterceptor(rpcTLS.Stream()), grpc.MaxRecvMsgSize(1<<20), grpc.ChainUnaryInterceptor(metrics.Unary(), rpcTLS.Unary(), requestid.UnaryServerInterceptor(), handler.UnaryTimeout(cfg.RequestTimeout)))
	var messageOptions []service.MessageOption
	if cfg.MediaGRPCAddr != "" {
		conn, err := rpcTLS.Dial(cfg.MediaGRPCAddr, "media")
		if err != nil {
			return fmt.Errorf("create chat media client: %w", err)
		}
		defer conn.Close()
		messageOptions = append(messageOptions, service.WithAttachmentChecker(chatmedia.Checker{Client: mediav1.NewMediaServiceClient(conn)}))
	}
	chatv1.RegisterChatServiceServer(server, handler.NewGRPCHandler(service.NewService(rooms), service.NewMessageService(rooms, messageOptions...), authv1.NewAuthServiceClient(authConn), logger))
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(server, healthServer)
	if !rpcTLS.Enabled() {
		reflection.Register(server)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	logger.Info("chat service listening", "addr", cfg.GRPCAddr, "redis_addr", cfg.RedisAddr)
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			return fmt.Errorf("serve chat: %w", err)
		}
		return nil
	case <-ctx.Done():
	}
	healthServer.Shutdown()
	done := make(chan struct{})
	go func() { server.GracefulStop(); close(done) }()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		rpcGraceful = true
	case <-timer.C:
		server.Stop()
		<-done
	}
	logger.Info("chat service stopped", "grpc_graceful", rpcGraceful)
	return nil
}

// closePublisher publishes the queued events for at most timeout; the rest
// are lost like any other dropped event and clients catch up.
type shutdownPublisher interface {
	Close(context.Context) error
	Stats() events.Stats
}

// A structured final receipt is evidence for an operator, not a guarantee of
// exactly-once delivery: compare cumulative counters against a verified
// pre-stop snapshot for the same Pod and require a graceful RPC drain.
func closePublisher(publisher shutdownPublisher, timeout time.Duration, rpcGraceful bool, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := publisher.Close(ctx)
	stats := publisher.Stats()
	attrs := []any{
		"receipt_version", 1, "grpc_graceful", rpcGraceful,
		"queue_drained", err == nil && stats.Pending == 0,
		"queue_pending", stats.Pending, "dropped_total", stats.Dropped,
		"events_failed_total", stats.Failed, "event_encoding_failures_total", stats.EncodingFailures,
		"signals_stored_total", stats.SignalsStored, "signals_lost_total", stats.SignalsLost,
		"signal_encoding_failures_total", stats.SignalEncodingFailures,
	}
	if err != nil || stats.Pending != 0 || !rpcGraceful {
		logger.Warn("chat events not drained", attrs...)
		return
	}
	logger.Info("chat events drained", attrs...)
}
