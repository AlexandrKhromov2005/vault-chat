// Command gateway runs the Vault Chat API gateway: the public REST entry
// point that authenticates requests and forwards them to backend services.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	callsv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/calls/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	mediav1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/media/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ipacl"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/presence"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/profilecache"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/proxyproto"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/ratelimit"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/realtime"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/router"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/config"
	sharedlogger "github.com/AlexandrKhromov2005/vault-chat/internal/shared/logger"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/telemetry"
	"github.com/AlexandrKhromov2005/vault-chat/web"
)

// shutdownTimeout bounds how long in-flight requests may take to finish
// after SIGINT/SIGTERM.
const shutdownTimeout = 15 * time.Second

// reauthInterval is the shortest time between in-band token refreshes of a
// WebSocket connection; clients refresh minutes before their token expires.
const reauthInterval = 10 * time.Second

// strictQuotaValidationTimeout bounds the startup check of the dedicated
// WAF strict-quota Redis before Gateway opens its listeners.
const strictQuotaValidationTimeout = 2 * time.Second

func main() {
	if err := run(); err != nil {
		slog.Error("gateway failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadGateway()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	ipACL, err := ipacl.Parse(cfg.IPACLDefault, cfg.IPACLAllow, cfg.IPACLDeny)
	if err != nil {
		return fmt.Errorf("configure IP ACL: %w", err)
	}

	logger := sharedlogger.New(cfg.LogLevel)
	slog.SetDefault(logger)
	// Fail closed: without its rules the Gateway does not serve at all.
	firewall, err := waf.New(waf.Mode(cfg.WAF), logger)
	if err != nil {
		return fmt.Errorf("failed to start the web application firewall: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var strictQuota *waf.StrictQuota
	if cfg.WAFStrictRedisAddr != "" {
		// The opt-in strict quota has its own Redis: the shared limiter Redis
		// evicts keys and must not hold this state. Validate it before
		// serving so an invalid profile stops Gateway without echoing details.
		strictQuotaClient := ratelimit.NewRedisClient(cfg.WAFStrictRedisAddr, cfg.WAFStrictRedisPassword)
		defer func() { _ = strictQuotaClient.Close() }()
		validationCtx, cancelValidation := context.WithTimeout(ctx, strictQuotaValidationTimeout)
		err := waf.ValidateStrictQuotaRedis(validationCtx, strictQuotaClient)
		cancelValidation()
		if err != nil {
			return fmt.Errorf("validate WAF strict quota Redis: %w", err)
		}
		strictQuota, err = waf.NewStrictQuota(strictQuotaClient, logger)
		if err != nil {
			return fmt.Errorf("initialize WAF strict quota: %w", err)
		}
	}
	metrics := telemetry.New("gateway")
	stopMetrics, err := metrics.Listen(ctx, os.Getenv("GATEWAY_METRICS_ADDR"))
	if err != nil {
		return fmt.Errorf("listen metrics: %w", err)
	}
	defer stopMetrics()
	rpcTLS, err := rpctls.Load("gateway")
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

	authConn, err := rpcTLS.Dial(cfg.AuthGRPCAddr, "auth")
	if err != nil {
		return fmt.Errorf("failed to create auth client: %w", err)
	}
	defer func() { _ = authConn.Close() }()
	authClient := authv1.NewAuthServiceClient(authConn)
	authHealth := healthpb.NewHealthClient(authConn)

	chatConn, err := rpcTLS.Dial(cfg.ChatGRPCAddr, "chat")
	if err != nil {
		return fmt.Errorf("failed to create chat client: %w", err)
	}
	defer func() { _ = chatConn.Close() }()
	chatClient := chatv1.NewChatServiceClient(chatConn)
	chatHealth := healthpb.NewHealthClient(chatConn)

	redisClient := ratelimit.NewRedisClient(cfg.RedisAddr, cfg.RedisPassword)
	defer func() { _ = redisClient.Close() }()
	limiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.RateLimitPerMinute, cfg.RateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init rate limiter: %w", err)
	}
	credentialLimiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.AuthRateLimitPerMinute, cfg.AuthRateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init credential rate limiter: %w", err)
	}
	credentialIPLimiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.AuthIPRateLimitPerMinute, cfg.AuthIPRateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init credential address rate limiter: %w", err)
	}
	refreshLimiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.RefreshRateLimitPerMinute, cfg.RefreshRateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init refresh rate limiter: %w", err)
	}
	callsLimiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.CallsRateLimitPerMinute, cfg.CallsRateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init calls rate limiter: %w", err)
	}
	callsCreateLimiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.CallsCreateRateLimitPerMinute, cfg.CallsCreateRateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init calls create rate limiter: %w", err)
	}
	presenceLimiter, err := ratelimit.NewRedisLimiter(redisClient, cfg.PresenceRateLimitPerMinute, cfg.PresenceRateLimitBurst)
	if err != nil {
		return fmt.Errorf("failed to init presence rate limiter: %w", err)
	}

	// Every instance subscribes to the event channels of its own WebSocket
	// users on the same Redis; nothing is shared between instances.
	stream := realtime.NewRedisStream(redisClient)
	hub := realtime.NewHub(stream, int(cfg.WebSocket.MaxConnectionsPerUser), int(cfg.WebSocket.SendBuffer))
	go func() {
		if err := stream.Run(ctx, hub); err != nil {
			logger.Error("event stream stopped", "error", err)
		}
	}()

	// Each instance writes who is connected to it; records expire unless
	// rewritten, so a killed instance leaves none (docs/adr/0018-presence.md).
	presenceStore := presence.NewStore(redisClient, nil)
	tracker := presence.NewTracker(presenceStore, presence.TrackerOptions{
		MaxPending: int(cfg.WebSocket.MaxConnections),
		Logger:     logger,
	})
	presenceCtx, stopPresence := context.WithCancel(context.Background())
	presenceDone := make(chan struct{})
	go func() {
		defer close(presenceDone)
		tracker.Run(presenceCtx)
	}()
	// Runs after the WebSocket shutdown below, and on every early return:
	// removes this instance's records instead of leaving them to their TTL,
	// within presence.StopTimeout after the WebSocket shutdown's budget.
	defer func() {
		stopPresence()
		<-presenceDone
	}()
	metrics.Gauge("vault_presence_users", "Users with a WebSocket connection on this instance.", func() float64 { return float64(tracker.Users()) })
	metrics.Counter("vault_presence_dropped_total", "Presence changes dropped because too many were pending.", func() float64 {
		_, _, dropped := tracker.Counts()
		return float64(dropped)
	})
	for _, result := range []string{"ok", "error"} {
		metrics.CounterSeries("vault_presence_writes_total", "Presence write batches by result.", "result", result, func() float64 {
			writes, failures, _ := tracker.Counts()
			return float64(map[string]uint64{"ok": writes, "error": failures}[result])
		})
		metrics.CounterSeries("vault_presence_lookups_total", "Presence lookups by result.", "result", result, func() float64 {
			ok, failed := presenceStore.Counts()
			return float64(map[string]uint64{"ok": ok, "error": failed}[result])
		})
	}

	// The profile cache is a Redis instance of its own, so that evicting
	// profiles never evicts rate limits (docs/adr/0004-public-profile-cache.md).
	// It gets the same short timeouts and no retries as the limiter's client.
	authHandler := handler.NewAuthHandler(authClient, logger)
	if cfg.ProfileCacheAddr != "" {
		cacheClient := ratelimit.NewRedisClient(cfg.ProfileCacheAddr, cfg.ProfileCachePassword)
		defer func() { _ = cacheClient.Close() }()
		profiles := profilecache.New(cacheClient)
		authHandler.WithProfileCache(profiles)
		for _, result := range []string{"hit", "miss", "error"} {
			metrics.CounterSeries("vault_profile_cache_requests_total", "Profile cache lookups by result; failed writes count as errors.", "result", result, func() float64 {
				hits, misses, errs := profiles.Counts()
				return float64(map[string]uint64{"hit": hits, "miss": misses, "error": errs}[result])
			})
		}
	}

	// Redis is deliberately not a readiness dependency: the rate limiter
	// fails open and the profile cache only saves calls, so the gateway keeps
	// serving without either.
	checks := map[string]handler.Check{
		"auth": checkGRPCHealth(authHealth, "auth"),
		"chat": checkGRPCHealth(chatHealth, "chat"),
	}
	var mediaHandler *handler.MediaHandler
	if cfg.MediaGRPCAddr != "" {
		conn, err := rpcTLS.Dial(cfg.MediaGRPCAddr, "media")
		if err != nil {
			return fmt.Errorf("create media client: %w", err)
		}
		defer conn.Close()
		mediaHandler = handler.NewMediaHandler(mediav1.NewMediaServiceClient(conn), logger)
		checks["media"] = checkGRPCHealth(healthpb.NewHealthClient(conn), "media")
	}
	var callsHandler *handler.CallsHandler
	if cfg.CallsGRPCAddr != "" {
		conn, err := rpcTLS.Dial(cfg.CallsGRPCAddr, "calls")
		if err != nil {
			return fmt.Errorf("create calls client: %w", err)
		}
		defer conn.Close()
		callsHandler = handler.NewCallsHandler(callsv1.NewCallsServiceClient(conn), logger)
		checks["calls"] = checkGRPCHealth(healthpb.NewHealthClient(conn), "calls")
	}
	health := handler.NewHealth(checks, logger)

	websockets := handler.NewRealtime(hub, authClient, handler.RealtimeOptions{
		AllowedOrigins:       cfg.CORSAllowedOrigins,
		AuthTimeout:          cfg.WebSocket.AuthTimeout,
		ReauthInterval:       reauthInterval,
		PingInterval:         cfg.WebSocket.PingInterval,
		WriteTimeout:         cfg.WebSocket.WriteTimeout,
		SessionCheckInterval: time.Second,
		// The rate limiter fails open without Redis; these limits do not.
		MaxConnections:     int(cfg.WebSocket.MaxConnections),
		MaxUnauthenticated: int(cfg.WebSocket.MaxUnauthenticatedConnections),
		Presence:           tracker,
	}, logger)

	metrics.Gauge("vault_websocket_connections", "Admitted WebSocket connections including pending authentication.", func() float64 { n, _ := websockets.ConnectionCounts(); return float64(n) })
	metrics.Gauge("vault_websocket_unauthenticated_connections", "Admitted WebSocket connections awaiting authentication.", func() float64 { _, n := websockets.ConnectionCounts(); return float64(n) })
	server := newServer(cfg.HTTPAddr, metrics.HTTP(router.New(router.Deps{
		Auth:                      authHandler,
		Chat:                      handler.NewChatHandler(chatClient, logger),
		Presence:                  handler.NewPresenceHandler(chatClient, presenceStore, logger),
		Health:                    health,
		Media:                     mediaHandler,
		Calls:                     callsHandler,
		CallsLimiter:              callsLimiter,
		CallsCreateLimiter:        callsCreateLimiter,
		TokenValidator:            authClient,
		Limiter:                   limiter,
		AuthLimiter:               credentialLimiter,
		AuthIPLimiter:             credentialIPLimiter,
		RefreshLimiter:            refreshLimiter,
		PresenceLimiter:           presenceLimiter,
		AuthRateLimitPerMinute:    cfg.AuthRateLimitPerMinute,
		AuthRateLimitBurst:        cfg.AuthRateLimitBurst,
		AuthIPRateLimitPerMinute:  cfg.AuthIPRateLimitPerMinute,
		AuthIPRateLimitBurst:      cfg.AuthIPRateLimitBurst,
		RefreshRateLimitPerMinute: cfg.RefreshRateLimitPerMinute,
		RefreshRateLimitBurst:     cfg.RefreshRateLimitBurst,
		Logger:                    logger,
		CORSAllowedOrigins:        cfg.CORSAllowedOrigins,
		MaxBodyBytes:              cfg.MaxBodyBytes,
		RequestTimeout:            cfg.RequestTimeout,
		Realtime:                  websockets,
		Web:                       handler.NewWebApp(web.Files()),
		WAF:                       firewall,
		StrictQuota:               strictQuota,
		IPACL:                     ipACL,
	})), cfg.RequestTimeout, logger)

	listener, err := listen(cfg.HTTPAddr, cfg.ProxyProtocol, cfg.TrustedProxies, metrics)
	if err != nil {
		return err
	}
	tlsEnabled := cfg.TLSCertPath != ""
	serveErr := make(chan error, 1)
	go func() {
		if tlsEnabled {
			server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
			serveErr <- server.ServeTLS(listener, cfg.TLSCertPath, cfg.TLSKeyPath)
			return
		}
		serveErr <- server.Serve(listener)
	}()

	if !tlsEnabled {
		logger.Warn("TLS is disabled; set GATEWAY_TLS_CERT_PATH and GATEWAY_TLS_KEY_PATH outside development")
	}
	logger.Info("gateway listening", "addr", cfg.HTTPAddr, "tls", tlsEnabled, "proxy_protocol", cfg.ProxyProtocol, "waf", cfg.WAF, "auth_addr", cfg.AuthGRPCAddr)

	select {
	case err := <-serveErr:
		return fmt.Errorf("HTTP server failed: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	// server.Shutdown does not see hijacked WebSocket connections. The
	// handler closes all of them with 1001, authenticated or not, so that
	// clients reconnect to another instance, and waits until the close
	// handshakes are done; the hub stops accepting subscriptions meanwhile.
	websocketsDone := make(chan error, 1)
	go func() { websocketsDone <- websockets.Shutdown(shutdownCtx) }()
	hubDone := make(chan error, 1)
	go func() { hubDone <- hub.Shutdown(shutdownCtx) }()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("failed to shut down gracefully: %w", err)
	}
	if err := <-websocketsDone; err != nil {
		return fmt.Errorf("failed to close WebSocket connections: %w", err)
	}
	if err := <-hubDone; err != nil {
		return fmt.Errorf("failed to detach WebSocket connections: %w", err)
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("HTTP server failed: %w", err)
	}
	// Only issued after every transport has finished gracefully. The operator
	// must still bind this receipt to the exact terminating Pod and verify exit.
	logger.Info("gateway transports drained", "receipt_version", 1,
		"http_graceful", true, "websocket_graceful", true, "hub_graceful", true)
	return nil
}

// listen opens the public listener. With the PROXY protocol, only the trusted
// balancers may connect, and each connection reports the client's address
// (docs/gateway/proxy-protocol.md).
// maxHeaderBytes bounds the request line and headers before the WAF and
// handlers inspect them; net/http adds 4 KiB of slack. Clients send small
// headers, and larger requests are refused with 431.
const maxHeaderBytes = 8 << 10

// maxStreamsPerConnection bounds the requests one HTTP/2 connection has in
// flight. Standard HTTP/2 clients queue requests above the limit; this is
// independent of the per-source request budgets.
const maxStreamsPerConnection = 32

// maxBodyBufferPerConnection bounds the request body one HTTP/2 connection
// may buffer before its handlers read it, such as while its requests wait
// for the WAF. Uploads read incrementally and release flow-control capacity
// as they go.
const maxBodyBufferPerConnection = 256 << 10

// newServer serves handler on addr.
func newServer(addr string, handler http.Handler, requestTimeout time.Duration, logger *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		// Backstop only: API request bodies are cut off at the request
		// deadline by middleware.Timeout. Hijacking clears both deadlines,
		// so they do not limit WebSocket connections.
		ReadTimeout:  requestTimeout + 5*time.Second,
		WriteTimeout: requestTimeout + 5*time.Second,
		IdleTimeout:  60 * time.Second,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          maxStreamsPerConnection,
			MaxReceiveBufferPerConnection: maxBodyBufferPerConnection,
		},
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

func listen(addr, proxyProtocol string, trusted []netip.Prefix, metrics *telemetry.Metrics) (net.Listener, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", addr, err)
	}
	if proxyProtocol != "v2" {
		return listener, nil
	}
	proxied := proxyproto.NewListener(listener, proxyproto.Config{Trusted: trusted})
	help := "Connections refused by the PROXY protocol listener, by reason."
	metrics.CounterSeries("vault_gateway_proxy_rejected_total", help, "reason", "untrusted_peer", func() float64 {
		n, _, _ := proxied.Rejected()
		return float64(n)
	})
	metrics.CounterSeries("vault_gateway_proxy_rejected_total", help, "reason", "invalid_header", func() float64 {
		_, n, _ := proxied.Rejected()
		return float64(n)
	})
	metrics.CounterSeries("vault_gateway_proxy_rejected_total", help, "reason", "timeout", func() float64 {
		_, _, n := proxied.Rejected()
		return float64(n)
	})
	return proxied, nil
}

func checkGRPCHealth(client healthpb.HealthClient, name string) handler.Check {
	return func(ctx context.Context) error {
		resp, err := client.Check(ctx, &healthpb.HealthCheckRequest{})
		if err != nil {
			return err
		}
		if resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			return fmt.Errorf("%s service is %s", name, resp.GetStatus())
		}
		return nil
	}
}
