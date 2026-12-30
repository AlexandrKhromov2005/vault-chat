package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// GatewayConfig holds the API gateway configuration. See .env.example for the
// full list of GATEWAY_* variables.
type GatewayConfig struct {
	HTTPAddr           string
	AuthGRPCAddr       string
	ChatGRPCAddr       string
	MediaGRPCAddr      string
	CallsGRPCAddr      string
	RedisAddr          string
	RedisPassword      string
	TLSCertPath        string
	TLSKeyPath         string
	CORSAllowedOrigins []string
	MaxBodyBytes       int64
	RequestTimeout     time.Duration
	RateLimitPerMinute uint32
	RateLimitBurst     uint32
	// AuthRateLimit* bound credential requests per client IP and subject,
	// AuthIPRateLimit* per client IP, RefreshRateLimit* refreshes per
	// client IP, PresenceRateLimit* presence reads per user on top of the
	// general quota; see docs/gateway/rate-limits.md.
	AuthRateLimitPerMinute        uint32
	AuthRateLimitBurst            uint32
	AuthIPRateLimitPerMinute      uint32
	AuthIPRateLimitBurst          uint32
	RefreshRateLimitPerMinute     uint32
	RefreshRateLimitBurst         uint32
	CallsRateLimitPerMinute       uint32
	CallsRateLimitBurst           uint32
	CallsCreateRateLimitPerMinute uint32
	CallsCreateRateLimitBurst     uint32
	PresenceRateLimitPerMinute    uint32
	PresenceRateLimitBurst        uint32
	LogLevel                      string
	WebSocket                     WebSocketConfig
	// ProfileCacheAddr is the Redis instance of the public profile cache
	// (docs/adr/0004-public-profile-cache.md); empty disables the cache. It
	// must differ from RedisAddr, whose rate limits must not be evicted.
	ProfileCacheAddr     string
	ProfileCachePassword string
	// WAFStrictRedisAddr and WAFStrictRedisPassword configure the opt-in
	// strict per-source WAF quota profile on its own dedicated Redis
	// instance (docs/gateway/waf.md). Both empty disables the profile.
	// Otherwise the address must differ from RedisAddr and
	// ProfileCacheAddr, a password is required, and WAF must be "block".
	WAFStrictRedisAddr     string
	WAFStrictRedisPassword string
	// ProxyProtocol is "off" (clients connect directly) or "v2": every
	// connection must come from TrustedProxies and announce the client with
	// a PROXY protocol v2 header (docs/gateway/proxy-protocol.md).
	ProxyProtocol  string
	TrustedProxies []netip.Prefix
	// WAF is "block" (reject what the selected OWASP CRS rules flag) or
	// "detect" (only log it); there is no setting without the firewall
	// (docs/gateway/waf.md).
	WAF string
	// IPACLDefault, IPACLAllow and IPACLDeny are the raw values of
	// GATEWAY_IP_ACL_DEFAULT, GATEWAY_IP_ACL_ALLOW and GATEWAY_IP_ACL_DENY.
	// They have no defaults; all empty disables the IP ACL. Gateway parses
	// them at startup (docs/gateway/ip-acl.md).
	IPACLDefault string
	IPACLAllow   string
	IPACLDeny    string
}

// WebSocketConfig holds the limits of real-time connections (GATEWAY_WS_*).
type WebSocketConfig struct {
	// MaxConnectionsPerUser is enforced per Gateway instance.
	MaxConnectionsPerUser uint32
	// SendBuffer is the number of events queued per connection before a
	// client that does not keep up is disconnected.
	SendBuffer   uint32
	AuthTimeout  time.Duration
	PingInterval time.Duration
	WriteTimeout time.Duration
	// MaxConnections bounds the connections of one Gateway instance; further
	// upgrades get 503. It holds even while the Redis rate limiter fails open.
	MaxConnections uint32
	// MaxUnauthenticatedConnections bounds the connections that have yet to
	// send a valid token, so that they cannot take every slot. It defaults to
	// 1000 or MaxConnections, whichever is lower, and may not exceed it.
	MaxUnauthenticatedConnections uint32
}

// LoadGateway reads configuration from GATEWAY_* environment variables. Most
// variables have development defaults; TLS is enabled only when both the
// certificate and the key path are set, and the raw IP ACL variables have no
// defaults.
func LoadGateway() (*GatewayConfig, error) {
	cfg := &GatewayConfig{
		MediaGRPCAddr: os.Getenv("GATEWAY_MEDIA_GRPC_ADDR"),
		CallsGRPCAddr: os.Getenv("GATEWAY_CALLS_GRPC_ADDR"),
		HTTPAddr:      envOr("GATEWAY_HTTP_ADDR", ":8080"),
		AuthGRPCAddr:  envOr("GATEWAY_AUTH_GRPC_ADDR", "localhost:50051"),
		ChatGRPCAddr:  envOr("GATEWAY_CHAT_GRPC_ADDR", "localhost:50052"),
		RedisAddr:     envOr("GATEWAY_REDIS_ADDR", "localhost:6379"),
		RedisPassword: os.Getenv("GATEWAY_REDIS_PASSWORD"),
		TLSCertPath:   os.Getenv("GATEWAY_TLS_CERT_PATH"),
		TLSKeyPath:    os.Getenv("GATEWAY_TLS_KEY_PATH"),
		LogLevel:      envOr("GATEWAY_LOG_LEVEL", "info"),
	}

	cfg.ProfileCacheAddr = os.Getenv("GATEWAY_PROFILE_CACHE_ADDR")
	cfg.ProfileCachePassword = os.Getenv("GATEWAY_PROFILE_CACHE_PASSWORD")
	cfg.WAFStrictRedisAddr = os.Getenv("GATEWAY_WAF_STRICT_REDIS_ADDR")
	cfg.WAFStrictRedisPassword = os.Getenv("GATEWAY_WAF_STRICT_REDIS_PASSWORD")
	cfg.IPACLDefault = os.Getenv("GATEWAY_IP_ACL_DEFAULT")
	cfg.IPACLAllow = os.Getenv("GATEWAY_IP_ACL_ALLOW")
	cfg.IPACLDeny = os.Getenv("GATEWAY_IP_ACL_DENY")
	if cfg.ProfileCacheAddr != "" && cfg.ProfileCacheAddr == cfg.RedisAddr {
		return nil, errors.New("GATEWAY_PROFILE_CACHE_ADDR must name a Redis instance other than GATEWAY_REDIS_ADDR")
	}
	if (cfg.TLSCertPath == "") != (cfg.TLSKeyPath == "") {
		return nil, errors.New("environment variables GATEWAY_TLS_CERT_PATH and GATEWAY_TLS_KEY_PATH must be set together")
	}

	var err error
	if cfg.CORSAllowedOrigins, err = parseOrigins(os.Getenv("GATEWAY_CORS_ALLOWED_ORIGINS")); err != nil {
		return nil, fmt.Errorf("environment variable GATEWAY_CORS_ALLOWED_ORIGINS: %w", err)
	}
	maxBodyBytes, err := uintEnv("GATEWAY_MAX_BODY_BYTES", 1<<20, 32)
	if err != nil {
		return nil, err
	}
	cfg.MaxBodyBytes = int64(maxBodyBytes)
	if cfg.RequestTimeout, err = durationEnv("GATEWAY_REQUEST_TIMEOUT", 10*time.Second); err != nil {
		return nil, err
	}
	if cfg.RateLimitPerMinute, err = uintEnv("GATEWAY_RATE_LIMIT_PER_MINUTE", 120, 32); err != nil {
		return nil, err
	}
	if cfg.RateLimitBurst, err = uintEnv("GATEWAY_RATE_LIMIT_BURST", 30, 32); err != nil {
		return nil, err
	}
	if cfg.AuthRateLimitPerMinute, err = uintEnv("GATEWAY_AUTH_RATE_LIMIT_PER_MINUTE", 5, 16); err != nil {
		return nil, err
	}
	if cfg.AuthRateLimitBurst, err = uintEnv("GATEWAY_AUTH_RATE_LIMIT_BURST", 5, 16); err != nil {
		return nil, err
	}
	if cfg.AuthIPRateLimitPerMinute, err = uintEnv("GATEWAY_AUTH_IP_RATE_LIMIT_PER_MINUTE", 10, 16); err != nil {
		return nil, err
	}
	if cfg.AuthIPRateLimitBurst, err = uintEnv("GATEWAY_AUTH_IP_RATE_LIMIT_BURST", 10, 16); err != nil {
		return nil, err
	}
	if cfg.RefreshRateLimitPerMinute, err = uintEnv("GATEWAY_REFRESH_RATE_LIMIT_PER_MINUTE", 30, 16); err != nil {
		return nil, err
	}
	if cfg.RefreshRateLimitBurst, err = uintEnv("GATEWAY_REFRESH_RATE_LIMIT_BURST", 30, 16); err != nil {
		return nil, err
	}
	if cfg.CallsRateLimitPerMinute, err = uintEnv("GATEWAY_CALLS_RATE_LIMIT_PER_MINUTE", 1200, 16); err != nil {
		return nil, err
	}
	if cfg.CallsRateLimitBurst, err = uintEnv("GATEWAY_CALLS_RATE_LIMIT_BURST", 256, 16); err != nil {
		return nil, err
	}
	if cfg.CallsCreateRateLimitPerMinute, err = uintEnv("GATEWAY_CALLS_CREATE_RATE_LIMIT_PER_MINUTE", 10, 16); err != nil {
		return nil, err
	}
	if cfg.CallsCreateRateLimitBurst, err = uintEnv("GATEWAY_CALLS_CREATE_RATE_LIMIT_BURST", 3, 16); err != nil {
		return nil, err
	}
	if cfg.PresenceRateLimitPerMinute, err = uintEnv("GATEWAY_PRESENCE_RATE_LIMIT_PER_MINUTE", 12, 16); err != nil {
		return nil, err
	}
	if cfg.PresenceRateLimitBurst, err = uintEnv("GATEWAY_PRESENCE_RATE_LIMIT_BURST", 12, 16); err != nil {
		return nil, err
	}
	if cfg.WebSocket, err = loadWebSocket(); err != nil {
		return nil, err
	}
	if cfg.ProxyProtocol, cfg.TrustedProxies, err = loadProxyProtocol(); err != nil {
		return nil, err
	}
	switch cfg.WAF = envOr("GATEWAY_WAF", "block"); cfg.WAF {
	case "block", "detect":
	default:
		return nil, fmt.Errorf("environment variable GATEWAY_WAF: want block or detect, got %q", cfg.WAF)
	}
	if cfg.WAFStrictRedisAddr == "" && cfg.WAFStrictRedisPassword == "" {
		return cfg, nil
	}
	if cfg.WAFStrictRedisAddr == "" {
		return nil, errors.New("GATEWAY_WAF_STRICT_REDIS_PASSWORD requires GATEWAY_WAF_STRICT_REDIS_ADDR")
	}
	if cfg.WAFStrictRedisPassword == "" {
		return nil, errors.New("GATEWAY_WAF_STRICT_REDIS_ADDR requires GATEWAY_WAF_STRICT_REDIS_PASSWORD")
	}
	if cfg.WAFStrictRedisAddr == cfg.RedisAddr || cfg.WAFStrictRedisAddr == cfg.ProfileCacheAddr {
		return nil, errors.New("GATEWAY_WAF_STRICT_REDIS_ADDR must name a Redis instance other than GATEWAY_REDIS_ADDR and GATEWAY_PROFILE_CACHE_ADDR")
	}
	if cfg.WAF != "block" {
		return nil, errors.New("GATEWAY_WAF_STRICT_REDIS_ADDR requires GATEWAY_WAF=block")
	}

	return cfg, nil
}

// maxTrustedProxies bounds GATEWAY_TRUSTED_PROXIES, which is checked for
// every accepted connection.
const maxTrustedProxies = 16

// loadProxyProtocol refuses every combination that would trust a client or
// that the balancer and Gateway could disagree on.
func loadProxyProtocol() (string, []netip.Prefix, error) {
	mode := envOr("GATEWAY_PROXY_PROTOCOL", "off")
	prefixes, err := parseTrustedProxies(os.Getenv("GATEWAY_TRUSTED_PROXIES"))
	if err != nil {
		return "", nil, fmt.Errorf("environment variable GATEWAY_TRUSTED_PROXIES: %w", err)
	}
	switch mode {
	case "off":
		if len(prefixes) > 0 {
			return "", nil, errors.New("environment variable GATEWAY_TRUSTED_PROXIES requires GATEWAY_PROXY_PROTOCOL=v2")
		}
	case "v2":
		if len(prefixes) == 0 {
			return "", nil, errors.New("environment variable GATEWAY_PROXY_PROTOCOL=v2 requires GATEWAY_TRUSTED_PROXIES")
		}
	default:
		return "", nil, fmt.Errorf("environment variable GATEWAY_PROXY_PROTOCOL: want off or v2, got %q", mode)
	}
	return mode, prefixes, nil
}

// parseTrustedProxies parses comma-separated addresses and canonical CIDR
// prefixes. A bare address is a single host.
func parseTrustedProxies(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, part := range strings.Split(value, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		var prefix netip.Prefix
		var err error
		if strings.Contains(entry, "/") {
			prefix, err = netip.ParsePrefix(entry)
		} else {
			var addr netip.Addr
			if addr, err = netip.ParseAddr(entry); err == nil && addr.Zone() != "" {
				err = errors.New("zone")
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		switch {
		case err != nil:
			return nil, fmt.Errorf("invalid address or prefix %q", entry)
		case prefix.Addr().Is4In6():
			return nil, fmt.Errorf("%q: write IPv4-mapped addresses as IPv4", entry)
		case prefix != prefix.Masked():
			return nil, fmt.Errorf("%q has host bits set; did you mean %s?", entry, prefix.Masked())
		case prefix.Bits() == 0:
			return nil, fmt.Errorf("%q would trust every client", entry)
		}
		prefixes = append(prefixes, prefix)
	}
	if len(prefixes) > maxTrustedProxies {
		return nil, fmt.Errorf("at most %d entries", maxTrustedProxies)
	}
	return prefixes, nil
}

func loadWebSocket() (WebSocketConfig, error) {
	ws := WebSocketConfig{}
	var err error
	if ws.MaxConnectionsPerUser, err = uintEnv("GATEWAY_WS_MAX_CONNECTIONS_PER_USER", 5, 16); err != nil {
		return ws, err
	}
	if ws.SendBuffer, err = uintEnv("GATEWAY_WS_SEND_BUFFER", 64, 16); err != nil {
		return ws, err
	}
	if ws.AuthTimeout, err = durationEnv("GATEWAY_WS_AUTH_TIMEOUT", 5*time.Second); err != nil {
		return ws, err
	}
	if ws.PingInterval, err = durationEnv("GATEWAY_WS_PING_INTERVAL", 30*time.Second); err != nil {
		return ws, err
	}
	if ws.WriteTimeout, err = durationEnv("GATEWAY_WS_WRITE_TIMEOUT", 10*time.Second); err != nil {
		return ws, err
	}
	// 24 bits keep the limits within int on every platform.
	if ws.MaxConnections, err = uintEnv("GATEWAY_WS_MAX_CONNECTIONS", 10000, 24); err != nil {
		return ws, err
	}
	if ws.MaxUnauthenticatedConnections, err = uintEnv("GATEWAY_WS_MAX_UNAUTHENTICATED_CONNECTIONS", min(1000, ws.MaxConnections), 24); err != nil {
		return ws, err
	}
	if ws.MaxUnauthenticatedConnections > ws.MaxConnections {
		return ws, fmt.Errorf("environment variable GATEWAY_WS_MAX_UNAUTHENTICATED_CONNECTIONS must not exceed GATEWAY_WS_MAX_CONNECTIONS (%d)", ws.MaxConnections)
	}
	return ws, nil
}

// parseOrigins parses a comma-separated list of CORS origins. Each origin must
// be exactly scheme://host[:port] with an http or https scheme, because that
// is what browsers send in the Origin header; a lone "*" allows any origin.
func parseOrigins(value string) ([]string, error) {
	var origins []string
	for _, part := range strings.Split(value, ",") {
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		if origin != "*" {
			parsed, err := url.Parse(origin)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
				parsed.Host == "" || parsed.Scheme+"://"+parsed.Host != origin {
				return nil, fmt.Errorf("invalid origin %q: want scheme://host[:port]", origin)
			}
		}
		origins = append(origins, origin)
	}

	for _, origin := range origins {
		if origin == "*" && len(origins) > 1 {
			return nil, errors.New(`"*" cannot be combined with explicit origins`)
		}
	}
	return origins, nil
}
