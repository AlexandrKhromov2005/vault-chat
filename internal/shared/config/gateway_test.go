package config_test

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/config"
)

func clearGatewayEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"GATEWAY_HTTP_ADDR", "GATEWAY_AUTH_GRPC_ADDR", "GATEWAY_CHAT_GRPC_ADDR", "GATEWAY_REDIS_ADDR", "GATEWAY_REDIS_PASSWORD",
		"GATEWAY_PROFILE_CACHE_ADDR", "GATEWAY_PROFILE_CACHE_PASSWORD",
		"GATEWAY_WAF_STRICT_REDIS_ADDR", "GATEWAY_WAF_STRICT_REDIS_PASSWORD",
		"GATEWAY_TLS_CERT_PATH", "GATEWAY_TLS_KEY_PATH", "GATEWAY_CORS_ALLOWED_ORIGINS",
		"GATEWAY_MAX_BODY_BYTES", "GATEWAY_REQUEST_TIMEOUT", "GATEWAY_RATE_LIMIT_PER_MINUTE",
		"GATEWAY_RATE_LIMIT_BURST", "GATEWAY_LOG_LEVEL", "GATEWAY_WS_MAX_CONNECTIONS_PER_USER", "GATEWAY_WS_SEND_BUFFER",
		"GATEWAY_WS_AUTH_TIMEOUT", "GATEWAY_WS_PING_INTERVAL", "GATEWAY_WS_WRITE_TIMEOUT",
		"GATEWAY_WS_MAX_CONNECTIONS", "GATEWAY_WS_MAX_UNAUTHENTICATED_CONNECTIONS",
		"GATEWAY_AUTH_RATE_LIMIT_PER_MINUTE", "GATEWAY_AUTH_RATE_LIMIT_BURST",
		"GATEWAY_AUTH_IP_RATE_LIMIT_PER_MINUTE", "GATEWAY_AUTH_IP_RATE_LIMIT_BURST",
		"GATEWAY_REFRESH_RATE_LIMIT_PER_MINUTE", "GATEWAY_REFRESH_RATE_LIMIT_BURST",
		"GATEWAY_CALLS_RATE_LIMIT_PER_MINUTE", "GATEWAY_CALLS_RATE_LIMIT_BURST",
		"GATEWAY_CALLS_CREATE_RATE_LIMIT_PER_MINUTE", "GATEWAY_CALLS_CREATE_RATE_LIMIT_BURST",
		"GATEWAY_PRESENCE_RATE_LIMIT_PER_MINUTE", "GATEWAY_PRESENCE_RATE_LIMIT_BURST",
		"GATEWAY_PROXY_PROTOCOL", "GATEWAY_TRUSTED_PROXIES", "GATEWAY_WAF",
		"GATEWAY_IP_ACL_DEFAULT", "GATEWAY_IP_ACL_ALLOW", "GATEWAY_IP_ACL_DENY",
	} {
		t.Setenv(key, "")
	}
}

func TestLoadGateway(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		clearGatewayEnv(t)

		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, ":8080", cfg.HTTPAddr)
		require.Equal(t, "localhost:50051", cfg.AuthGRPCAddr)
		require.Equal(t, "localhost:50052", cfg.ChatGRPCAddr)
		require.Equal(t, "localhost:6379", cfg.RedisAddr)
		require.Empty(t, cfg.RedisPassword)
		require.Empty(t, cfg.TLSCertPath)
		require.Empty(t, cfg.TLSKeyPath)
		require.Empty(t, cfg.CORSAllowedOrigins)
		require.Equal(t, int64(1<<20), cfg.MaxBodyBytes)
		require.Equal(t, 10*time.Second, cfg.RequestTimeout)
		require.Equal(t, uint32(120), cfg.RateLimitPerMinute)
		require.Equal(t, uint32(30), cfg.RateLimitBurst)
		require.Equal(t, uint32(5), cfg.AuthRateLimitPerMinute)
		require.Equal(t, uint32(5), cfg.AuthRateLimitBurst)
		require.Equal(t, uint32(10), cfg.AuthIPRateLimitPerMinute)
		require.Equal(t, uint32(10), cfg.AuthIPRateLimitBurst)
		require.Equal(t, uint32(30), cfg.RefreshRateLimitPerMinute)
		require.Equal(t, uint32(30), cfg.RefreshRateLimitBurst)
		require.Equal(t, uint32(1200), cfg.CallsRateLimitPerMinute)
		require.Equal(t, uint32(256), cfg.CallsRateLimitBurst)
		require.Equal(t, uint32(10), cfg.CallsCreateRateLimitPerMinute)
		require.Equal(t, uint32(3), cfg.CallsCreateRateLimitBurst)
		require.Equal(t, uint32(12), cfg.PresenceRateLimitPerMinute)
		require.Equal(t, uint32(12), cfg.PresenceRateLimitBurst)
		require.Equal(t, "info", cfg.LogLevel)
		require.Equal(t, config.WebSocketConfig{
			MaxConnectionsPerUser: 5, SendBuffer: 64, AuthTimeout: 5 * time.Second, PingInterval: 30 * time.Second, WriteTimeout: 10 * time.Second,
			MaxConnections: 10000, MaxUnauthenticatedConnections: 1000,
		}, cfg.WebSocket)
	})

	t.Run("explicit values win", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_HTTP_ADDR", ":9090")
		t.Setenv("GATEWAY_AUTH_GRPC_ADDR", "auth:50051")
		t.Setenv("GATEWAY_CHAT_GRPC_ADDR", "chat:50052")
		t.Setenv("GATEWAY_REDIS_ADDR", "redis:6379")
		t.Setenv("GATEWAY_REDIS_PASSWORD", "secret")
		t.Setenv("GATEWAY_TLS_CERT_PATH", "secrets/gateway.crt")
		t.Setenv("GATEWAY_TLS_KEY_PATH", "secrets/gateway.key")
		t.Setenv("GATEWAY_CORS_ALLOWED_ORIGINS", " https://chat.example.com , http://localhost:3000 ")
		t.Setenv("GATEWAY_MAX_BODY_BYTES", "4096")
		t.Setenv("GATEWAY_REQUEST_TIMEOUT", "3s")
		t.Setenv("GATEWAY_RATE_LIMIT_PER_MINUTE", "600")
		t.Setenv("GATEWAY_RATE_LIMIT_BURST", "50")
		t.Setenv("GATEWAY_AUTH_RATE_LIMIT_PER_MINUTE", "20")
		t.Setenv("GATEWAY_AUTH_RATE_LIMIT_BURST", "10")
		t.Setenv("GATEWAY_AUTH_IP_RATE_LIMIT_PER_MINUTE", "40")
		t.Setenv("GATEWAY_AUTH_IP_RATE_LIMIT_BURST", "20")
		t.Setenv("GATEWAY_REFRESH_RATE_LIMIT_PER_MINUTE", "90")
		t.Setenv("GATEWAY_REFRESH_RATE_LIMIT_BURST", "45")
		t.Setenv("GATEWAY_CALLS_RATE_LIMIT_PER_MINUTE", "1800")
		t.Setenv("GATEWAY_CALLS_RATE_LIMIT_BURST", "96")
		t.Setenv("GATEWAY_CALLS_CREATE_RATE_LIMIT_PER_MINUTE", "20")
		t.Setenv("GATEWAY_CALLS_CREATE_RATE_LIMIT_BURST", "6")
		t.Setenv("GATEWAY_PRESENCE_RATE_LIMIT_PER_MINUTE", "30")
		t.Setenv("GATEWAY_PRESENCE_RATE_LIMIT_BURST", "15")
		t.Setenv("GATEWAY_LOG_LEVEL", "debug")
		t.Setenv("GATEWAY_WS_MAX_CONNECTIONS_PER_USER", "2")
		t.Setenv("GATEWAY_WS_SEND_BUFFER", "16")
		t.Setenv("GATEWAY_WS_AUTH_TIMEOUT", "2s")
		t.Setenv("GATEWAY_WS_PING_INTERVAL", "15s")
		t.Setenv("GATEWAY_WS_WRITE_TIMEOUT", "4s")
		t.Setenv("GATEWAY_WS_MAX_CONNECTIONS", "500")
		t.Setenv("GATEWAY_WS_MAX_UNAUTHENTICATED_CONNECTIONS", "500")

		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, ":9090", cfg.HTTPAddr)
		require.Equal(t, "auth:50051", cfg.AuthGRPCAddr)
		require.Equal(t, "chat:50052", cfg.ChatGRPCAddr)
		require.Equal(t, "redis:6379", cfg.RedisAddr)
		require.Equal(t, "secret", cfg.RedisPassword)
		require.Equal(t, "secrets/gateway.crt", cfg.TLSCertPath)
		require.Equal(t, "secrets/gateway.key", cfg.TLSKeyPath)
		require.Equal(t, []string{"https://chat.example.com", "http://localhost:3000"}, cfg.CORSAllowedOrigins)
		require.Equal(t, int64(4096), cfg.MaxBodyBytes)
		require.Equal(t, 3*time.Second, cfg.RequestTimeout)
		require.Equal(t, uint32(600), cfg.RateLimitPerMinute)
		require.Equal(t, uint32(50), cfg.RateLimitBurst)
		require.Equal(t, uint32(20), cfg.AuthRateLimitPerMinute)
		require.Equal(t, uint32(10), cfg.AuthRateLimitBurst)
		require.Equal(t, uint32(40), cfg.AuthIPRateLimitPerMinute)
		require.Equal(t, uint32(20), cfg.AuthIPRateLimitBurst)
		require.Equal(t, uint32(90), cfg.RefreshRateLimitPerMinute)
		require.Equal(t, uint32(45), cfg.RefreshRateLimitBurst)
		require.Equal(t, uint32(1800), cfg.CallsRateLimitPerMinute)
		require.Equal(t, uint32(96), cfg.CallsRateLimitBurst)
		require.Equal(t, uint32(20), cfg.CallsCreateRateLimitPerMinute)
		require.Equal(t, uint32(6), cfg.CallsCreateRateLimitBurst)
		require.Equal(t, uint32(30), cfg.PresenceRateLimitPerMinute)
		require.Equal(t, uint32(15), cfg.PresenceRateLimitBurst)
		require.Equal(t, "debug", cfg.LogLevel)
		require.Equal(t, config.WebSocketConfig{
			MaxConnectionsPerUser: 2, SendBuffer: 16, AuthTimeout: 2 * time.Second, PingInterval: 15 * time.Second, WriteTimeout: 4 * time.Second,
			MaxConnections: 500, MaxUnauthenticatedConnections: 500,
		}, cfg.WebSocket)
	})

	t.Run("unauthenticated WebSocket limit follows a lower total", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_WS_MAX_CONNECTIONS", "100")

		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, uint32(100), cfg.WebSocket.MaxConnections)
		require.Equal(t, uint32(100), cfg.WebSocket.MaxUnauthenticatedConnections)
	})

	t.Run("wildcard origin", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_CORS_ALLOWED_ORIGINS", "*")

		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, []string{"*"}, cfg.CORSAllowedOrigins)
	})

	t.Run("TLS requires both certificate and key", func(t *testing.T) {
		for _, key := range []string{"GATEWAY_TLS_CERT_PATH", "GATEWAY_TLS_KEY_PATH"} {
			t.Run(key, func(t *testing.T) {
				clearGatewayEnv(t)
				t.Setenv(key, "secrets/only-one.pem")

				_, err := config.LoadGateway()
				require.ErrorContains(t, err, "GATEWAY_TLS_CERT_PATH")
			})
		}
	})
}

// The profile cache is off by default and must be its own Redis instance,
// so that its evictions cannot reset rate limits.
func TestLoadGateway_ProfileCache(t *testing.T) {
	clearGatewayEnv(t)
	cfg, err := config.LoadGateway()
	require.NoError(t, err)
	require.Empty(t, cfg.ProfileCacheAddr)

	t.Setenv("GATEWAY_PROFILE_CACHE_ADDR", "profile-cache:6379")
	t.Setenv("GATEWAY_PROFILE_CACHE_PASSWORD", "cache-secret")
	cfg, err = config.LoadGateway()
	require.NoError(t, err)
	require.Equal(t, "profile-cache:6379", cfg.ProfileCacheAddr)
	require.Equal(t, "cache-secret", cfg.ProfileCachePassword)

	t.Setenv("GATEWAY_REDIS_ADDR", "profile-cache:6379")
	_, err = config.LoadGateway()
	require.ErrorContains(t, err, "GATEWAY_PROFILE_CACHE_ADDR")
}

// The opt-in WAF strict quota profile is off unless both variables are set.
// When enabled it needs a dedicated Redis, a password and blocking mode;
// startup errors must not echo configured addresses or secrets.
func TestLoadGateway_WAFStrictQuota(t *testing.T) {
	t.Run("disabled by default and with both empty", func(t *testing.T) {
		clearGatewayEnv(t)
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Empty(t, cfg.WAFStrictRedisAddr)
		require.Empty(t, cfg.WAFStrictRedisPassword)

		t.Setenv("GATEWAY_WAF_STRICT_REDIS_ADDR", "")
		t.Setenv("GATEWAY_WAF_STRICT_REDIS_PASSWORD", "")
		cfg, err = config.LoadGateway()
		require.NoError(t, err)
		require.Empty(t, cfg.WAFStrictRedisAddr)
		require.Empty(t, cfg.WAFStrictRedisPassword)
	})

	t.Run("blocking with a dedicated Redis and password", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_WAF_STRICT_REDIS_ADDR", "strict-quota:6379")
		t.Setenv("GATEWAY_WAF_STRICT_REDIS_PASSWORD", "strict-secret")
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, "strict-quota:6379", cfg.WAFStrictRedisAddr)
		require.Equal(t, "strict-secret", cfg.WAFStrictRedisPassword)
		require.Equal(t, "block", cfg.WAF)
	})

	cases := []struct {
		name     string
		addr     string
		password string
		waf      string
		profile  string
	}{
		{"password without address", "", "strict-secret", "block", ""},
		{"address without password", "strict-quota:6379", "", "block", ""},
		{"reuses shared Redis", "shared-redis:6379", "strict-secret", "block", ""},
		{"reuses profile cache", "profile-cache:6379", "strict-secret", "block", "profile-cache:6379"},
		{"requires blocking mode", "strict-quota:6379", "strict-secret", "detect", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearGatewayEnv(t)
			t.Setenv("GATEWAY_REDIS_ADDR", "shared-redis:6379")
			t.Setenv("GATEWAY_WAF_STRICT_REDIS_ADDR", tc.addr)
			t.Setenv("GATEWAY_WAF_STRICT_REDIS_PASSWORD", tc.password)
			t.Setenv("GATEWAY_WAF", tc.waf)
			if tc.profile != "" {
				t.Setenv("GATEWAY_PROFILE_CACHE_ADDR", tc.profile)
			}

			_, err := config.LoadGateway()
			require.Error(t, err)
			require.Contains(t, err.Error(), "GATEWAY_WAF_STRICT_REDIS_")
			for _, secret := range []string{"strict-secret", "strict-quota:6379", "shared-redis:6379", "profile-cache:6379"} {
				require.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestLoadGateway_InvalidValues(t *testing.T) {
	cases := map[string][]string{
		"GATEWAY_MAX_BODY_BYTES":              {"0", "-1", "invalid", "4294967296"},
		"GATEWAY_REQUEST_TIMEOUT":             {"0s", "-1s", "soon"},
		"GATEWAY_RATE_LIMIT_PER_MINUTE":       {"0", "-1", "many"},
		"GATEWAY_RATE_LIMIT_BURST":            {"0", "-1", "many"},
		"GATEWAY_AUTH_RATE_LIMIT_PER_MINUTE":  {"0", "-1", "many", "65536"},
		"GATEWAY_AUTH_RATE_LIMIT_BURST":       {"0", "-1", "many", "65536"},
		"GATEWAY_CALLS_RATE_LIMIT_PER_MINUTE": {"0", "-1", "many", "65536"},
		"GATEWAY_CALLS_RATE_LIMIT_BURST":      {"0", "-1", "many", "65536"},
		// Per-connection queues are allocated upfront, so they are bounded.
		"GATEWAY_WS_MAX_CONNECTIONS_PER_USER": {"0", "-1", "65536"},
		"GATEWAY_WS_SEND_BUFFER":              {"0", "many", "65536"},
		"GATEWAY_WS_AUTH_TIMEOUT":             {"0s", "soon"},
		"GATEWAY_WS_PING_INTERVAL":            {"-1s", "often"},
		"GATEWAY_WS_WRITE_TIMEOUT":            {"0s", "never"},
		// The unauthenticated limit may not exceed the default total of 10000.
		"GATEWAY_WS_MAX_CONNECTIONS":                 {"0", "-1", "many", "16777216"},
		"GATEWAY_WS_MAX_UNAUTHENTICATED_CONNECTIONS": {"0", "-1", "many", "10001"},
		"GATEWAY_CORS_ALLOWED_ORIGINS": {
			"chat.example.com",
			"ftp://chat.example.com",
			"https://chat.example.com/",
			"https://chat.example.com/path",
			"https://chat.example.com?x=1",
			"https://user@chat.example.com",
			"https://",
			"*,https://chat.example.com",
		},
	}
	for key, values := range cases {
		for _, value := range values {
			t.Run(key+"/"+value, func(t *testing.T) {
				clearGatewayEnv(t)
				t.Setenv(key, value)

				_, err := config.LoadGateway()
				require.ErrorContains(t, err, key)
			})
		}
	}
}

// Behind a balancer, only its addresses may announce clients; every mistake
// stops Gateway instead of trusting too much or charging everyone to one key.
func TestLoadGateway_ProxyProtocol(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		clearGatewayEnv(t)
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, "off", cfg.ProxyProtocol)
		require.Empty(t, cfg.TrustedProxies)
	})

	t.Run("v2 with trusted balancers", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_PROXY_PROTOCOL", "v2")
		t.Setenv("GATEWAY_TRUSTED_PROXIES", " 10.20.0.2, 10.20.0.0/29 ,fd00:20::/64,fd00:20::7 ")
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, "v2", cfg.ProxyProtocol)
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.20.0.2/32"),
			netip.MustParsePrefix("10.20.0.0/29"),
			netip.MustParsePrefix("fd00:20::/64"),
			netip.MustParsePrefix("fd00:20::7/128"),
		}, cfg.TrustedProxies)
	})

	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = fmt.Sprintf("10.20.0.%d", i+1)
	}
	for name, env := range map[string][2]string{
		"v2 without balancers":     {"v2", ""},
		"balancers while off":      {"", "10.20.0.2"},
		"balancers explicitly off": {"off", "10.20.0.2"},
		"unknown mode":             {"v1", "10.20.0.2"},
		"unparsable address":       {"v2", "balancer"},
		"unparsable prefix":        {"v2", "10.20.0.0/33"},
		"host bits set":            {"v2", "10.20.0.1/24"},
		"IPv4 catch-all":           {"v2", "0.0.0.0/0"},
		"IPv6 catch-all":           {"v2", "::/0"},
		"IPv4-mapped IPv6":         {"v2", "::ffff:10.20.0.2"},
		"zone":                     {"v2", "fe80::1%eth0"},
		"more than 16":             {"v2", strings.Join(seventeen, ",")},
	} {
		t.Run(name, func(t *testing.T) {
			clearGatewayEnv(t)
			t.Setenv("GATEWAY_PROXY_PROTOCOL", env[0])
			t.Setenv("GATEWAY_TRUSTED_PROXIES", env[1])
			_, err := config.LoadGateway()
			require.Error(t, err)
			require.True(t, strings.Contains(err.Error(), "GATEWAY_PROXY_PROTOCOL") || strings.Contains(err.Error(), "GATEWAY_TRUSTED_PROXIES"), err.Error())
		})
	}
}

func TestLoadGateway_WAF(t *testing.T) {
	t.Run("blocks by default", func(t *testing.T) {
		clearGatewayEnv(t)
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, "block", cfg.WAF)
	})

	t.Run("detect only", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_WAF", "detect")
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, "detect", cfg.WAF)
	})

	// A typo must not leave the Gateway without its firewall.
	for _, value := range []string{"off", "disabled", "Block", "on", "DetectionOnly", "block "} {
		t.Run(value, func(t *testing.T) {
			clearGatewayEnv(t)
			t.Setenv("GATEWAY_WAF", value)
			_, err := config.LoadGateway()
			require.ErrorContains(t, err, "GATEWAY_WAF")
		})
	}
}

func TestLoadGateway_IPACL(t *testing.T) {
	t.Run("all unset disables without defaults", func(t *testing.T) {
		clearGatewayEnv(t)
		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Empty(t, cfg.IPACLDefault)
		require.Empty(t, cfg.IPACLAllow)
		require.Empty(t, cfg.IPACLDeny)
	})

	t.Run("raw environment values are preserved", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_IP_ACL_DEFAULT", " allow ")
		t.Setenv("GATEWAY_IP_ACL_ALLOW", " 192.0.2.10, 2001:db8::/32 ")
		t.Setenv("GATEWAY_IP_ACL_DENY", "198.51.100.0/24, 2001:db8::1")

		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, " allow ", cfg.IPACLDefault)
		require.Equal(t, " 192.0.2.10, 2001:db8::/32 ", cfg.IPACLAllow)
		require.Equal(t, "198.51.100.0/24, 2001:db8::1", cfg.IPACLDeny)
	})

	t.Run("raw invalid values load for startup parsing", func(t *testing.T) {
		clearGatewayEnv(t)
		t.Setenv("GATEWAY_IP_ACL_ALLOW", "not-an-address")

		cfg, err := config.LoadGateway()
		require.NoError(t, err)
		require.Equal(t, "not-an-address", cfg.IPACLAllow)
	})
}
