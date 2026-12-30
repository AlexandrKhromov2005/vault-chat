package config_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/config"
)

func setRequiredEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"AUTH_GRPC_ADDR", "AUTH_JWT_ACCESS_TTL", "AUTH_JWT_REFRESH_TTL",
		"AUTH_ARGON2_MEMORY_KIB", "AUTH_ARGON2_TIME", "AUTH_ARGON2_PARALLELISM", "AUTH_LOG_LEVEL",
		"AUTH_PUSH_FCM_CREDENTIALS_FILE", "AUTH_PUSH_NATS_URL", "AUTH_PUSH_NATS_REPLICAS",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("AUTH_DATABASE_URL", "postgres://auth:auth@localhost:5432/auth_db")
	t.Setenv("AUTH_JWT_PRIVATE_KEY_PATH", "secrets/private.pem")
	t.Setenv("AUTH_JWT_PUBLIC_KEY_PATH", "secrets/public.pem")
}

func TestLoad_InvalidNumericValues(t *testing.T) {
	for _, key := range []string{"AUTH_JWT_ACCESS_TTL", "AUTH_JWT_REFRESH_TTL"} {
		for _, value := range []string{"0s", "-1s"} {
			t.Run(key+"/"+value, func(t *testing.T) {
				setRequiredEnv(t)
				t.Setenv(key, value)
				_, err := config.Load()
				require.ErrorContains(t, err, key)
			})
		}
	}
	for _, key := range []string{"AUTH_ARGON2_MEMORY_KIB", "AUTH_ARGON2_TIME", "AUTH_ARGON2_PARALLELISM"} {
		values := []string{"0", "-1", "invalid", "4294967296"}
		if key == "AUTH_ARGON2_PARALLELISM" {
			values = append(values, "256", "257")
		}
		for _, value := range values {
			t.Run(key+"/"+value, func(t *testing.T) {
				setRequiredEnv(t)
				t.Setenv(key, value)
				_, err := config.Load()
				require.ErrorContains(t, err, key)
			})
		}
	}
}

func TestLoad_ParallelismBoundary(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("AUTH_ARGON2_PARALLELISM", "255")
	cfg, err := config.Load()
	require.NoError(t, err)
	require.Equal(t, uint8(255), cfg.Argon2Parallelism)
}

func TestLoad(t *testing.T) {
	t.Run("defaults with required variables set", func(t *testing.T) {
		setRequiredEnv(t)

		cfg, err := config.Load()
		require.NoError(t, err)
		require.Equal(t, ":50051", cfg.GRPCAddr)
		require.Equal(t, "postgres://auth:auth@localhost:5432/auth_db", cfg.DatabaseURL)
		require.Equal(t, 15*time.Minute, cfg.JWTAccessTTL)
		require.Equal(t, 720*time.Hour, cfg.JWTRefreshTTL)
		require.Equal(t, uint32(65536), cfg.Argon2MemoryKiB)
		require.Equal(t, uint32(3), cfg.Argon2Time)
		require.Equal(t, uint8(2), cfg.Argon2Parallelism)
		require.Equal(t, "info", cfg.LogLevel)
	})

	t.Run("explicit values win", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("AUTH_GRPC_ADDR", ":6001")
		t.Setenv("AUTH_JWT_ACCESS_TTL", "5m")
		t.Setenv("AUTH_ARGON2_TIME", "4")
		t.Setenv("AUTH_LOG_LEVEL", "debug")

		cfg, err := config.Load()
		require.NoError(t, err)
		require.Equal(t, ":6001", cfg.GRPCAddr)
		require.Equal(t, 5*time.Minute, cfg.JWTAccessTTL)
		require.Equal(t, uint32(4), cfg.Argon2Time)
		require.Equal(t, "debug", cfg.LogLevel)
	})

	t.Run("missing required variables", func(t *testing.T) {
		for _, key := range []string{
			"AUTH_DATABASE_URL",
			"AUTH_JWT_PRIVATE_KEY_PATH",
			"AUTH_JWT_PUBLIC_KEY_PATH",
		} {
			t.Run(key, func(t *testing.T) {
				setRequiredEnv(t)
				t.Setenv(key, "")

				_, err := config.Load()
				require.ErrorContains(t, err, key)
			})
		}
	})

	t.Run("invalid duration", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("AUTH_JWT_ACCESS_TTL", "not-a-duration")

		_, err := config.Load()
		require.ErrorContains(t, err, "AUTH_JWT_ACCESS_TTL")
	})

	t.Run("invalid integer", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("AUTH_ARGON2_TIME", "-1")

		_, err := config.Load()
		require.ErrorContains(t, err, "AUTH_ARGON2_TIME")
	})
}

// Push needs both the FCM credentials and the broker: either alone would
// send nothing or let signals pile up unread.
func TestLoad_PushNeedsCredentialsAndBroker(t *testing.T) {
	setRequiredEnv(t)
	cfg, err := config.Load()
	require.NoError(t, err)
	require.Empty(t, cfg.PushBrokerURL)

	t.Setenv("AUTH_PUSH_FCM_CREDENTIALS_FILE", "/run/secrets/push/fcm.json")
	_, err = config.Load()
	require.ErrorContains(t, err, "AUTH_PUSH_NATS_URL")
	t.Setenv("AUTH_PUSH_NATS_URL", "tls://nats:4222")
	cfg, err = config.Load()
	require.NoError(t, err)
	require.Equal(t, "tls://nats:4222", cfg.PushBrokerURL)
	t.Setenv("AUTH_PUSH_NATS_URL", "nats://nats:4222")
	_, err = config.Load()
	require.Error(t, err)

	t.Setenv("AUTH_PUSH_FCM_CREDENTIALS_FILE", "")
	t.Setenv("AUTH_PUSH_NATS_URL", "tls://nats:4222")
	_, err = config.Load()
	require.ErrorContains(t, err, "AUTH_PUSH_FCM_CREDENTIALS_FILE")
}

func TestLoad_PushBrokerReplicas(t *testing.T) {
	syntheticCredentials := filepath.Join(t.TempDir(), "synthetic-fcm.json")

	t.Run("default is 1", func(t *testing.T) {
		setRequiredEnv(t)
		cfg, err := config.Load()
		require.NoError(t, err)
		require.Equal(t, 1, cfg.PushBrokerReplicas)
	})

	for _, tc := range []struct {
		name     string
		value    string
		replicas int
		broker   bool
	}{
		{name: "explicit 1", value: "1", replicas: 1},
		{name: "explicit 3", value: "3", replicas: 3, broker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("AUTH_PUSH_NATS_REPLICAS", tc.value)
			if tc.broker {
				t.Setenv("AUTH_PUSH_NATS_URL", "tls://nats:4222")
				t.Setenv("AUTH_PUSH_FCM_CREDENTIALS_FILE", syntheticCredentials)
			}
			cfg, err := config.Load()
			require.NoError(t, err)
			require.Equal(t, tc.replicas, cfg.PushBrokerReplicas)
			if tc.broker {
				require.Equal(t, "tls://nats:4222", cfg.PushBrokerURL)
				require.Equal(t, syntheticCredentials, cfg.PushFCMCredentialsFile)
			}
		})
	}

	t.Run("valid broker and synthetic credentials", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("AUTH_PUSH_NATS_URL", "tls://nats:4222")
		t.Setenv("AUTH_PUSH_FCM_CREDENTIALS_FILE", syntheticCredentials)
		cfg, err := config.Load()
		require.NoError(t, err)
		require.Equal(t, "tls://nats:4222", cfg.PushBrokerURL)
		require.Equal(t, syntheticCredentials, cfg.PushFCMCredentialsFile)
		require.Equal(t, 1, cfg.PushBrokerReplicas)
	})

	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "zero", value: "0"},
		{name: "two", value: "2"},
		{name: "four", value: "4"},
		{name: "whitespace", value: " "},
		{name: "leading whitespace", value: " 3"},
		{name: "trailing whitespace", value: "3 "},
		{name: "invalid", value: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("AUTH_PUSH_NATS_REPLICAS", tc.value)
			_, err := config.Load()
			require.ErrorContains(t, err, "AUTH_PUSH_NATS_REPLICAS")
		})
	}

	t.Run("3 without broker", func(t *testing.T) {
		setRequiredEnv(t)
		t.Setenv("AUTH_PUSH_NATS_REPLICAS", "3")
		_, err := config.Load()
		require.ErrorContains(t, err, "AUTH_PUSH_NATS_REPLICAS")
		require.ErrorContains(t, err, "AUTH_PUSH_NATS_URL")
	})
}
