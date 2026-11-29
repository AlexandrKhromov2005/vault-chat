package agentconnector

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// Config is the local connector configuration. Password is never logged.
type Config struct {
	GatewayURL     string
	Email          string
	Password       string
	KimiExecutable string
	IgnoreUserIDs  []string
	LogLevel       string
}

// LoadConfig reads bounded settings without touching the process environment directly.
func LoadConfig(getenv func(string) string, readPassword func(string) ([]byte, error)) (Config, error) {
	config := Config{
		GatewayURL:     valueOrDefault(getenv("VAULT_AGENT_GATEWAY_URL"), "http://127.0.0.1:8080"),
		Email:          strings.TrimSpace(getenv("VAULT_AGENT_EMAIL")),
		Password:       getenv("VAULT_AGENT_PASSWORD"),
		KimiExecutable: valueOrDefault(getenv("VAULT_AGENT_KIMI_EXECUTABLE"), "kimi"),
		LogLevel:       valueOrDefault(getenv("VAULT_AGENT_LOG_LEVEL"), "info"),
	}
	passwordFile := strings.TrimSpace(getenv("VAULT_AGENT_PASSWORD_FILE"))
	if config.Email == "" || len(config.Email) > 320 {
		return Config{}, errors.New("VAULT_AGENT_EMAIL is required and must not exceed 320 bytes")
	}
	if passwordFile != "" {
		if config.Password != "" {
			return Config{}, errors.New("VAULT_AGENT_PASSWORD and VAULT_AGENT_PASSWORD_FILE are mutually exclusive")
		}
		if readPassword == nil {
			return Config{}, errors.New("password file reader is not configured")
		}
		password, err := readPassword(passwordFile)
		if err != nil {
			return Config{}, fmt.Errorf("read VAULT_AGENT_PASSWORD_FILE: %w", err)
		}
		config.Password = strings.TrimRight(string(password), "\r\n")
	}
	if config.Password == "" || len(config.Password) > 1024 || strings.ContainsRune(config.Password, '\x00') {
		return Config{}, errors.New("agent password must contain 1–1024 bytes without NUL")
	}
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, config.LogLevel) {
		return Config{}, errors.New("VAULT_AGENT_LOG_LEVEL must be debug, info, warn or error")
	}
	ignored := strings.TrimSpace(getenv("VAULT_AGENT_IGNORE_USER_IDS"))
	if ignored != "" {
		for _, value := range strings.Split(ignored, ",") {
			userID, err := uuid.Parse(strings.TrimSpace(value))
			if err != nil {
				return Config{}, errors.New("VAULT_AGENT_IGNORE_USER_IDS must be a comma-separated UUID list")
			}
			canonical := userID.String()
			if !slices.Contains(config.IgnoreUserIDs, canonical) {
				config.IgnoreUserIDs = append(config.IgnoreUserIDs, canonical)
			}
		}
	}
	if len(config.IgnoreUserIDs) > 32 {
		return Config{}, errors.New("VAULT_AGENT_IGNORE_USER_IDS supports at most 32 identities")
	}
	return config, nil
}

func valueOrDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}
