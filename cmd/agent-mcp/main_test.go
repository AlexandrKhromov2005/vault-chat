package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
)

func TestMCPRunHelperProcess(_ *testing.T) {
	if os.Getenv("VAULT_AGENT_MCP_TEST_RUN_HELPER") != "1" {
		return
	}
	if err := run(); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestRunUsesJSONRPCOnlyOnStdout(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/login":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user_id": "agent-id", "access_token": "access", "refresh_token": "refresh",
				"access_expires_at": time.Now().Add(time.Hour), "refresh_expires_at": time.Now().Add(time.Hour),
			})
		case "/api/v1/auth/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/rooms":
			_ = json.NewEncoder(w).Encode(map[string]any{"rooms": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()
	passwordPath := filepath.Join(t.TempDir(), "password")
	require.NoError(t, os.WriteFile(passwordPath, []byte("synthetic-password\n"), 0o600))
	protectPasswordFile(t, passwordPath)
	command := exec.Command(os.Args[0], "-test.run=^TestMCPRunHelperProcess$")
	environment := make([]string, 0, len(os.Environ())+6)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "VAULT_AGENT_") {
			environment = append(environment, value)
		}
	}
	command.Env = append(environment,
		"VAULT_AGENT_MCP_TEST_RUN_HELPER=1",
		"VAULT_AGENT_GATEWAY_URL="+backend.URL,
		"VAULT_AGENT_EMAIL=agent@example.invalid",
		"VAULT_AGENT_PASSWORD_FILE="+passwordPath,
		"VAULT_AGENT_ALLOWED_ROOM_IDS=*",
		"VAULT_AGENT_MCP_ALLOW_SEND=false",
	)
	client := mcp.NewClient(&mcp.Implementation{Name: "run-acceptance", Version: "v1.0.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	require.NoError(t, err)
	defer func() { _ = session.Close() }()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "rooms_list", Arguments: map[string]any{}})
	require.NoError(t, err)
	require.False(t, result.IsError)
}
