// Command agent-mcp exposes selected Vault Chat rooms to an interactive MCP client.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp"
	sharedlogger "github.com/AlexandrKhromov2005/vault-chat/internal/shared/logger"
)

func main() {
	if err := run(); err != nil {
		slog.Error("agent MCP server failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	logger := sharedlogger.NewWithWriter(os.Getenv("VAULT_AGENT_LOG_LEVEL"), os.Stderr)
	slog.SetDefault(logger)
	config, err := agentconnector.LoadConfig(os.Getenv, agentconnector.ReadPasswordFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	policy, err := agentmcp.LoadPolicy(os.Getenv)
	if err != nil {
		return fmt.Errorf("load MCP room policy: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	client, err := agentconnector.NewClient(config.GatewayURL, config.Email, config.Password, nil)
	if err != nil {
		return fmt.Errorf("configure Gateway client: %w", err)
	}
	if err := client.Login(ctx); err != nil {
		return err
	}
	server := agentmcp.NewServer(client, policy, client.UserID())
	logger.Info("starting Vault Chat MCP server", "user_id", client.UserID(), "send_enabled", policy.SendAllowed())
	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil {
		return fmt.Errorf("run MCP server: %w", err)
	}
	return nil
}
