// Command agent-connector connects one read-only AI participant to Vault Chat.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
	sharedlogger "github.com/AlexandrKhromov2005/vault-chat/internal/shared/logger"
)

func main() {
	if err := run(); err != nil {
		slog.Error("agent connector failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	config, err := agentconnector.LoadConfig(os.Getenv, agentconnector.ReadPasswordFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	logger := sharedlogger.New(config.LogLevel)
	slog.SetDefault(logger)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	client, err := agentconnector.NewClient(config.GatewayURL, config.Email, config.Password, nil)
	if err != nil {
		return fmt.Errorf("configure Gateway client: %w", err)
	}
	if err := client.Login(ctx); err != nil {
		return err
	}
	model := agentconnector.Kimi{Executable: config.KimiExecutable}
	processor := agentconnector.NewProcessor(client.UserID(), client.Username(), config.IgnoreUserIDs, model, client)
	connector := agentconnector.NewConnector(config.GatewayURL, client.UserID(), client, processor, nil)
	logger.Info("read-only agent started", "user_id", client.UserID(), "username", client.Username())
	if err := connector.Run(ctx); err != nil {
		return err
	}
	logger.Info("read-only agent stopped")
	return nil
}
