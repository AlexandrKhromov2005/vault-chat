// Command agent-connector connects one read-only AI participant to Vault Chat.
package main

import (
	"context"
	"errors"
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
	config, err := agentconnector.LoadConfig(os.Getenv, readPasswordFile)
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

func readPasswordFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("password file must be regular and inaccessible to group/other users")
	}
	if info.Size() > 1026 {
		return nil, errors.New("password file is too large")
	}
	return os.ReadFile(path)
}
