package database

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// connectError is what the pool returns while PostgreSQL is down: a real
// connection attempt to a port nothing listens on.
func connectError(t *testing.T) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = pgconn.Connect(ctx, "postgres://chat@"+address+"/chat_db?sslmode=disable&connect_timeout=2")
	require.Error(t, err)
	return fmt.Errorf("get room: %w", err)
}

func TestUnreachableRecognizesAnOutage(t *testing.T) {
	for name, err := range map[string]error{
		"connection refused": connectError(t),
		"server shutting down": fmt.Errorf("insert message: %w",
			&pgconn.PgError{Code: "57P01", Message: "terminating connection due to administrator command"}),
		"server starting":   &pgconn.PgError{Code: "57P03", Message: "the database system is starting up"},
		"connection broken": &pgconn.PgError{Code: "08006", Message: "connection failure"},
		"connection lost":   fmt.Errorf("list messages: %w", io.ErrUnexpectedEOF),
		"network":           fmt.Errorf("commit: %w", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}),
	} {
		t.Run(name, func(t *testing.T) { require.True(t, Unreachable(err)) })
	}
}

func TestUnreachableLeavesOtherFailuresAlone(t *testing.T) {
	for name, err := range map[string]error{
		"nil":                nil,
		"unique violation":   &pgconn.PgError{Code: "23505"},
		"serialization":      &pgconn.PgError{Code: "40001"},
		"canceled statement": &pgconn.PgError{Code: "57014"},
		"plain":              errors.New("invalid room"),
		"context canceled":   context.Canceled,
	} {
		t.Run(name, func(t *testing.T) { require.False(t, Unreachable(err)) })
	}
}
