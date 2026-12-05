// Package database tells an unreachable PostgreSQL apart from other
// failures, so that a service answers it as a temporary outage.
package database

import (
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// Unreachable reports whether err means that PostgreSQL could not be
// reached or went away: a failed connection, a connection lost or broken,
// or a server shutting down or starting up. A statement that failed this
// way may or may not have taken effect, so only an idempotent request may
// be repeated.
func Unreachable(err error) bool {
	if err == nil {
		return false
	}
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) || pgconn.SafeToRetry(err) {
		return true
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		// Class 08 is connection exceptions; 57P01–57P03 are an
		// administrator or crash shutdown and a server not yet accepting
		// connections.
		return strings.HasPrefix(pg.Code, "08") || pg.Code == "57P01" || pg.Code == "57P02" || pg.Code == "57P03"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var network net.Error
	return errors.As(err, &network)
}
