package repository

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrPasswordBudgetUnavailable is deliberately independent of a database
// error, digest or account identifier. Admission must fail closed.
var ErrPasswordBudgetUnavailable = errors.New("repository: password budget unavailable")

// PasswordBudget shares the existing account attempt quota on the writable
// Auth PostgreSQL primary. All replicas must use this same storage backend.
// Calls are bounded, atomic and never retried after an unknown result.
type PasswordBudget struct{ pool *pgxpool.Pool }

func NewPasswordBudget(pool *pgxpool.Pool) *PasswordBudget { return &PasswordBudget{pool: pool} }

// Check verifies the migration/runtime execution boundary without consuming a
// quota. cmd/auth uses it at startup rather than silently accepting a missing
// schema or grant. Ongoing checks still fail closed on every storage failure.
func (r *PasswordBudget) Check(ctx context.Context) error {
	if r == nil || r.pool == nil {
		return ErrPasswordBudgetUnavailable
	}
	const query = `SELECT coalesce(has_function_privilege(current_user,to_regprocedure('public.auth_consume_password_budget(bytea)'),'EXECUTE'),false)
AND to_regclass('public.auth_password_budgets') IS NOT NULL`
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	var ready bool
	if err := r.pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		return ErrPasswordBudgetUnavailable
	}
	return nil
}

// Consume admits exactly one password attempt before allocating Argon2 work.
func (r *PasswordBudget) Consume(ctx context.Context, digest [32]byte) (bool, error) {
	if r == nil || r.pool == nil {
		return false, ErrPasswordBudgetUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	var allowed bool
	if err := r.pool.QueryRow(ctx, "SELECT public.auth_consume_password_budget($1)", digest[:]).Scan(&allowed); err != nil {
		return false, ErrPasswordBudgetUnavailable
	}
	return allowed, nil
}
