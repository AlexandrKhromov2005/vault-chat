package service

import (
	"context"
	"encoding/hex"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/ratelimit"
)

// PasswordBudget admits one attempt against the existing SHA-256 digest of
// the case-normalized email. The digest is computed inside Auth; clients
// cannot choose a namespace or supply their own account key.
type PasswordBudget interface {
	Consume(context.Context, [32]byte) (bool, error)
}

// WithPasswordBudget selects the shared backend for every password check.
// Passing nil prevents service startup, never silently falls back.
func WithPasswordBudget(budget PasswordBudget) Option {
	return func(s *Service) { s.passwordBudget = budget }
}

// Local admission remains the default only for isolated service callers and
// tests. cmd/auth explicitly selects shared storage for every replica.
type localPasswordBudget struct{ limiter *ratelimit.MemoryLimiter }

func (b localPasswordBudget) Consume(ctx context.Context, digest [32]byte) (bool, error) {
	result, err := b.limiter.Allow(ctx, hex.EncodeToString(digest[:]))
	return result.Allowed, err
}
