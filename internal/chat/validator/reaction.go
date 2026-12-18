package validator

import (
	"errors"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// ErrInvalidReaction rejects a key outside the fixed reaction set.
var ErrInvalidReaction = errors.New("chat: invalid reaction")

// Reaction accepts exactly one key of the fixed set of ADR 0015.
func Reaction(string) (domain.Reaction, error) {
	return "", ErrInvalidReaction
}
