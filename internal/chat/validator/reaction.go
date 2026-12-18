package validator

import (
	"errors"
	"slices"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

// ErrInvalidReaction rejects a key outside the fixed reaction set.
var ErrInvalidReaction = errors.New("chat: invalid reaction")

// Reaction accepts exactly one key of the fixed set of ADR 0015, byte for byte.
func Reaction(input string) (domain.Reaction, error) {
	if !slices.Contains(domain.Reactions, domain.Reaction(input)) {
		return "", ErrInvalidReaction
	}
	return domain.Reaction(input), nil
}
