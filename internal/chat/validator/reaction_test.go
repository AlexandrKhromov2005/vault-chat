package validator_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

func TestReactionAcceptsOnlyTheFixedSet(t *testing.T) {
	for _, reaction := range domain.Reactions {
		got, err := validator.Reaction(string(reaction))
		require.NoError(t, err)
		require.Equal(t, reaction, got)
	}
	for _, input := range []string{"", "Heart", "HEART", " heart", "heart ", "heart\x00", "❤️", "👍", "thumbs-up", "rocket", "heart,fire", "%68eart"} {
		_, err := validator.Reaction(input)
		require.ErrorIs(t, err, validator.ErrInvalidReaction, "%q", input)
	}
}

func FuzzReaction(f *testing.F) {
	for _, seed := range []string{"heart", "fire", "", "❤️", "Heart", "party\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		got, err := validator.Reaction(input)
		if err != nil {
			require.ErrorIs(t, err, validator.ErrInvalidReaction)
			require.Empty(t, got)
			return
		}
		require.Equal(t, input, string(got))
		require.Contains(t, domain.Reactions, got)
	})
}
