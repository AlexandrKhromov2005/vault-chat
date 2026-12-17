package repository_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/repository"
)

func TestBuildPrefixTSQueryQuotesLexemes(t *testing.T) {
	got, err := repository.BuildPrefixTSQuery("it's C++")
	require.NoError(t, err)
	require.Equal(t, "'it''s':* & 'C++':*", got)
	for _, query := range []string{"", "   ", "!!!", "cat !!!", "a b c d e f g h i"} {
		_, err := repository.BuildPrefixTSQuery(query)
		require.ErrorIs(t, err, repository.ErrInvalidSearchQuery, query)
	}
}

func FuzzBuildPrefixTSQuery(f *testing.F) {
	for _, query := range []string{"cat", "quick brown", "it's", "C++", "!!!", strings.Repeat("x", 64)} {
		f.Add(query)
	}
	f.Fuzz(func(t *testing.T, query string) {
		got, err := repository.BuildPrefixTSQuery(query)
		if err != nil {
			require.Empty(t, got)
			return
		}
		require.NotEmpty(t, got)
		require.Contains(t, got, "':*")
	})
}
