package validator_test

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

func FuzzSearchQuery(f *testing.F) {
	for _, query := range []string{"cat", "quick brown", "!!!", "", strings.Repeat("x", 129), "a b c d e f g h i"} {
		f.Add(query)
	}
	f.Fuzz(func(t *testing.T, query string) {
		if validator.SearchQuery(query) != nil {
			return
		}
		require.True(t, utf8.ValidString(query))
		require.LessOrEqual(t, utf8.RuneCountInString(query), 128)
		terms := strings.Fields(query)
		require.NotEmpty(t, terms)
		require.LessOrEqual(t, len(terms), 8)
		for _, term := range terms {
			hasLexeme := false
			for _, r := range term {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					hasLexeme = true
					break
				}
			}
			require.True(t, hasLexeme)
		}
	})
}
