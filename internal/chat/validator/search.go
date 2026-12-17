package validator

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrInvalidSearchQuery rejects empty, oversized, malformed or lexeme-free search text.
var ErrInvalidSearchQuery = errors.New("chat: invalid search query")

// SearchQuery validates bounded message text search input. Terms are whitespace
// separated; no token may be punctuation-only because PostgreSQL would produce
// an empty full-text query for it.
func SearchQuery(query string) error {
	if len(query) > 512 || !utf8.ValidString(query) || utf8.RuneCountInString(query) > 128 {
		return ErrInvalidSearchQuery
	}
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return ErrInvalidSearchQuery
	}
	for _, r := range query {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return ErrInvalidSearchQuery
		}
	}
	terms := strings.Fields(trimmed)
	if len(terms) > 8 {
		return ErrInvalidSearchQuery
	}
	for _, term := range terms {
		hasLexeme := false
		for _, r := range term {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasLexeme = true
				break
			}
		}
		if !hasLexeme {
			return ErrInvalidSearchQuery
		}
	}
	return nil
}
