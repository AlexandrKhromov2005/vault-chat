package domain

import "errors"

// SearchMatchMode selects how normalized query terms match message text.
type SearchMatchMode string

const (
	// SearchPrefix requires every term to prefix a whole token in the message.
	SearchPrefix SearchMatchMode = "prefix"
	// SearchPhrase requires the normalized terms to match as a consecutive phrase.
	SearchPhrase SearchMatchMode = "phrase"
)

var (
	// ErrEncryptedSearchUnsupported rejects server-side search of encrypted rooms.
	ErrEncryptedSearchUnsupported = errors.New("chat: search is unavailable for encrypted rooms")
	// ErrInvalidSearchMode rejects an unsupported repository matching mode.
	ErrInvalidSearchMode = errors.New("chat: invalid search mode")
)
