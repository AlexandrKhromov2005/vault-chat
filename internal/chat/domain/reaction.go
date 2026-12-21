package domain

import "errors"

// ErrEncryptedReactionsUnsupported rejects reactions in an E2EE room, where
// server-readable reactions would disclose what MLS protects (ADR 0015).
var ErrEncryptedReactionsUnsupported = errors.New("chat: reactions are unavailable for encrypted rooms")

// Reaction is one key of the fixed reaction set; clients render the glyph.
type Reaction string

// The reaction set of ADR 0015, in display order.
const (
	ThumbsUp   Reaction = "thumbs_up"
	ThumbsDown Reaction = "thumbs_down"
	Heart      Reaction = "heart"
	Laugh      Reaction = "laugh"
	Surprised  Reaction = "surprised"
	Sad        Reaction = "sad"
	Fire       Reaction = "fire"
	Party      Reaction = "party"
)

// Reactions lists the reaction set in display order. Do not modify it.
var Reactions = []Reaction{ThumbsUp, ThumbsDown, Heart, Laugh, Surprised, Sad, Fire, Party}

// ReactionCount is how many users put one reaction on a message. Me reports
// the reader's own reaction and is false in events shared by all recipients.
type ReactionCount struct {
	Reaction Reaction
	Count    int64
	Me       bool
}

// MessageReactions is a message's reaction aggregate in display order, only
// with positive counts. Version grows by one with every change.
type MessageReactions struct {
	MessageID string
	Counts    []ReactionCount
	Version   int64
}

// ReactionChange is a committed reaction change of UserID on a message, with
// the aggregate after it.
type ReactionChange struct {
	Reaction Reaction
	Reacted  bool
	MessageReactions
}
