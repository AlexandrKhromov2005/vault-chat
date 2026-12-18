package domain

import (
	"errors"
	"time"
)

// ErrMessageConflict rejects reuse of an idempotency key with different text.
var ErrMessageConflict = errors.New("chat: message key already used")

// ErrMixedMode rejects plaintext/ciphertext operations in the wrong room mode.
var ErrMixedMode = errors.New("chat: message payload does not match room encryption mode")

// EncryptedMessagePlaceholder is the only text stored for an encrypted message.
const EncryptedMessagePlaceholder = "Encrypted message. Update Vault Chat."

// Message content is immutable. Sequence orders committed messages within one
// room. Reactions are mutable state read with the message, if at all.
type Message struct {
	ID, RoomID, SenderID, ClientID, Text string
	AttachmentIDs                        []string
	EncryptedEnvelope                    []byte
	Sequence                             int64
	CreatedAt                            time.Time
	Reactions                            []ReactionCount
	ReactionsVersion                     int64
}
