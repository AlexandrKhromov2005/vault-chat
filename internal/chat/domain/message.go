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

// EditWindow is how long after its creation the sender may edit a message
// (ADR 0016). Deletion has no window.
const EditWindow = 48 * time.Hour

var (
	// ErrMessageDeleted rejects a change of a deleted message.
	ErrMessageDeleted = errors.New("chat: message is deleted")
	// ErrEditWindowClosed rejects an edit later than EditWindow after sending.
	ErrEditWindowClosed = errors.New("chat: edit window has closed")
	// ErrRevisionConflict rejects an edit from a revision that is no longer
	// current: the message changed meanwhile.
	ErrRevisionConflict = errors.New("chat: message revision changed")
	// ErrEncryptedEditsUnsupported rejects edits and deletion in an E2EE room,
	// which need MLS (ADR 0016, #197).
	ErrEncryptedEditsUnsupported = errors.New("chat: edits are unavailable for encrypted rooms")
)

var (
	// ErrThreadRootIsReply rejects a reply to a reply: threads are one level
	// deep (ADR 0017).
	ErrThreadRootIsReply = errors.New("chat: thread root is a reply")
	// ErrThreadRootDeleted rejects a new reply to a deleted root; its thread
	// stays readable.
	ErrThreadRootDeleted = errors.New("chat: thread root is deleted")
	// ErrEncryptedThreadsUnsupported rejects threads in an E2EE room, whose
	// envelope does not authenticate the thread relation (ADR 0017).
	ErrEncryptedThreadsUnsupported = errors.New("chat: threads are unavailable for encrypted rooms")
)

// Message is a stored message. Sequence orders committed messages within one
// room, replies of threads included, and never changes. Edits and deletion change the content and advance
// Revision (ADR 0016); a deleted message is a tombstone without text,
// attachments or reactions. Reactions are mutable state read with the
// message, if at all.
type Message struct {
	ID, RoomID, SenderID, ClientID, Text string
	AttachmentIDs                        []string
	EncryptedEnvelope                    []byte
	Sequence                             int64
	CreatedAt                            time.Time
	Reactions                            []ReactionCount
	ReactionsVersion                     int64
	Revision                             int64
	// EditedAt and DeletedAt are zero until the message is edited or deleted.
	EditedAt, DeletedAt time.Time
	// ThreadRootID names the root of a reply's thread and never changes; it is
	// empty for the main flow of the room (ADR 0017).
	ThreadRootID string
	// ReplyCount counts the replies ever posted to a root, deleted ones
	// included; LastReplySequence and LastReplyAt describe the latest. All
	// are zero without replies.
	ReplyCount, LastReplySequence int64
	LastReplyAt                   time.Time
}

// Deleted reports whether the message is a tombstone.
func (m *Message) Deleted() bool { return !m.DeletedAt.IsZero() }
