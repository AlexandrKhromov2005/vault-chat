// Package domain contains Chat-owned rooms and memberships. User identifiers
// reference identities owned by Auth; Chat never queries Auth's database.
package domain

import (
	"errors"
	"time"
)

// Kind distinguishes direct dialogs from channels.
type Kind string

const (
	// Direct is a private room for exactly two distinct identities.
	Direct Kind = "direct"
	// Channel is a room managed by its owner.
	Channel Kind = "channel"
)

// EncryptionMode is the immutable payload contract of a room.
type EncryptionMode string

const (
	// Plain preserves the existing server-readable message contract.
	Plain EncryptionMode = "plain"
	// E2EEV1 reserves a separate room for the version 1 encrypted envelope.
	E2EEV1 EncryptionMode = "e2ee_v1"
)

var (
	// ErrKeyPackageTakeBudget denies further reservations in the rolling requester window.
	ErrKeyPackageTakeBudget = errors.New("chat: key package take requester budget exceeded")
	// ErrNotFound hides both nonexistent rooms and rooms inaccessible to a user.
	ErrNotFound = errors.New("chat: room not found")
	// ErrForbidden denies a management operation to an existing room member.
	ErrForbidden = errors.New("chat: room operation forbidden")
	// ErrInvalidMemberRole rejects role assignments other than member or moderator.
	ErrInvalidMemberRole = errors.New("chat: invalid member role")
	// ErrOwnerMembership keeps a channel owned while ownership cannot be transferred.
	ErrOwnerMembership = errors.New("chat: channel owner cannot leave or be removed")
)

// Room is the stored room metadata. Direct rooms have empty Name and OwnerID;
// their participants have equal rights. Channel memberships are stored separately.
type Room struct {
	ID             string
	Kind           Kind
	EncryptionMode EncryptionMode
	Name           string
	OwnerID        string
	Private        bool
	CreatedAt      time.Time
	// ParticipantIDs holds both direct participants in UUID order; nil for channels.
	ParticipantIDs []string
}

// RoomSummary is a room in its member's list. Activity is the later of the last
// message and the member's enrollment; LastMessageAt is nil without messages.
type RoomSummary struct {
	Room
	LastMessageAt *time.Time
	Activity      time.Time
}

// RoomPosition is an exclusive keyset position in a member's room list, ordered
// by Activity and then ID, both descending. The zero value starts at the newest.
type RoomPosition struct {
	Activity time.Time
	ID       string
}

// RoomRole is a membership role visible to room members. Ownership is derived
// from rooms.owner_id; stored memberships use member or moderator.
type RoomRole string

const (
	// RoleOwner is the channel owner's role derived from rooms.owner_id.
	RoleOwner RoomRole = "owner"
	// RoleModerator may add ordinary members to a plain channel.
	RoleModerator RoomRole = "moderator"
	// RoleMember is an ordinary room member.
	RoleMember RoomRole = "member"
)

// Member is one membership of a room, as seen by another member.
type Member struct {
	UserID   string
	JoinedAt time.Time
	Role     RoomRole
}
