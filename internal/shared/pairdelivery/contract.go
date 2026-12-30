// Package pairdelivery contains private typed Chat→Auth pair bootstrap
// contracts. No protobuf service or network route is registered by this
// package. The future wire codec must enforce exact canonical UUID/hex/decimal
// representations and bounds before constructing these fixed typed values.
package pairdelivery

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// Operation and Role are logical private adapter types, not raw MLS wire
// enums or caller-controlled routing choices. Map them explicitly at each
// boundary rather than casting arbitrary request integers.
type Operation uint8
type Role uint8

const (
	Take           Operation = 1
	Publish        Operation = 2
	Read           Operation = 3
	Ack            Operation = 4
	BoundStatus    Operation = 5
	ManifestStatus Operation = 6
	Owner          Role      = 1
	Recipient      Role      = 2
)

// RoomScope is furnished ONLY by the verified Chat boundary from actual
// direct room membership. The Auth adapter requires Chat mTLS and derives
// actor from the verified bearer, not from this scope or external requests.
// A compromised trusted Chat/privileged DB is outside this scope's claim.
type RoomScope struct{ RoomID, PeerUserID uuid.UUID }

// TakeFields are the client cryptographic choices, not account identities,
// membership, deployment or session claims. Auth chooses the actual KP ref.
type TakeFields struct {
	GroupID, OwnerDeviceID, RecipientDeviceID uuid.UUID
	OwnerTrust, RecipientTrust                uint64
}

// ChallengeIntent binds an operation and the fixed client cryptographic fields.
// TAKE requires zero binding/ref/manifest; other operations have distinct
// stage rules. There is deliberately no discovery/unknown-binding operation.
type ChallengeIntent struct {
	Operation                    Operation
	Role                         Role
	Fields                       TakeFields
	Binding, Reference, Manifest [32]byte
}

type ChallengeRequest struct {
	AccessToken string
	Room        RoomScope
	Intent      ChallengeIntent
}

// ChallengeResponse contains server-derived non-credential scope needed for
// the client to sign the exact outer proof. No original session ID, token or
// private key is returned. Family is the stable login identifier, not SID.
type ChallengeResponse struct {
	Deployment, Family, RoomID, OwnerUserID, RecipientUserID uuid.UUID
	IntentDigest, Nonce                                      [32]byte
	ExpiresAt                                                time.Time
}

// TakeRequest is a distinct execute-TAKE contract. It cannot select another
// operation, actor role, binding or preselected KP, nor assert membership.
// Its Chat producer must execute the real shared budget reservation first.
type TakeRequest struct {
	AccessToken string
	Room        RoomScope
	Fields      TakeFields
	Nonce       [32]byte
	Signature   [64]byte
}

// TakeResponse is an exact allowlisted post-commit projection of one consumed
// ordinary KeyPackage and immutable binding. No wire is returned on failures
// or successful retries. This is not MLS acceptance or delivery ACK.
type TakeResponse struct {
	Binding, Reference, WireDigest            [32]byte
	RoomID, GroupID, PeerUserID, PeerDeviceID uuid.UUID
	TrustVersion                              uint64
	Wire                                      []byte
	NotBefore, NotAfter, BoundAt, ExpiresAt   time.Time
}

// ValidateTakeFields rejects malformed cryptographic choices before a Chat
// reservation. Auth independently validates the complete signed intent.
func ValidateTakeFields(f TakeFields) error {
	if f.GroupID == uuid.Nil || f.OwnerDeviceID == uuid.Nil || f.RecipientDeviceID == uuid.Nil || f.OwnerDeviceID == f.RecipientDeviceID || f.OwnerTrust == 0 || f.OwnerTrust > uint64(1<<63-1) || f.RecipientTrust == 0 || f.RecipientTrust > uint64(1<<63-1) {
		return errors.New("invalid pair fields")
	}
	return nil
}

// ValidateChallengeIntent is a cheap structural check at the Chat producer.
// Auth's canonical proof codec is still authoritative and checks identities.
func ValidateChallengeIntent(i ChallengeIntent) error {
	if err := ValidateTakeFields(i.Fields); err != nil {
		return err
	}
	zero := [32]byte{}
	bound := i.Binding != zero && i.Reference != zero
	ok := false
	switch i.Operation {
	case Take:
		ok = i.Role == Owner && i.Binding == zero && i.Reference == zero && i.Manifest == zero
	case Publish:
		ok = i.Role == Owner && bound && i.Manifest != zero
	case Read, Ack:
		ok = i.Role == Recipient && bound && i.Manifest != zero
	case BoundStatus:
		ok = (i.Role == Owner || i.Role == Recipient) && bound && i.Manifest == zero
	case ManifestStatus:
		ok = (i.Role == Owner || i.Role == Recipient) && bound && i.Manifest != zero
	}
	if !ok {
		return errors.New("invalid pair intent")
	}
	return nil
}
