package validator

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
)

// PairProofOperation is deliberately closed: adding an operation requires its
// own field/role rules and a repository authorization review.
type PairProofOperation byte

const (
	PairProofTake           PairProofOperation = 1
	PairProofPublish        PairProofOperation = 2
	PairProofRead           PairProofOperation = 3
	PairProofAck            PairProofOperation = 4
	PairProofBoundStatus    PairProofOperation = 5
	PairProofManifestStatus PairProofOperation = 6
)

type PairProofRole byte

const (
	PairProofOwner     PairProofRole = 1
	PairProofRecipient PairProofRole = 2
)

const pairProofDomain = "vault-chat/mls-pair-device-proof/v1\x00"
const pairIntentDomain = "vault-chat/mls-pair-device-intent/v1\x00"

var ErrInvalidPairProof = errors.New("invalid MLS pair device proof")

// PairProofIntent is the outer fresh proof, not an MLS manifest or receipt.
// Deployment is a provisioned, stable, nonzero server instance UUID, never
// obtained from an untrusted request. Family is the active login family read
// from Auth, not the historical enrolled_session_id. UUID wire decoders must
// reject alternate representations before constructing these typed values.
type PairProofIntent struct {
	Operation                                              PairProofOperation
	Role                                                   PairProofRole
	Deployment, Family                                     uuid.UUID
	Room, Group                                            uuid.UUID
	OwnerUser, OwnerDevice, RecipientUser, RecipientDevice uuid.UUID
	OwnerTrust, RecipientTrust                             uint64
	Binding, Reference, Manifest                           [32]byte
}

// Actor returns the signed actor identity, never an externally supplied role
// override. It does not authenticate the actor or permit any database action.
func (i PairProofIntent) Actor() (uuid.UUID, uuid.UUID, error) {
	if err := i.validate(); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	if i.Role == PairProofOwner {
		return i.OwnerUser, i.OwnerDevice, nil
	}
	return i.RecipientUser, i.RecipientDevice, nil
}

func (i PairProofIntent) validate() error {
	for _, id := range [...]uuid.UUID{i.Deployment, i.Family, i.Room, i.Group, i.OwnerUser, i.OwnerDevice, i.RecipientUser, i.RecipientDevice} {
		if id == uuid.Nil {
			return ErrInvalidPairProof
		}
	}
	if i.OwnerUser == i.RecipientUser || i.OwnerDevice == i.RecipientDevice || i.OwnerTrust == 0 || i.OwnerTrust > MaxDeviceTrustVersion || i.RecipientTrust == 0 || i.RecipientTrust > MaxDeviceTrustVersion {
		return ErrInvalidPairProof
	}
	if i.Role != PairProofOwner && i.Role != PairProofRecipient {
		return ErrInvalidPairProof
	}
	zero := [32]byte{}
	bound := i.Binding != zero && i.Reference != zero
	switch i.Operation {
	case PairProofTake:
		// Auth chooses an unknown KP only after validating this signed intent.
		if i.Role != PairProofOwner || i.Binding != zero || i.Reference != zero || i.Manifest != zero {
			return ErrInvalidPairProof
		}
	case PairProofPublish:
		if i.Role != PairProofOwner || !bound || i.Manifest == zero {
			return ErrInvalidPairProof
		}
	case PairProofRead, PairProofAck:
		if i.Role != PairProofRecipient || !bound || i.Manifest == zero {
			return ErrInvalidPairProof
		}
	case PairProofBoundStatus:
		if !bound || i.Manifest != zero {
			return ErrInvalidPairProof
		}
	case PairProofManifestStatus:
		if !bound || i.Manifest == zero {
			return ErrInvalidPairProof
		}
	default:
		return ErrInvalidPairProof
	}
	return nil
}

func (i PairProofIntent) appendFields(out []byte) []byte {
	out = append(out, byte(i.Operation), byte(i.Role))
	for _, id := range [...]uuid.UUID{i.Deployment, i.Family, i.Room, i.Group, i.OwnerUser, i.OwnerDevice, i.RecipientUser, i.RecipientDevice} {
		out = append(out, id[:]...)
	}
	out = binary.BigEndian.AppendUint64(out, i.OwnerTrust)
	out = binary.BigEndian.AppendUint64(out, i.RecipientTrust)
	out = append(out, i.Binding[:]...)
	out = append(out, i.Reference[:]...)
	return append(out, i.Manifest[:]...)
}

// PairProofIntentDigest is stored when Auth issues a fresh challenge. No
// challenge bytes or private key are persisted by this codec.
func PairProofIntentDigest(i PairProofIntent) ([32]byte, error) {
	if err := i.validate(); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(i.appendFields([]byte(pairIntentDomain))), nil
}

// CanonicalPairProofStatement accepts structured fields only, never arbitrary
// bytes pre-hashed or supplied by callers. Challenge is a random nonzero 32B.
func CanonicalPairProofStatement(i PairProofIntent, challenge [32]byte) ([]byte, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	if challenge == ([32]byte{}) {
		return nil, ErrInvalidPairProof
	}
	out := append([]byte(pairProofDomain), challenge[:]...)
	return i.appendFields(out), nil
}

// VerifyPairProofSignature checks cryptographic possession only. The caller
// MUST use the registered actor key read under the dual-user transaction lock,
// and bind a still-active family, one-time stored challenge, current device
// trust, actual immutable ledger tuple, room authorization and proof digest.
// In particular success is neither a server ACK nor proof of local MLS state.
func VerifyPairProofSignature(i PairProofIntent, challenge [32]byte, registeredActorKey, signature []byte) bool {
	statement, err := CanonicalPairProofStatement(i, challenge)
	if err != nil || ValidateDevicePublicKey(registeredActorKey) != nil || ValidateDeviceSignature(signature) != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(registeredActorKey), statement, signature)
}
