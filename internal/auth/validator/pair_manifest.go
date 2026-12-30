package validator

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
)

const (
	MaxPairCommitBytes  = 131072
	MaxPairWelcomeBytes = 65536
	MaxPairTreeBytes    = 131072
	pairManifestDomain  = "vault-chat/mls-pair-manifest/v1\x00"
)

var ErrInvalidPairManifest = errors.New("invalid MLS pair manifest")

// PairManifestScope is the immutable consumed binding, not a proof challenge
// or an MLS validation result. The server reconstructs it from its exact
// ledger and initial epoch=1. Clients must independently verify actual MLS.
type PairManifestScope struct {
	Binding                                                             [32]byte
	Room, Group, OwnerUser, OwnerDevice, RecipientUser, RecipientDevice uuid.UUID
	OwnerTrust, RecipientTrust, Epoch                                   uint64
	Reference, WireDigest                                               [32]byte
}

// PairManifestArtifact is bounded exact wire metadata, not trusted client input.
type PairManifestArtifact struct {
	Size   uint32
	Digest [32]byte
}

// PairManifest binds the three ordered opaque artifacts to one consumed scope.
type PairManifest struct {
	Scope                 PairManifestScope
	Commit, Welcome, Tree PairManifestArtifact
}

// ValidatePairManifestArtifactLengths rejects empty or oversized wire before copying or hashing.
func ValidatePairManifestArtifactLengths(commit, welcome, tree []byte) error {
	if len(commit) == 0 || len(commit) > MaxPairCommitBytes || len(welcome) == 0 || len(welcome) > MaxPairWelcomeBytes || len(tree) == 0 || len(tree) > MaxPairTreeBytes {
		return ErrInvalidPairManifest
	}
	return nil
}

// BuildPairManifest hashes exact opaque wire in the canonical Commit, Welcome,
// RatchetTree order. Bounds are checked before hashing; no claimed digest or
// artifact length from an untrusted request is accepted here.
func BuildPairManifest(s PairManifestScope, commit, welcome, tree []byte) (PairManifest, error) {
	if err := ValidatePairManifestArtifactLengths(commit, welcome, tree); err != nil {
		return PairManifest{}, err
	}
	m := PairManifest{Scope: s, Commit: PairManifestArtifact{uint32(len(commit)), sha256.Sum256(commit)}, Welcome: PairManifestArtifact{uint32(len(welcome)), sha256.Sum256(welcome)}, Tree: PairManifestArtifact{uint32(len(tree)), sha256.Sum256(tree)}}
	if err := m.validate(); err != nil {
		return PairManifest{}, err
	}
	return m, nil
}
func (m PairManifest) validate() error {
	s := m.Scope
	zero := [32]byte{}
	if s.Binding == zero || s.Reference == zero || s.Epoch != 1 || s.OwnerTrust == 0 || s.OwnerTrust > MaxDeviceTrustVersion || s.RecipientTrust == 0 || s.RecipientTrust > MaxDeviceTrustVersion || s.OwnerUser == s.RecipientUser || s.OwnerDevice == s.RecipientDevice {
		return ErrInvalidPairManifest
	}
	for _, id := range [...]uuid.UUID{s.Room, s.Group, s.OwnerUser, s.OwnerDevice, s.RecipientUser, s.RecipientDevice} {
		if id == uuid.Nil {
			return ErrInvalidPairManifest
		}
	}
	if m.Commit.Size == 0 || m.Commit.Size > MaxPairCommitBytes || m.Welcome.Size == 0 || m.Welcome.Size > MaxPairWelcomeBytes || m.Tree.Size == 0 || m.Tree.Size > MaxPairTreeBytes {
		return ErrInvalidPairManifest
	}
	return nil
}

// CanonicalPairManifestStatement is independent of the rotating outer proof.
// UUIDs are raw network bytes; fixed-size integers are unsigned big endian.
// This also permits reconstruction from stored artifact digests after purge;
// initial publication must build from actual bounded wire, not metadata alone.
func CanonicalPairManifestStatement(m PairManifest) ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	s := m.Scope
	out := append([]byte(pairManifestDomain), s.Binding[:]...)
	for _, id := range [...]uuid.UUID{s.Room, s.Group, s.OwnerUser, s.OwnerDevice, s.RecipientUser, s.RecipientDevice} {
		out = append(out, id[:]...)
	}
	out = binary.BigEndian.AppendUint64(out, s.OwnerTrust)
	out = binary.BigEndian.AppendUint64(out, s.RecipientTrust)
	out = binary.BigEndian.AppendUint64(out, s.Epoch)
	out = append(out, s.Reference[:]...)
	out = append(out, s.WireDigest[:]...)
	for _, a := range [...]PairManifestArtifact{m.Commit, m.Welcome, m.Tree} {
		out = binary.BigEndian.AppendUint32(out, a.Size)
		out = append(out, a.Digest[:]...)
	}
	return out, nil
}

// PairManifestDigest hashes the exact canonical stable statement.
func PairManifestDigest(m PairManifest) ([32]byte, error) {
	statement, err := CanonicalPairManifestStatement(m)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(statement), nil
}

// VerifyPairManifestSignature verifies the exact stable owner signature with
// the current registered owner key. It is not proof of durable local state or
// of valid MLS artifact semantics and never means recipient acknowledgement.
func VerifyPairManifestSignature(m PairManifest, registeredOwnerKey, signature []byte) bool {
	statement, err := CanonicalPairManifestStatement(m)
	if err != nil || ValidateDevicePublicKey(registeredOwnerKey) != nil || ValidateDeviceSignature(signature) != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(registeredOwnerKey), statement, signature)
}
