package validator

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"github.com/google/uuid"
)

const pairDeliveryAckDomain = "vault-chat/mls-pair-delivery-ack/v1\x00"

// CanonicalPairDeliveryAckStatement binds the recipient's stable delivery
// signature to the exact canonical owner manifest. The digest is recomputed
// here, never a caller-chosen local ACK identifier. A valid signature asserts
// that the registered device signed this statement, NOT durable local/native
// MLS installation, successful Update Commit or permission to send.
func CanonicalPairDeliveryAckStatement(m PairManifest) ([]byte, error) {
	manifestDigest, err := PairManifestDigest(m)
	if err != nil {
		return nil, err
	}
	s := m.Scope
	out := append([]byte(pairDeliveryAckDomain), s.Binding[:]...)
	out = append(out, manifestDigest[:]...)
	for _, id := range [...]uuid.UUID{s.Room, s.Group, s.OwnerUser, s.OwnerDevice, s.RecipientUser, s.RecipientDevice} {
		out = append(out, id[:]...)
	}
	out = binary.BigEndian.AppendUint64(out, s.OwnerTrust)
	out = binary.BigEndian.AppendUint64(out, s.RecipientTrust)
	out = binary.BigEndian.AppendUint64(out, s.Epoch)
	return append(out, s.Reference[:]...), nil
}

// PairDeliveryAckDigest is stable across fresh outer challenges, and separate
// from native local journal acknowledgement identities.
func PairDeliveryAckDigest(m PairManifest) ([32]byte, error) {
	statement, err := CanonicalPairDeliveryAckStatement(m)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(statement), nil
}

// VerifyPairDeliveryAckSignature requires the current registered RECIPIENT
// device key. The server must also independently verify the owner manifest,
// exact immutable ledger, current trust and authenticated outer proof.
func VerifyPairDeliveryAckSignature(m PairManifest, registeredRecipientKey, signature []byte) bool {
	statement, err := CanonicalPairDeliveryAckStatement(m)
	if err != nil || ValidateDevicePublicKey(registeredRecipientKey) != nil || ValidateDeviceSignature(signature) != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(registeredRecipientKey), statement, signature)
}
