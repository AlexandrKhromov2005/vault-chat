package validator

import (
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairtranscript"
)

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
	return pairDeliveryAckStatement(m.Scope, manifestDigest)
}

func pairDeliveryAckStatement(s PairManifestScope, manifestDigest [32]byte) ([]byte, error) {
	return pairtranscript.AckStatement(pairtranscript.AckIdentity{Binding: s.Binding, Manifest: manifestDigest, Reference: s.Reference, Room: s.Room, Group: s.Group, OwnerUser: s.OwnerUser, OwnerDevice: s.OwnerDevice, RecipientUser: s.RecipientUser, RecipientDevice: s.RecipientDevice, OwnerTrust: s.OwnerTrust, RecipientTrust: s.RecipientTrust})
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

// PairDeliveryAckDigestForIntent checks the stable receipt identity against an
// already authenticated exact ACK intent. It is not owner-manifest validation,
// proof verification or a receipt grant. The storage action must still verify
// both real registered signatures over the authoritative retained manifest.
func PairDeliveryAckDigestForIntent(i PairProofIntent) ([32]byte, error) {
	if i.Operation != PairProofAck || i.Role != PairProofRecipient || i.validate() != nil {
		return [32]byte{}, ErrInvalidPairManifest
	}
	scope := PairManifestScope{Binding: i.Binding, Room: i.Room, Group: i.Group, OwnerUser: i.OwnerUser, OwnerDevice: i.OwnerDevice, RecipientUser: i.RecipientUser, RecipientDevice: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust, Epoch: 1, Reference: i.Reference}
	statement, err := pairDeliveryAckStatement(scope, i.Manifest)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(statement), nil
}
