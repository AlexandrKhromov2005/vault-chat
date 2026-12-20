package validator

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"unicode/utf8"

	"filippo.io/edwards25519"
	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const (
	// DeviceEnrollmentDomain is the domain-separation label of the canonical
	// enrollment statement.
	DeviceEnrollmentDomain = "vault-device-enroll-v1"
	// DeviceAlgorithmEd25519 is the only supported device identity algorithm.
	// It is fixed in the statement and never selected by a request.
	DeviceAlgorithmEd25519 = "ed25519"
	// DeviceEnrollmentAudience binds enrollment statements to the Auth server's
	// JWT issuer identity.
	DeviceEnrollmentAudience = jwt.Issuer
	// DeviceChallengeSize is the raw random challenge length in bytes.
	DeviceChallengeSize = 32
	// DevicePublicKeySize is the raw Ed25519 public key length in bytes.
	DevicePublicKeySize = 32
	// DeviceSignatureSize is the raw Ed25519 signature length in bytes.
	DeviceSignatureSize = 64
	// MaxDeviceEnrollmentStatement bounds the canonical signed statement.
	MaxDeviceEnrollmentStatement = 2048
	// MaxDeviceAudienceLength bounds the audience field of the statement.
	MaxDeviceAudienceLength = 512
	// MaxDeviceAccessTokenLength bounds access tokens on device routes.
	MaxDeviceAccessTokenLength = jwt.MaxTokenLength
	// MaxDeviceTrustWireBytes bounds each opaque DeviceList or DeviceLink wire.
	MaxDeviceTrustWireBytes = 65536
	// MaxDeviceTrustVersion fits the signed PostgreSQL BIGINT representation.
	MaxDeviceTrustVersion = uint64(1<<63 - 1)
)

var (
	// ErrInvalidDeviceID rejects non-canonical or nil device UUIDs.
	ErrInvalidDeviceID = errors.New("invalid device identifier")
	// ErrInvalidDevicePublicKey rejects a public key that is not 32 bytes.
	ErrInvalidDevicePublicKey = errors.New("invalid device public key")
	// ErrInvalidDeviceChallenge rejects a challenge that is not 32 bytes.
	ErrInvalidDeviceChallenge = errors.New("invalid device enrollment challenge")
	// ErrInvalidDeviceSignature rejects a signature that is not 64 bytes.
	ErrInvalidDeviceSignature = errors.New("invalid device enrollment signature")
	// ErrInvalidDeviceEnrollment rejects malformed enrollment statement inputs.
	ErrInvalidDeviceEnrollment = errors.New("invalid device enrollment input")
	// ErrInvalidDeviceEnrollmentAudience rejects a malformed audience field.
	ErrInvalidDeviceEnrollmentAudience = errors.New("invalid device enrollment audience")
	// ErrInvalidDeviceTrust rejects invalid versions and opaque wire budgets.
	ErrInvalidDeviceTrust = errors.New("invalid device trust state")
)

// CanonicalDeviceID validates a nonzero device UUID and returns its canonical
// lowercase hyphenated form.
func CanonicalDeviceID(input string) (string, error) {
	if len(input) == 0 || len(input) > 64 {
		return "", ErrInvalidDeviceID
	}
	id, err := uuid.Parse(input)
	if err != nil || id == uuid.Nil {
		return "", ErrInvalidDeviceID
	}
	return id.String(), nil
}

// ValidateDevicePublicKey checks the fixed Ed25519 public key size, canonical
// point encoding and rejects points whose order divides the cofactor.
func ValidateDevicePublicKey(publicKey []byte) error {
	if len(publicKey) != DevicePublicKeySize {
		return ErrInvalidDevicePublicKey
	}
	point, err := new(edwards25519.Point).SetBytes(publicKey)
	if err != nil {
		return ErrInvalidDevicePublicKey
	}
	if !bytes.Equal(point.Bytes(), publicKey) ||
		point.MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrInvalidDevicePublicKey
	}
	return nil
}

// ValidateDeviceChallenge checks the fixed raw challenge size.
func ValidateDeviceChallenge(challenge []byte) error {
	if len(challenge) != DeviceChallengeSize {
		return ErrInvalidDeviceChallenge
	}
	return nil
}

// ValidateDeviceSignature checks the fixed Ed25519 signature size before
// verification so the standard library never panics on attacker input.
func ValidateDeviceSignature(signature []byte) error {
	if len(signature) != DeviceSignatureSize {
		return ErrInvalidDeviceSignature
	}
	return nil
}

// ValidateDeviceTrust checks storage budgets without treating opaque wire as verified.
func ValidateDeviceTrust(version uint64, listWire, linkWire []byte) error {
	if version == 0 || version > MaxDeviceTrustVersion ||
		len(listWire) == 0 || len(listWire) > MaxDeviceTrustWireBytes ||
		len(linkWire) > MaxDeviceTrustWireBytes || (linkWire != nil && len(linkWire) == 0) ||
		(version == 1 && len(linkWire) != 0) {
		return ErrInvalidDeviceTrust
	}
	return nil
}

// CanonicalDeviceEnrollmentStatement encodes the domain-separated statement
// signed by a device:
//
//	"vault-device-enroll-v1"
//	|| uint32_be(len(audience)) || audience
//	|| uint32_be(len(user_uuid)) || user_uuid
//	|| uint32_be(len(device_uuid)) || device_uuid
//	|| uint32_be(len("ed25519")) || "ed25519"
//	|| uint32_be(len(challenge)) || challenge[32]
//	|| uint32_be(len(public_key)) || public_key[32]
//
// UUIDs must already be canonical; the algorithm marker is always the fixed
// Ed25519 marker and cannot be supplied by a caller.
func CanonicalDeviceEnrollmentStatement(
	audience, userID, deviceID string,
	challenge, publicKey []byte,
) ([]byte, error) {
	if len(audience) == 0 || len(audience) > MaxDeviceAudienceLength || !utf8.ValidString(audience) {
		return nil, ErrInvalidDeviceEnrollmentAudience
	}
	canonicalUser, err := CanonicalUserID(userID)
	if err != nil || canonicalUser != userID {
		return nil, ErrInvalidDeviceEnrollment
	}
	canonicalDevice, err := CanonicalDeviceID(deviceID)
	if err != nil || canonicalDevice != deviceID {
		return nil, ErrInvalidDeviceID
	}
	if err := ValidateDeviceChallenge(challenge); err != nil {
		return nil, err
	}
	if err := ValidateDevicePublicKey(publicKey); err != nil {
		return nil, err
	}

	statement := make([]byte, 0, len(DeviceEnrollmentDomain)+180+len(audience))
	statement = append(statement, DeviceEnrollmentDomain...)
	statement = appendDeviceField(statement, []byte(audience))
	statement = appendDeviceField(statement, []byte(userID))
	statement = appendDeviceField(statement, []byte(deviceID))
	statement = appendDeviceField(statement, []byte(DeviceAlgorithmEd25519))
	statement = appendDeviceField(statement, challenge)
	statement = appendDeviceField(statement, publicKey)
	if len(statement) > MaxDeviceEnrollmentStatement {
		return nil, ErrInvalidDeviceEnrollment
	}
	return statement, nil
}

func appendDeviceField(dst, field []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(field)))
	return append(dst, field...)
}

// VerifyDeviceEnrollmentSignature verifies a standard Ed25519 signature over a
// bounded statement. Malformed lengths return false without panicking.
func VerifyDeviceEnrollmentSignature(publicKey, statement, signature []byte) bool {
	if ValidateDevicePublicKey(publicKey) != nil || len(signature) != DeviceSignatureSize ||
		len(statement) == 0 || len(statement) > MaxDeviceEnrollmentStatement {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), statement, signature)
}
