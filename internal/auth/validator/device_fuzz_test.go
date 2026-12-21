package validator_test

import (
	"bytes"
	"testing"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

func FuzzDeviceEnrollmentStatement(f *testing.F) {
	challenge := bytes.Repeat([]byte{1}, validator.DeviceChallengeSize)
	publicKey := bytes.Repeat([]byte{2}, validator.DevicePublicKeySize)
	f.Add(validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, publicKey)
	f.Add("", deviceTestUserID, deviceTestDeviceID, challenge, publicKey)
	f.Add("other", "bad", deviceTestDeviceID, challenge[:1], publicKey)
	f.Add("other", deviceTestUserID, "00000000-0000-0000-0000-000000000000", challenge, publicKey)

	f.Fuzz(func(t *testing.T, audience, userID, deviceID string, challenge, publicKey []byte) {
		if len(audience) > 4096 || len(userID) > 4096 || len(deviceID) > 4096 || len(challenge) > 4096 || len(publicKey) > 4096 {
			t.Skip("input too large")
		}
		first, err1 := validator.CanonicalDeviceEnrollmentStatement(audience, userID, deviceID, challenge, publicKey)
		second, err2 := validator.CanonicalDeviceEnrollmentStatement(audience, userID, deviceID, challenge, publicKey)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic validation")
		}
		if err1 != nil {
			return
		}
		if !bytes.Equal(first, second) {
			t.Fatalf("non-deterministic statement")
		}
		if len(first) > validator.MaxDeviceEnrollmentStatement {
			t.Fatalf("accepted statement of length %d", len(first))
		}
		if len(challenge) != validator.DeviceChallengeSize || len(publicKey) != validator.DevicePublicKeySize {
			t.Fatalf("accepted malformed challenge/public key sizes: %d/%d", len(challenge), len(publicKey))
		}
	})
}

func FuzzDeviceEnrollmentSignatureVerification(f *testing.F) {
	f.Add(make([]byte, validator.DevicePublicKeySize), []byte("statement"), make([]byte, validator.DeviceSignatureSize))
	f.Add(make([]byte, 3), []byte{}, make([]byte, 7))
	f.Add(make([]byte, validator.DevicePublicKeySize), make([]byte, 3000), make([]byte, validator.DeviceSignatureSize))

	f.Fuzz(func(t *testing.T, publicKey, statement, signature []byte) {
		if len(publicKey) > 4096 || len(statement) > 8192 || len(signature) > 4096 {
			t.Skip("input too large")
		}
		_ = validator.VerifyDeviceEnrollmentSignature(publicKey, statement, signature)
	})
}
