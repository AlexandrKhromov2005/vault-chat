package validator_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

const (
	deviceTestUserID   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	deviceTestDeviceID = "33333333-3333-4333-8333-333333333333"
)

func TestCanonicalDeviceEnrollmentStatement(t *testing.T) {
	challenge := bytes.Repeat([]byte{0x11}, validator.DeviceChallengeSize)
	publicKey := make([]byte, validator.DevicePublicKeySize)
	for i := range publicKey {
		publicKey[i] = byte(i)
	}

	statement, err := validator.CanonicalDeviceEnrollmentStatement(
		validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, publicKey,
	)
	require.NoError(t, err)
	require.LessOrEqual(t, len(statement), validator.MaxDeviceEnrollmentStatement)
	require.Equal(t, validator.DeviceEnrollmentDomain, string(statement[:len(validator.DeviceEnrollmentDomain)]))

	rest := statement[len(validator.DeviceEnrollmentDomain):]
	wantFields := [][]byte{
		[]byte(validator.DeviceEnrollmentAudience),
		[]byte(deviceTestUserID),
		[]byte(deviceTestDeviceID),
		[]byte(validator.DeviceAlgorithmEd25519),
		challenge,
		publicKey,
	}
	for i, want := range wantFields {
		require.GreaterOrEqualf(t, len(rest), 4, "field %d prefix", i)
		n := int(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		require.GreaterOrEqualf(t, len(rest), n, "field %d length", i)
		require.Equal(t, want, rest[:n], "field %d", i)
		rest = rest[n:]
	}
	require.Empty(t, rest, "statement has no trailing bytes")
}

func TestCanonicalDeviceEnrollmentStatement_WebVector(t *testing.T) {
	challenge := bytes.Repeat([]byte{0x11}, validator.DeviceChallengeSize)
	publicKey := make([]byte, validator.DevicePublicKeySize)
	for i := range publicKey {
		publicKey[i] = byte(i)
	}
	statement, err := validator.CanonicalDeviceEnrollmentStatement(
		validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, publicKey,
	)
	require.NoError(t, err)
	const want = "7661756c742d6465766963652d656e726f6c6c2d7631" +
		"0000000f7661756c742d636861742d61757468" +
		"0000002461616161616161612d616161612d346161612d386161612d616161616161616161616161" +
		"0000002433333333333333332d333333332d343333332d383333332d333333333333333333333333" +
		"0000000765643235353139" +
		"000000201111111111111111111111111111111111111111111111111111111111111111" +
		"00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	require.Equal(t, want, hex.EncodeToString(statement))
}

func TestCanonicalDeviceEnrollmentStatement_DistinguishesEveryBoundField(t *testing.T) {
	challenge := bytes.Repeat([]byte{0x22}, validator.DeviceChallengeSize)
	publicKey := bytes.Repeat([]byte{0x33}, validator.DevicePublicKeySize)
	base, err := validator.CanonicalDeviceEnrollmentStatement(
		validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, publicKey,
	)
	require.NoError(t, err)

	otherUser := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	otherDevice := "44444444-4444-4444-8444-444444444444"
	otherChallenge := bytes.Repeat([]byte{0x44}, validator.DeviceChallengeSize)
	otherKey := bytes.Repeat([]byte{0x55}, validator.DevicePublicKeySize)
	cases := []struct {
		name      string
		audience  string
		userID    string
		deviceID  string
		challenge []byte
		key       []byte
	}{
		{"audience", "other-audience", deviceTestUserID, deviceTestDeviceID, challenge, publicKey},
		{"user", validator.DeviceEnrollmentAudience, otherUser, deviceTestDeviceID, challenge, publicKey},
		{"device", validator.DeviceEnrollmentAudience, deviceTestUserID, otherDevice, challenge, publicKey},
		{"challenge", validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, otherChallenge, publicKey},
		{"key", validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, otherKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			other, err := validator.CanonicalDeviceEnrollmentStatement(
				tc.audience, tc.userID, tc.deviceID, tc.challenge, tc.key,
			)
			require.NoError(t, err)
			require.NotEqual(t, base, other)
		})
	}
}

func TestCanonicalDeviceEnrollmentStatement_RejectsMalformedInput(t *testing.T) {
	challenge := bytes.Repeat([]byte{1}, validator.DeviceChallengeSize)
	publicKey := bytes.Repeat([]byte{2}, validator.DevicePublicKeySize)
	cases := []struct {
		name                       string
		audience, userID, deviceID string
		challenge, publicKey       []byte
		wantErr                    error
	}{
		{"empty audience", "", deviceTestUserID, deviceTestDeviceID, challenge, publicKey, validator.ErrInvalidDeviceEnrollmentAudience},
		{"oversized audience", strings.Repeat("a", validator.MaxDeviceAudienceLength+1), deviceTestUserID, deviceTestDeviceID, challenge, publicKey, validator.ErrInvalidDeviceEnrollmentAudience},
		{"non-utf8 audience", "\xff", deviceTestUserID, deviceTestDeviceID, challenge, publicKey, validator.ErrInvalidDeviceEnrollmentAudience},
		{"invalid user", validator.DeviceEnrollmentAudience, "not-a-user", deviceTestDeviceID, challenge, publicKey, validator.ErrInvalidDeviceEnrollment},
		{"nil user", validator.DeviceEnrollmentAudience, "00000000-0000-0000-0000-000000000000", deviceTestDeviceID, challenge, publicKey, validator.ErrInvalidDeviceEnrollment},
		{"invalid device", validator.DeviceEnrollmentAudience, deviceTestUserID, "not-a-device", challenge, publicKey, validator.ErrInvalidDeviceID},
		{"nil device", validator.DeviceEnrollmentAudience, deviceTestUserID, "00000000-0000-0000-0000-000000000000", challenge, publicKey, validator.ErrInvalidDeviceID},
		{"short challenge", validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge[:31], publicKey, validator.ErrInvalidDeviceChallenge},
		{"long challenge", validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, append(challenge, 0), publicKey, validator.ErrInvalidDeviceChallenge},
		{"short key", validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, publicKey[:31], validator.ErrInvalidDevicePublicKey},
		{"long key", validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, append(publicKey, 0), validator.ErrInvalidDevicePublicKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validator.CanonicalDeviceEnrollmentStatement(
				tc.audience, tc.userID, tc.deviceID, tc.challenge, tc.publicKey,
			)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestDeviceEnrollmentSignatureVerification(t *testing.T) {
	seed := bytes.Repeat([]byte{0x7a}, ed25519.SeedSize)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	challenge := bytes.Repeat([]byte{0x5c}, validator.DeviceChallengeSize)
	statement, err := validator.CanonicalDeviceEnrollmentStatement(
		validator.DeviceEnrollmentAudience, deviceTestUserID, deviceTestDeviceID, challenge, publicKey,
	)
	require.NoError(t, err)
	signature := ed25519.Sign(privateKey, statement)
	require.Len(t, signature, validator.DeviceSignatureSize)
	require.True(t, validator.VerifyDeviceEnrollmentSignature(publicKey, statement, signature))

	// Every bound field change invalidates the signature.
	otherUser, err := validator.CanonicalDeviceEnrollmentStatement(
		validator.DeviceEnrollmentAudience, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", deviceTestDeviceID, challenge, publicKey,
	)
	require.NoError(t, err)
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey, otherUser, signature))

	otherAudience, err := validator.CanonicalDeviceEnrollmentStatement(
		"other-audience", deviceTestUserID, deviceTestDeviceID, challenge, publicKey,
	)
	require.NoError(t, err)
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey, otherAudience, signature))

	tampered := append([]byte(nil), signature...)
	tampered[0] ^= 0xff
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey, statement, tampered))
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey, statement, signature[:63]))
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey[:31], statement, signature))
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey, make([]byte, validator.MaxDeviceEnrollmentStatement+1), signature))
}

func TestDeviceEnrollmentSignatureRejectsSmallOrderIdentity(t *testing.T) {
	publicKey := make([]byte, validator.DevicePublicKeySize)
	publicKey[0] = 1
	statement := []byte("synthetic device enrollment statement")

	signature := make([]byte, validator.DeviceSignatureSize)
	signature[0] = 0x58
	for i := 1; i < 32; i++ {
		signature[i] = 0x66
	}
	signature[32] = 1
	require.True(t, ed25519.Verify(ed25519.PublicKey(publicKey), statement, signature),
		"the standard-library precondition for this regression changed")
	require.False(t, validator.VerifyDeviceEnrollmentSignature(publicKey, statement, signature))
}

func TestDeviceInputValidation(t *testing.T) {
	canonical, err := validator.CanonicalDeviceID(strings.ToUpper(deviceTestDeviceID))
	require.NoError(t, err)
	require.Equal(t, deviceTestDeviceID, canonical)
	for _, bad := range []string{"", "not-a-uuid", "00000000-0000-0000-0000-000000000000", strings.Repeat("a", validator.MaxDeviceEnrollmentStatement+1)} {
		_, err := validator.CanonicalDeviceID(bad)
		require.ErrorIs(t, err, validator.ErrInvalidDeviceID, bad)
	}
	validKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x19}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	require.NoError(t, validator.ValidateDevicePublicKey(validKey))
	require.ErrorIs(t, validator.ValidateDevicePublicKey(make([]byte, validator.DevicePublicKeySize)), validator.ErrInvalidDevicePublicKey)
	require.ErrorIs(t, validator.ValidateDevicePublicKey(nil), validator.ErrInvalidDevicePublicKey)
	require.ErrorIs(t, validator.ValidateDevicePublicKey(make([]byte, validator.DevicePublicKeySize+1)), validator.ErrInvalidDevicePublicKey)
	require.NoError(t, validator.ValidateDeviceChallenge(make([]byte, validator.DeviceChallengeSize)))
	require.ErrorIs(t, validator.ValidateDeviceChallenge(make([]byte, validator.DeviceChallengeSize-1)), validator.ErrInvalidDeviceChallenge)
	require.NoError(t, validator.ValidateDeviceSignature(make([]byte, validator.DeviceSignatureSize)))
	require.ErrorIs(t, validator.ValidateDeviceSignature(make([]byte, validator.DeviceSignatureSize-1)), validator.ErrInvalidDeviceSignature)
}
