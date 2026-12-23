package validator

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type envelopeV1Fixture struct {
	Metadata struct {
		Version         uint8  `json:"version"`
		RoomID          string `json:"room_id"`
		GroupID         string `json:"group_id"`
		Epoch           uint64 `json:"epoch"`
		SenderDeviceID  string `json:"sender_device_id"`
		ClientMessageID string `json:"client_message_id"`
		ContentType     uint8  `json:"content_type"`
		PrivateMessage  string `json:"private_message"`
	} `json:"metadata"`
	EnvelopeHex string `json:"envelope_hex"`
	AADHex      string `json:"aad_hex"`
}

func loadEnvelopeV1Fixture(t *testing.T) envelopeV1Fixture {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "interop", "e2ee", "test-vectors", "envelope-v1.json"))
	require.NoError(t, err)
	var fixture envelopeV1Fixture
	require.NoError(t, json.Unmarshal(data, &fixture))
	return fixture
}

func TestParseEncryptedEnvelopeSharedV1Fixture(t *testing.T) {
	fixture := loadEnvelopeV1Fixture(t)
	require.Equal(t, uint8(1), fixture.Metadata.Version)

	data, err := hex.DecodeString(fixture.EnvelopeHex)
	require.NoError(t, err)
	payload, err := hex.DecodeString(fixture.Metadata.PrivateMessage)
	require.NoError(t, err)
	require.Equal(t, envelopeHeaderSize+len(payload), len(data))

	metadata, err := ParseEncryptedEnvelope(data)
	require.NoError(t, err)
	require.NotNil(t, metadata)
	require.Equal(t, fixture.Metadata.RoomID, metadata.RoomID)
	require.Equal(t, fixture.Metadata.GroupID, metadata.GroupID)
	require.Equal(t, fixture.Metadata.Epoch, metadata.Epoch)
	require.Equal(t, fixture.Metadata.SenderDeviceID, metadata.SenderDeviceID)
	require.Equal(t, fixture.Metadata.ClientMessageID, metadata.ClientMessageID)
	require.Equal(t, fixture.Metadata.ContentType, metadata.ContentType)
	require.Equal(t, fixture.AADHex, hex.EncodeToString(data[:envelopeLengthOffset]))

	previousVariableLength, err := hex.DecodeString(fixture.AADHex + "04" + fixture.Metadata.PrivateMessage)
	require.NoError(t, err)
	_, err = ParseEncryptedEnvelope(previousVariableLength)
	require.Error(t, err)

	for length := 0; length < len(data); length++ {
		_, err := ParseEncryptedEnvelope(data[:length])
		require.Error(t, err, "accepted proper prefix of length %d", length)
	}

	oversizedLength := append([]byte(nil), data[:envelopeHeaderSize]...)
	binary.BigEndian.PutUint32(oversizedLength[envelopeLengthOffset:envelopeHeaderSize], ^uint32(0))
	oversizedLength = append(oversizedLength, 1)
	_, err = ParseEncryptedEnvelope(oversizedLength)
	require.Error(t, err)
}
