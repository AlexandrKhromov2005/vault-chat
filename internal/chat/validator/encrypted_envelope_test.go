package validator

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const (
	testRoomID   = "01020304-0506-4708-890a-0b0c0d0e0f10"
	testSenderID = "21222324-2526-4728-892a-2b2c2d2e2f30"
	testClientID = "31323334-3536-4738-893a-3b3c3d3e3f40"
	testGroupID  = "1112131415161718191a1b1c1d1e1f20"
)

func validEnvelopePayload(payload []byte) []byte {
	var buffer bytes.Buffer
	buffer.WriteByte(1)
	room := uuid.MustParse(testRoomID)
	buffer.Write(room[:])
	group := []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20}
	buffer.Write(group)
	_ = binary.Write(&buffer, binary.BigEndian, uint64(12345))
	for _, value := range []string{testSenderID, testClientID} {
		id := uuid.MustParse(value)
		buffer.Write(id[:])
	}
	buffer.WriteByte(1)
	_ = binary.Write(&buffer, binary.BigEndian, uint32(len(payload)))
	buffer.Write(payload)
	return buffer.Bytes()
}

func validEnvelope() []byte {
	return validEnvelopePayload([]byte("test"))
}

func TestParseEncryptedEnvelope(t *testing.T) {
	t.Run("valid metadata", func(t *testing.T) {
		metadata, err := ParseEncryptedEnvelope(validEnvelope())
		require.NoError(t, err)
		require.NotNil(t, metadata)
		require.Equal(t, testRoomID, metadata.RoomID)
		require.Equal(t, testGroupID, metadata.GroupID)
		require.Equal(t, testSenderID, metadata.SenderDeviceID)
		require.Equal(t, testClientID, metadata.ClientMessageID)
		require.Equal(t, uint64(12345), metadata.Epoch)
		require.Equal(t, uint8(1), metadata.ContentType)
	})

	for _, test := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"unknown version", func(data []byte) []byte { data[0] = 2; return data }},
		{"unknown content type", func(data []byte) []byte { data[73] = 2; return data }},
		{"nil room ID", func(data []byte) []byte { clear(data[1:17]); return data }},
		{"nil group ID", func(data []byte) []byte { clear(data[17:33]); return data }},
		{"nil sender ID", func(data []byte) []byte { clear(data[41:57]); return data }},
		{"nil client ID", func(data []byte) []byte { clear(data[57:73]); return data }},
		{"trailing byte", func(data []byte) []byte { return append(data, 0) }},
		{"declared payload too long", func(data []byte) []byte {
			binary.BigEndian.PutUint32(data[74:78], uint32(len(data)-77))
			return data
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseEncryptedEnvelope(test.mutate(validEnvelope()))
			require.Error(t, err)
		})
	}

	for _, test := range []struct {
		name string
		data []byte
	}{
		{"empty input", nil},
		{"empty payload", validEnvelopePayload(nil)},
		{"oversized payload", validEnvelopePayload(make([]byte, maxEncryptedEnvelopeSize))},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseEncryptedEnvelope(test.data)
			require.Error(t, err)
		})
	}

	t.Run("every proper prefix", func(t *testing.T) {
		data := validEnvelope()
		for length := 0; length < len(data); length++ {
			_, err := ParseEncryptedEnvelope(data[:length])
			require.Error(t, err)
		}
	})
}

func FuzzParseEncryptedEnvelope(f *testing.F) {
	f.Add(validEnvelope())
	f.Add([]byte{2})
	f.Add(validEnvelope()[:40])
	f.Add(validEnvelopePayload(make([]byte, maxEncryptedEnvelopeSize)))
	f.Fuzz(func(t *testing.T, data []byte) {
		metadata, err := ParseEncryptedEnvelope(data)
		if err == nil {
			_, parseErr := uuid.Parse(metadata.RoomID)
			require.NoError(t, parseErr)
			require.Len(t, metadata.GroupID, 32)
		}
	})
}
