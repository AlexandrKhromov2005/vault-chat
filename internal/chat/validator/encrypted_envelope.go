package validator

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

const (
	maxEncryptedEnvelopeSize = 64 * 1024
	envelopeVersionOffset    = 0
	envelopeRoomOffset       = 1
	envelopeGroupOffset      = 17
	envelopeEpochOffset      = 33
	envelopeSenderOffset     = 41
	envelopeClientOffset     = 57
	envelopeContentOffset    = 73
	envelopeLengthOffset     = 74
	envelopeHeaderSize       = 78
)

// EnvelopeMetadata contains the authenticated outer fields of an encrypted message.
type EnvelopeMetadata struct {
	RoomID          string
	GroupID         string
	Epoch           uint64
	SenderDeviceID  string
	ClientMessageID string
	ContentType     uint8
}

// ParseEncryptedEnvelope strictly decodes the version-1 TLS envelope header.
func ParseEncryptedEnvelope(data []byte) (*EnvelopeMetadata, error) {
	if len(data) > maxEncryptedEnvelopeSize {
		return nil, errors.New("encrypted envelope exceeds 64 KiB")
	}
	if len(data) < envelopeHeaderSize+1 {
		return nil, errors.New("truncated encrypted envelope")
	}
	if data[envelopeVersionOffset] != 1 {
		return nil, fmt.Errorf("unsupported envelope version: %d", data[envelopeVersionOffset])
	}
	if data[envelopeContentOffset] != 1 {
		return nil, fmt.Errorf("unsupported content type: %d", data[envelopeContentOffset])
	}
	for _, id := range []struct {
		name   string
		offset int
	}{
		{"room", envelopeRoomOffset},
		{"group", envelopeGroupOffset},
		{"sender device", envelopeSenderOffset},
		{"client message", envelopeClientOffset},
	} {
		if allZero(data[id.offset : id.offset+16]) {
			return nil, fmt.Errorf("nil %s ID", id.name)
		}
	}
	payloadLength := uint64(binary.BigEndian.Uint32(data[envelopeLengthOffset:envelopeHeaderSize]))
	if payloadLength == 0 {
		return nil, errors.New("empty MLS private message")
	}
	if uint64(envelopeHeaderSize)+payloadLength != uint64(len(data)) {
		return nil, errors.New("encrypted envelope length mismatch")
	}
	return &EnvelopeMetadata{
		RoomID:          canonicalUUID(data[envelopeRoomOffset:envelopeGroupOffset]),
		GroupID:         hex.EncodeToString(data[envelopeGroupOffset:envelopeEpochOffset]),
		Epoch:           binary.BigEndian.Uint64(data[envelopeEpochOffset:envelopeContentOffset]),
		SenderDeviceID:  canonicalUUID(data[envelopeSenderOffset:envelopeClientOffset]),
		ClientMessageID: canonicalUUID(data[envelopeClientOffset:envelopeContentOffset]),
		ContentType:     data[envelopeContentOffset],
	}, nil
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func canonicalUUID(data []byte) string {
	var id uuid.UUID
	copy(id[:], data)
	return id.String()
}
