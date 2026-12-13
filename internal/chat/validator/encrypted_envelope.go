package validator

import "errors"

const maxEncryptedEnvelopeSize = 64 * 1024

// EnvelopeMetadata contains the authenticated outer fields of an encrypted message.
type EnvelopeMetadata struct {
	RoomID string
	GroupID string
	Epoch uint64
	SenderDeviceID string
	ClientMessageID string
	ContentType uint8
}

// ParseEncryptedEnvelope strictly decodes the version-1 TLS envelope header.
func ParseEncryptedEnvelope(data []byte) (*EnvelopeMetadata, error) {
	return nil, errors.New("encrypted envelope is not implemented")
}
