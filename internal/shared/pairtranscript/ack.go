// Package pairtranscript owns the stable pair-delivery ACK public transcript.
// It authenticates nothing by itself; device proofs/manifest verification
// remain in the transaction-bound Auth operation.
package pairtranscript

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
)

type AckIdentity struct {
	Binding, Manifest, Reference                                        [32]byte
	Room, Group, OwnerUser, OwnerDevice, RecipientUser, RecipientDevice uuid.UUID
	OwnerTrust, RecipientTrust                                          uint64
}

func AckStatement(a AckIdentity) ([]byte, error) {
	zero := [32]byte{}
	if a.Binding == zero || a.Manifest == zero || a.Reference == zero || a.OwnerUser == a.RecipientUser || a.OwnerDevice == a.RecipientDevice || a.OwnerTrust == 0 || a.OwnerTrust > uint64(1<<63-1) || a.RecipientTrust == 0 || a.RecipientTrust > uint64(1<<63-1) {
		return nil, errors.New("invalid pair ACK identity")
	}
	out := append([]byte("vault-chat/mls-pair-delivery-ack/v1\x00"), a.Binding[:]...)
	out = append(out, a.Manifest[:]...)
	for _, id := range [...]uuid.UUID{a.Room, a.Group, a.OwnerUser, a.OwnerDevice, a.RecipientUser, a.RecipientDevice} {
		if id == uuid.Nil {
			return nil, errors.New("invalid pair ACK identity")
		}
		out = append(out, id[:]...)
	}
	out = binary.BigEndian.AppendUint64(out, a.OwnerTrust)
	out = binary.BigEndian.AppendUint64(out, a.RecipientTrust)
	out = binary.BigEndian.AppendUint64(out, 1) // initial pair bootstrap epoch, not caller choice
	return append(out, a.Reference[:]...), nil
}
func AckDigest(a AckIdentity) ([32]byte, error) {
	s, e := AckStatement(a)
	if e != nil {
		return [32]byte{}, e
	}
	return sha256.Sum256(s), nil
}
