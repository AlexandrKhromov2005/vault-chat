package pairdelivery

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairtranscript"
)

func TestManifestObservationWireExactPhaseScopeAndReceipt(t *testing.T) {
	room, owner, recipient := uuid.New(), uuid.New(), uuid.New()
	i := ChallengeIntent{Operation: ManifestStatus, Role: Owner, Fields: TakeFields{GroupID: uuid.New(), OwnerDeviceID: uuid.New(), RecipientDeviceID: uuid.New(), OwnerTrust: 1, RecipientTrust: 2}, Binding: [32]byte{1}, Reference: [32]byte{2}, Manifest: [32]byte{3}}
	now := time.UnixMicro(1700000000000000)
	o := ManifestObservation{RoomID: room, OwnerUserID: owner, RecipientUserID: recipient, Intent: i, Epoch: 1, Phase: ManifestPublished, PublishedAt: now, ObservedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour)}
	got, e := DecodeManifestObservation(EncodeManifestObservation(o), i, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, o, got)
	d, e := pairtranscript.AckDigest(pairtranscript.AckIdentity{Binding: i.Binding, Manifest: i.Manifest, Reference: i.Reference, Room: room, Group: i.Fields.GroupID, OwnerUser: owner, OwnerDevice: i.Fields.OwnerDeviceID, RecipientUser: recipient, RecipientDevice: i.Fields.RecipientDeviceID, OwnerTrust: 1, RecipientTrust: 2})
	require.NoError(t, e)
	o.Phase = ManifestAcknowledged
	o.Ack = &AckReceipt{Binding: i.Binding, Manifest: i.Manifest, AckDigest: d, RecipientSignature: [64]byte{1}, AcknowledgedAt: now, ExpiresAt: o.ExpiresAt}
	wire := EncodeManifestObservation(o)
	got, e = DecodeManifestObservation(wire, i, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, o, got)
	for _, tc := range []struct {
		name string
		edit func(*pb.ManifestObservationResult)
	}{
		{"unknown", func(p *pb.ManifestObservationResult) { p.ProtoReflect().SetUnknown([]byte{0x78, 1}) }},
		{"nested-fields", func(p *pb.ManifestObservationResult) { p.Fields.Fields.ProtoReflect().SetUnknown([]byte{0x78, 1}) }},
		{"nested-ack", func(p *pb.ManifestObservationResult) { p.Ack.ProtoReflect().SetUnknown([]byte{0x78, 1}) }},
		{"phase", func(p *pb.ManifestObservationResult) { p.Phase = 99 }},
		{"published-with-ack", func(p *pb.ManifestObservationResult) {
			p.Phase = pb.ManifestObservationPhase_MANIFEST_OBSERVATION_PHASE_PUBLISHED
		}},
		{"missing-ack", func(p *pb.ManifestObservationResult) { p.Ack = nil }},
		{"digest", func(p *pb.ManifestObservationResult) { p.Ack.AckDigest[0] ^= 1 }},
		{"signature-length", func(p *pb.ManifestObservationResult) { p.Ack.RecipientSignature = []byte{1} }},
		{"scope", func(p *pb.ManifestObservationResult) { p.Fields.Reference[0] ^= 1 }},
		{"time", func(p *pb.ManifestObservationResult) { p.ObservedAtUnixMicros = p.ExpiresAtUnixMicros }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := proto.Clone(wire).(*pb.ManifestObservationResult)
			tc.edit(bad)
			out, e := DecodeManifestObservation(bad, i, room, owner, recipient)
			require.Error(t, e)
			require.Equal(t, ManifestObservation{}, out)
		})
	}
}
