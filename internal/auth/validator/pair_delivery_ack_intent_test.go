package validator

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestPairDeliveryAckDigestMatchesAuthenticatedIntent(t *testing.T) {
	m, e := BuildPairManifest(manifestFixture(), []byte("synthetic commit NOT MLS wire"), []byte("synthetic welcome NOT MLS wire"), []byte("synthetic tree NOT MLS wire"))
	require.NoError(t, e)
	digest, e := PairDeliveryAckDigest(m)
	require.NoError(t, e)
	md, e := PairManifestDigest(m)
	require.NoError(t, e)
	s := m.Scope
	i := PairProofIntent{Operation: PairProofAck, Role: PairProofRecipient, Deployment: uuid.New(), Family: uuid.New(), Room: s.Room, Group: s.Group, OwnerUser: s.OwnerUser, OwnerDevice: s.OwnerDevice, RecipientUser: s.RecipientUser, RecipientDevice: s.RecipientDevice, OwnerTrust: s.OwnerTrust, RecipientTrust: s.RecipientTrust, Binding: s.Binding, Reference: s.Reference, Manifest: md}
	got, e := PairDeliveryAckDigestForIntent(i)
	require.NoError(t, e)
	require.Equal(t, digest, got)
	i.Family = uuid.New()
	i.Deployment = uuid.New()
	got, e = PairDeliveryAckDigestForIntent(i)
	require.NoError(t, e)
	require.Equal(t, digest, got)
	changed := i
	changed.Manifest[0] ^= 1
	got, e = PairDeliveryAckDigestForIntent(changed)
	require.NoError(t, e)
	require.NotEqual(t, digest, got)
	changed = i
	changed.Role = PairProofOwner
	_, e = PairDeliveryAckDigestForIntent(changed)
	require.Error(t, e)
	changed = i
	changed.Operation = PairProofRead
	_, e = PairDeliveryAckDigestForIntent(changed)
	require.Error(t, e)
}
