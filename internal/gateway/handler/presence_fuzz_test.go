package handler

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// FuzzPresenceQuery checks that only canonical room UUIDs and canonical
// member pages reach Chat.
func FuzzPresenceQuery(f *testing.F) {
	const room = "5e0a6c1d-2b3f-4c5d-8e9f-0a1b2c3d4e5f"
	f.Add(room, "cursor=0b5f1f7a-6a7e-4d8e-9a43-3f2f4c1d2e10&limit=10")
	f.Add(room, "limit=100&limit=1")
	f.Add(room, "cursor=%zz")
	f.Add("urn:uuid:"+room, "")
	f.Add("{"+room+"}", "")
	f.Add(strings.ToUpper(room), "")
	f.Add(strings.ReplaceAll(room, "-", ""), "")
	f.Add("00000000-0000-0000-0000-000000000000", "")
	f.Fuzz(func(t *testing.T, room, raw string) {
		_, _, err := presenceQuery(room, raw)
		if err != nil {
			return
		}
		id, parseErr := uuid.Parse(room)
		require.NoError(t, parseErr)
		require.NotEqual(t, uuid.Nil, id)
		require.Equal(t, id.String(), room, "only the canonical spelling")
		requireCanonicalPage(t, func(raw string) (string, int32, error) { return presenceQuery(room, raw) }, raw)
	})
}
