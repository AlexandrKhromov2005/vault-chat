package mcpconsent

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const testTransaction = "88888888-8888-4888-8888-888888888888"

func TestBoundConsentAssertionProfilesAndSharedReplay(t *testing.T) {
	for _, renewal := range []bool{false, true} {
		name := "initial"
		if renewal {
			name = "renewal"
		}
		t.Run(name, func(t *testing.T) {
			f := newAssertionFixture(t)
			if renewal {
				f.expected.Pending.Renewal = domain.MCPConsentRenewal{PriorGrantID: testOther, PriorEpoch: 1, PriorVersion: 2}
				f.claims["prior_grant_id"] = testOther
				f.claims["prior_epoch"] = 1
				f.claims["prior_version"] = 2
			}
			legacyType, legacyAudience, legacyPurpose := proofProfile(f.expected.Pending.Renewal)
			f.claims["aud"] = []string{legacyAudience}
			f.claims["purpose"] = legacyPurpose
			legacy := f.sign(t, "test-key", func(h map[string]any) { h["typ"] = legacyType })
			v, err := NewVerifier(f.config)
			require.NoError(t, err)
			legacyEvidence, err := v.Verify(t.Context(), legacy, f.expected)
			require.NoError(t, err)
			expected := BoundExpected{TransactionID: testTransaction, Expected: f.expected}
			_, err = v.VerifyBound(t.Context(), legacy, expected)
			require.ErrorIs(t, err, ErrAssertionDenied)
			typ, audience, purpose := selectedProfile(f.expected.Pending.Renewal, testTransaction)
			f.claims["aud"] = []string{audience}
			f.claims["purpose"] = purpose
			f.claims["transaction_id"] = testTransaction
			f.claims["pending_created_at"] = f.expected.Pending.CreatedAt.UTC().Format(time.RFC3339Nano)
			f.claims["pending_expires_at"] = f.expected.Pending.ExpiresAt.UTC().Format(time.RFC3339Nano)
			raw := f.sign(t, "test-key", func(h map[string]any) { h["typ"] = typ })
			e, err := v.VerifyBound(t.Context(), raw, expected)
			require.NoError(t, err)
			require.Equal(t, testTransaction, e.TransactionID())
			require.Equal(t, f.expected.Pending, e.Pending())
			require.Equal(t, f.expected.NonceDigest, e.NonceDigest())
			require.Equal(t, legacyEvidence.ReplayDigest(), e.ReplayDigest())
			require.Equal(t, legacyEvidence.IssuedAt(), e.IssuedAt())
			require.Equal(t, legacyEvidence.ExpiresAt(), e.ExpiresAt())
			_, err = v.Verify(t.Context(), raw, f.expected)
			require.ErrorIs(t, err, ErrAssertionDenied)
			copyPending := e.Pending()
			copyPending.RoomIDs[0] = testOther
			require.Equal(t, f.expected.Pending.RoomIDs, e.Pending().RoomIDs)
			for _, bad := range []string{"", testIntent, testGrant, testOther, "invalid"} {
				altered := expected
				altered.TransactionID = bad
				_, err = v.VerifyBound(t.Context(), raw, altered)
				require.ErrorIs(t, err, ErrAssertionDenied)
			}
			for key, bad := range map[string]any{"transaction_id": testOther, "pending_created_at": f.expected.Pending.CreatedAt.Add(time.Microsecond).UTC().Format(time.RFC3339Nano), "pending_expires_at": f.expected.Pending.ExpiresAt.Add(time.Second).UTC().Format(time.RFC3339Nano), "purpose": legacyPurpose, "aud": []string{legacyAudience}, "scope": "mcp:send"} {
				original := f.claims[key]
				f.claims[key] = bad
				_, err = v.VerifyBound(t.Context(), f.sign(t, "test-key", func(h map[string]any) { h["typ"] = typ }), expected)
				require.ErrorIs(t, err, ErrAssertionDenied, key)
				f.claims[key] = original
			}
			for _, key := range []string{"transaction_id", "pending_created_at", "pending_expires_at"} {
				original := f.claims[key]
				delete(f.claims, key)
				_, err = v.VerifyBound(t.Context(), f.sign(t, "test-key", func(h map[string]any) { h["typ"] = typ }), expected)
				require.ErrorIs(t, err, ErrAssertionDenied, key)
				f.claims[key] = original
			}
			_, err = v.VerifyBound(t.Context(), f.sign(t, "test-key", func(h map[string]any) { h["typ"] = legacyType }), expected)
			require.ErrorIs(t, err, ErrAssertionDenied)
		})
	}
}
