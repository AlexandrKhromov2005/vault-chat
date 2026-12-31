package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

// Private, single-run test control record. Never include it in public
// provisioning, logs, status, command arguments, or normal transport. Only the
// isolated fixture parent will deliver it by a bounded private control channel.
// This type does not itself implement a file/pipe transport or authentication.
type pairNativePrivateControl struct {
	Version          int    `json:"version"`
	Run              string `json:"run"`
	ProvisionSHA256  string `json:"provision_sha256"`
	Origin           string `json:"origin"`
	Deployment       string `json:"deployment"`
	OwnerUser        string `json:"owner_user"`
	OwnerDevice      string `json:"owner_device"`
	OwnerFamily      string `json:"owner_family"`
	OwnerRefresh     string `json:"owner_refresh"`
	RecipientUser    string `json:"recipient_user"`
	RecipientDevice  string `json:"recipient_device"`
	RecipientFamily  string `json:"recipient_family"`
	RecipientRefresh string `json:"recipient_refresh"`
}

func (pairNativePrivateControl) String() string { return "[private synthetic control]" }

func pairFixtureToken(s string) bool {
	if len(s) == 0 || len(s) > jwt.MaxTokenLength {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func makePairNativePrivateControl(t *testing.T, run uuid.UUID, proposalRaw, provisionRaw []byte, f pairPrivateFixture, bridge pairNativeHTTPSBridge) []byte {
	t.Helper()
	// Build again from actual fixture state and compare the entire public bytes;
	// never pair credentials with a client-supplied descriptor or deployment.
	expected := makePairNativePublicProvision(t, run, proposalRaw, f, bridge)
	require.True(t, bytes.Equal(expected, provisionRaw), "public provision mismatch")
	require.True(t, pairFixtureToken(f.ownerRefresh) && pairFixtureToken(f.peerRefresh) && f.ownerRefresh != f.peerRefresh, "invalid fixture credential")
	owner, err := f.auth.svc.ValidateToken(f.auth.ctx, f.access)
	require.NoError(t, err)
	recipient, err := f.auth.svc.ValidateToken(f.auth.ctx, f.peerAccess)
	require.NoError(t, err)
	require.Equal(t, f.actor, owner.UserID)
	require.Equal(t, f.peerUser, recipient.UserID)
	ownFamily, err := uuid.Parse(owner.LoginID)
	require.NoError(t, err)
	peerFamily, err := uuid.Parse(recipient.LoginID)
	require.NoError(t, err)
	require.True(t, ownFamily != uuid.Nil && peerFamily != uuid.Nil && ownFamily != peerFamily && ownFamily.String() == owner.LoginID && peerFamily.String() == recipient.LoginID)
	digest := sha256.Sum256(provisionRaw)
	out := pairNativePrivateControl{Version: 1, Run: run.String(), ProvisionSHA256: hex.EncodeToString(digest[:]), Origin: bridge.origin, Deployment: bridge.deployment.String(), OwnerUser: f.actor, OwnerDevice: f.fields.OwnerDeviceID.String(), OwnerFamily: ownFamily.String(), OwnerRefresh: f.ownerRefresh, RecipientUser: f.peerUser, RecipientDevice: f.fields.RecipientDeviceID.String(), RecipientFamily: peerFamily.String(), RecipientRefresh: f.peerRefresh}
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw), 8192)
	return raw
}
