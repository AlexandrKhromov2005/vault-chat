package integration

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpconsent"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/migrations"
)

const renewalProofInsert = `INSERT INTO mcp_pending_consents
(id,nonce_digest,proposed_grant_id,owner_user_id,agent_user_id,principal_link_id,session_family_id,owner_credential_version,agent_credential_version,
scope,room_ids,grant_expires_at,created_at,expires_at,owner_password_verified_at,owner_confirmed_at,owner_confirmation_method,
prior_grant_id,prior_epoch,prior_grant_version)
VALUES($1::uuid,$2,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,3,7,'mcp:read',$8::uuid[],$9,$10,$11,$12,$10,'vault-current-password-v1',$13::uuid,$14,$15)`

// Test-only seed of nonauthorizing renewal context. No public or trusted
// production BeginRenewal path exists. The schema checks the prior epoch and
// current revoked/expired version, not an actual fresh password here.
func renewalPendingFixture(t *testing.T, f pendingConsentFixture, previous string, version int64) (domain.MCPPendingConsent, string, [32]byte) {
	t.Helper()
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	nonce := "mcp-consent1." + base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256(append([]byte("vault-chat:mcp-pending-consent:v1\x00"), raw...))
	now := time.Now().UTC().Truncate(time.Microsecond)
	i := domain.MCPPendingConsent{ID: uuid.NewString(), ProposedGrantID: uuid.NewString(), OwnerID: f.owner.owner, AgentID: f.owner.agent,
		Principal: f.owner.principal, Scope: "mcp:read", RoomIDs: append([]string(nil), f.request.RoomIDs...), CreatedAt: now,
		ExpiresAt: now.Add(2 * time.Minute), GrantExpiresAt: now.Add(time.Hour), OwnerPasswordVerifiedAt: now.Add(-time.Second),
		OwnerConfirmedAt: now, OwnerConfirmationMethod: domain.MCPCurrentPasswordConfirmation,
		Renewal: domain.MCPConsentRenewal{PriorGrantID: previous, PriorEpoch: 1, PriorVersion: version}}
	return i, nonce, digest
}

func insertRenewalProof(t *testing.T, pool *pgxpool.Pool, f pendingConsentFixture, i domain.MCPPendingConsent, digest [32]byte, link string, priorID, epoch, version any) error {
	t.Helper()
	_, err := pool.Exec(t.Context(), renewalProofInsert, i.ID, digest[:], i.ProposedGrantID, i.OwnerID, i.AgentID, link, f.family,
		i.RoomIDs, i.GrantExpiresAt, i.CreatedAt, i.ExpiresAt, i.OwnerPasswordVerifiedAt, priorID, epoch, version)
	return err
}

func TestMCPRenewalProofBindingNoRedemption(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	grants := repository.NewMCPGrantRepository(pool)
	_, err := grants.Create(ctx, f.owner.owner, f.owner.request)
	require.NoError(t, err)
	i, nonce, digest := renewalPendingFixture(t, f, f.owner.request.ID, 2)
	// Active prior grant cannot become a renewal context.
	expectMCPConstraint(t, insertRenewalProof(t, pool, f, i, digest, f.owner.link, f.owner.request.ID, int64(1), int64(1)))
	require.NoError(t, grants.Revoke(ctx, f.owner.owner, f.owner.request.ID))
	foreign := seedMCPGrant(t, pool)
	_, err = grants.Create(ctx, foreign.owner, foreign.request)
	require.NoError(t, err)
	require.NoError(t, grants.Revoke(ctx, foreign.owner, foreign.request.ID))
	otherLink := uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, otherLink, f.owner.owner, f.owner.principal.Issuer, "foreign-subject", f.owner.principal.ClientID, f.owner.principal.Resource)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, link     string
		id, epoch, ver any
	}{
		{"missing-id", f.owner.link, nil, int64(1), int64(2)},
		{"missing-epoch", f.owner.link, f.owner.request.ID, nil, int64(2)},
		{"missing-version", f.owner.link, f.owner.request.ID, int64(1), nil},
		{"wrong-epoch", f.owner.link, f.owner.request.ID, int64(2), int64(2)},
		{"stale-version", f.owner.link, f.owner.request.ID, int64(1), int64(1)},
		{"foreign-grant", f.owner.link, foreign.request.ID, int64(1), int64(2)},
		{"foreign-principal", otherLink, f.owner.request.ID, int64(1), int64(2)},
		{"prior-equals-proposed", f.owner.link, i.ProposedGrantID, int64(1), int64(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectMCPConstraint(t, insertRenewalProof(t, pool, f, i, digest, tc.link, tc.id, tc.epoch, tc.ver))
		})
	}
	// Replacement link is allowed only for the same exact historical tuple.
	_, err = pool.Exec(ctx, "UPDATE mcp_principal_links SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.owner.link)
	require.NoError(t, err)
	replacement := uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO mcp_principal_links(id,owner_user_id,issuer,subject,oauth_client_id,resource_uri,owner_credential_version)
VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,3)`, replacement, f.owner.owner, f.owner.principal.Issuer, f.owner.principal.Subject, f.owner.principal.ClientID, f.owner.principal.Resource)
	require.NoError(t, err)
	require.NoError(t, insertRenewalProof(t, pool, f, i, digest, replacement, i.Renewal.PriorGrantID, i.Renewal.PriorEpoch, i.Renewal.PriorVersion))
	_, err = pool.Exec(ctx, "UPDATE mcp_pending_consents SET prior_grant_version=1 WHERE id=$1::uuid", i.ID)
	expectMCPConstraint(t, err)
	a := newSyntheticConsentAS(t)
	jti := uuid.NewString()
	signed := a.sign(t, &i, nonce, jti, time.Minute, nil)
	evidence, err := a.verifier.Verify(ctx, signed, mcpconsent.Expected{Pending: i, NonceDigest: digest})
	require.NoError(t, err)
	require.Equal(t, i.Renewal, evidence.Pending().Renewal)
	// Even a correctly signed synthetic renewal assertion and stored pending
	// context cannot enter the initial inspection/redemption/issuance path.
	pending := repository.NewMCPConsentRepository(pool)
	got, err := pending.InspectPending(ctx, i.OwnerID, f.session, i.ID, nonce)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, got)
	g, err := newConsentRedeemer(t, pool, a).Redeem(ctx, i.ID, signed)
	require.ErrorIs(t, err, repository.ErrMCPConsentDenied)
	require.Nil(t, g)
	_, err = grants.Create(ctx, i.OwnerID, domain.MCPGrantRequest{ID: i.ProposedGrantID, AgentID: i.AgentID, Principal: i.Principal, RoomIDs: i.RoomIDs, Scope: i.Scope, ExpiresAt: i.GrantExpiresAt})
	require.ErrorIs(t, err, repository.ErrMCPGrantDenied)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grant_epochs WHERE agent_user_id=$1::uuid", i.AgentID).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_grants WHERE agent_user_id=$1::uuid AND revoked_at IS NULL", i.AgentID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_consent_assertion_replays WHERE intent_id=$1::uuid", i.ID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM mcp_read_capabilities WHERE agent_user_id=$1::uuid", i.AgentID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id=$1::uuid", i.AgentID).Scan(&n))
	require.Zero(t, n)
	require.NoError(t, pending.Cancel(ctx, i.OwnerID, f.session, i.ID))
	down, err := migrations.AuthFS.ReadFile("auth/0021_mcp_renewal_proof_binding.down.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, string(down))
	expectMCPConstraint(t, err)
}

func TestMCPRenewalProofExpiredPriorVersion(t *testing.T) {
	pool := newTestPool(t)
	ctx := t.Context()
	f := seedPendingConsent(t, pool)
	// Synthetic old grant row expired without explicit revoke, version 1.
	// Current normal Create rejects expired grants; this fixture represents
	// one granted earlier and expired by today's time.
	_, err := pool.Exec(ctx, `INSERT INTO mcp_grants(id,owner_user_id,agent_user_id,principal_link_id,owner_credential_version,agent_credential_version,
scope,room_ids,created_at,expires_at)
VALUES($1::uuid,$2::uuid,$3::uuid,$4::uuid,3,7,'mcp:read',$5::uuid[],clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`,
		f.owner.request.ID, f.owner.owner, f.owner.agent, f.owner.link, f.request.RoomIDs)
	require.NoError(t, err)
	i, _, digest := renewalPendingFixture(t, f, f.owner.request.ID, 1)
	require.NoError(t, insertRenewalProof(t, pool, f, i, digest, f.owner.link, i.Renewal.PriorGrantID, i.Renewal.PriorEpoch, i.Renewal.PriorVersion))
	var version int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT prior_grant_version FROM mcp_pending_consents WHERE id=$1::uuid", i.ID).Scan(&version))
	require.EqualValues(t, 1, version)
	// A later revoke makes version 1 stale; the pending proof is immutable
	// and cannot be rewritten to version 2. C7c2 must revalidate under lock.
	require.NoError(t, repository.NewMCPGrantRepository(pool).Revoke(ctx, f.owner.owner, f.owner.request.ID))
	_, err = pool.Exec(ctx, "UPDATE mcp_pending_consents SET prior_grant_version=2 WHERE id=$1::uuid", i.ID)
	expectMCPConstraint(t, err)
}
