package mcpconsent

import (
	"context"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

const (
	boundAssertionType            = "vault-mcp-bound-consent+jwt"
	boundAssertionAudience        = "urn:vault-chat:auth:mcp-bound-consent:v1"
	boundAssertionPurpose         = "vault-mcp-bound-consent:v1"
	boundRenewalAssertionType     = "vault-mcp-bound-consent-renewal+jwt"
	boundRenewalAssertionAudience = "urn:vault-chat:auth:mcp-bound-consent-renewal:v1"
	boundRenewalAssertionPurpose  = "vault-mcp-bound-consent-renewal:v1"
)

// BoundExpected must come from Auth's own current immutable AS transaction and
// password-confirmed pending DB state. TransactionID is the exact ID resolved
// for the authenticated handle; the raw handle is never signed or returned.
// This does not accept a projection supplied by an AS or browser.
type BoundExpected struct {
	TransactionID string
	Expected      Expected
}

// BoundAssertionEvidence is a separate, nonauthorizing evidence type. It
// cannot be substituted for legacy AssertionEvidence. Future redemption must
// independently reload and lock the current transaction/pending pair and
// enforce the shared issuer+jti replay ledger with the grant transaction.
type BoundAssertionEvidence struct {
	transactionID string
	evidence      *AssertionEvidence
}

func (e *BoundAssertionEvidence) TransactionID() string             { return e.transactionID }
func (e *BoundAssertionEvidence) Pending() domain.MCPPendingConsent { return e.evidence.Pending() }
func (e *BoundAssertionEvidence) NonceDigest() [32]byte             { return e.evidence.NonceDigest() }
func (e *BoundAssertionEvidence) ReplayDigest() [32]byte            { return e.evidence.ReplayDigest() }
func (e *BoundAssertionEvidence) IssuedAt() time.Time               { return e.evidence.IssuedAt() }
func (e *BoundAssertionEvidence) ExpiresAt() time.Time              { return e.evidence.ExpiresAt() }

// VerifyBound accepts only the distinct bound initial/renewal profile, with
// exact transaction ID, pending timestamps and the existing signed binding.
// Verification is read-only and does not redeem or activate a transaction.
func (v *Verifier) VerifyBound(ctx context.Context, assertion string, expected BoundExpected) (*BoundAssertionEvidence, error) {
	id := expected.TransactionID
	p := expected.Expected.Pending
	if !canonicalID(id) || id == p.ID || id == p.ProposedGrantID || id == p.Renewal.PriorGrantID {
		return nil, ErrAssertionDenied
	}
	e, err := v.verify(ctx, assertion, expected.Expected, id)
	if err != nil {
		return nil, err
	}
	return &BoundAssertionEvidence{transactionID: id, evidence: e}, nil
}

func selectedProfile(renewal domain.MCPConsentRenewal, transactionID string) (typ, audience, purpose string) {
	if transactionID == "" {
		return proofProfile(renewal)
	}
	if renewal == (domain.MCPConsentRenewal{}) {
		return boundAssertionType, boundAssertionAudience, boundAssertionPurpose
	}
	return boundRenewalAssertionType, boundRenewalAssertionAudience, boundRenewalAssertionPurpose
}
