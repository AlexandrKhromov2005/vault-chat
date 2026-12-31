package domain

import "time"

// MCPReviewOwner is trusted Auth-internal ordinary human login context.
// Storage rechecks the exact owner and current login family; it is not a
// public caller-supplied identity or fresh password proof.
type MCPReviewOwner struct {
	OwnerID, SessionID, SessionFamilyID string
	CredentialVersion                   int64
	AccessExpiresAt                     time.Time
}

// MCPReviewRequest is the exact proposed owner decision. Prior is zero for
// initial consent, nonzero for explicit renewal. A review is nonauthorizing.
type MCPReviewRequest struct {
	Consent MCPConsentRequest
	Prior   MCPConsentRenewal
}

// MCPBoundReviewRequest carries only the owner's decision and nonauthorizing
// AS transaction ID. External principal and scope are derived by Auth.
type MCPBoundReviewRequest struct {
	TransactionID, AgentID string
	RoomIDs                []string
	GrantExpiresAt         time.Time
	Prior                  MCPConsentRenewal
}

func (r MCPBoundReviewRequest) Decision() MCPReviewRequest {
	return MCPReviewRequest{Consent: MCPConsentRequest{AgentID: r.AgentID, RoomIDs: append([]string(nil), r.RoomIDs...), Scope: "mcp:read", GrantExpiresAt: r.GrantExpiresAt}, Prior: r.Prior}
}

// MCPConsentReview is the immutable server-stored preview returned to the
// trusted owner adapter. The separate one-use challenge is never persisted.
type MCPConsentReview struct {
	ID              string
	ASTransactionID string
	Request         MCPReviewRequest
	CreatedAt       time.Time
	ExpiresAt       time.Time
}

// MCPReviewClaim is trusted internal storage output, not a wire credential.
// The final pending transaction rechecks its digest and immutable snapshot
// from the locked review row rather than trusting caller-supplied fields.
type MCPReviewClaim struct {
	ID, Origin      string
	ASTransactionID string
	BoundClaimedAt  time.Time
	Digest          [32]byte
	Request         MCPReviewRequest
}

// MCPReviewStatus contains only nonauthorizing review progress. PendingID is
// the exact committed pending intent, not a grant or raw nonce.
type MCPReviewStatus struct {
	State, PendingID string
}

// MCPBoundReviewStatus is a separate internal nonauthorizing status only.
// Only pending state may carry its opaque pending ID; no proof timestamp,
// raw nonce, transaction handle or grant ID.
type MCPBoundReviewStatus struct{ State, PendingID string }
