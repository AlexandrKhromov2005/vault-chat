package domain

import "time"

// MCPConsentRequest is an exact, explicit owner consent intention for an
// already-owned credentialless agent and verified external-principal link.
// It is not a request from an MCP tool or an assertion of external identity.
type MCPConsentRequest struct {
	AgentID        string
	Principal      MCPPrincipal
	RoomIDs        []string
	Scope          string
	GrantExpiresAt time.Time
}

// MCPConsentConfirmation is trusted Auth-internal evidence from actual
// current-password verification and an active access-token login. It is not
// a wire contract or caller-supplied identity/ACR. The repository must
// independently recheck the same session family and credential version.
type MCPConsentConfirmation struct {
	OwnerID            string
	SessionID          string
	SessionFamilyID    string
	CredentialVersion  int64
	PasswordVerifiedAt time.Time
	AccessExpiresAt    time.Time
}

// MCPConsentRenewal is an exact previous grant snapshot for a future renewal.
// Zero means initial consent. A nonzero value is proof context, not authority
// to renew: the prior grant must be rechecked under lock at redemption.
type MCPConsentRenewal struct {
	PriorGrantID string
	PriorEpoch   int64
	PriorVersion int64
}

// MCPRenewalConsentRequest is a distinct owner-approved renewal intention.
// Prior is the exact current snapshot the owner saw, not an instruction to
// infer the latest grant or silently choose a different prior epoch.
type MCPRenewalConsentRequest struct {
	Consent MCPConsentRequest
	Prior   MCPConsentRenewal
}

// MCPPendingConsent is a bounded, nonauthorizing challenge snapshot. Merely
// reading it never creates a grant, ordinary session, account or capability.
type MCPPendingConsent struct {
	ID                      string
	ProposedGrantID         string
	OwnerID                 string
	AgentID                 string
	Principal               MCPPrincipal
	RoomIDs                 []string
	Scope                   string
	GrantExpiresAt          time.Time
	CreatedAt               time.Time
	ExpiresAt               time.Time
	OwnerPasswordVerifiedAt time.Time
	OwnerConfirmedAt        time.Time
	OwnerConfirmationMethod string
	Renewal                 MCPConsentRenewal
}

// MCPCurrentPasswordConfirmation is a narrow verified password reauth method,
// not MFA or an asserted external identity assurance level.
const MCPCurrentPasswordConfirmation = "vault-current-password-v1"
