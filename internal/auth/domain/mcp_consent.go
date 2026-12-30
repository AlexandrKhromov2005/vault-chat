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
}

// MCPCurrentPasswordConfirmation is a narrow verified password reauth method,
// not MFA or an asserted external identity assurance level.
const MCPCurrentPasswordConfirmation = "vault-current-password-v1"
