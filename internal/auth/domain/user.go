// Package domain contains the core business entities of the auth service.
package domain

import "time"

// User is a registered account in the auth service.
type User struct {
	ID                        string
	Email                     string
	Username                  string
	PasswordHash              string
	EmailVerifiedAt           *time.Time
	EmailVerificationRequired bool
	CredentialVersion         int64
	// OrdinaryAuthDisabled is true for dedicated non-human identities.
	// Their public profile remains resolvable, but they cannot use human authentication.
	OrdinaryAuthDisabled bool
	CreatedAt            time.Time
	UpdatedAt            time.Time
}
