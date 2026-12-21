package domain

import "time"

// Device is an enrolled Ed25519 device identity owned by one user. A revoked
// device keeps its record and key permanently (ADR 0012).
type Device struct {
	UserID            string
	DeviceID          string
	Algorithm         string
	PublicKey         []byte
	EnrolledSessionID string
	EnrolledAt        time.Time
	RevokedAt         *time.Time
}

// DeviceChallenge is an outstanding, single-use enrollment
// challenge bound to a user, login session, device UUID, public key and
// server audience. Only ChallengeHash is persisted.
type DeviceChallenge struct {
	UserID        string
	SessionID     string
	DeviceID      string
	PublicKey     []byte
	ChallengeHash []byte
	Audience      string
	ExpiresAt     time.Time
}

// DeviceEnrollment is a verified completion request ready for transactional
// storage. ChallengeHash is SHA-256 of the raw 32-byte challenge.
type DeviceEnrollment struct {
	UserID        string
	SessionID     string
	DeviceID      string
	PublicKey     []byte
	ChallengeHash []byte
	Audience      string
}

// DeviceTrust is the current opaque DeviceList and optional DeviceLink wire for
// one user. Signatures and canonical encoding are verified by clients, not Auth.
type DeviceTrust struct {
	UserID    string
	Version   uint64
	ListWire  []byte
	LinkWire  []byte
	UpdatedAt time.Time
}
