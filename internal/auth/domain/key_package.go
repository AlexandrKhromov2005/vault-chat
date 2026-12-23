package domain

import "time"

// KeyPackage is one ordinary single-use MLS KeyPackage stored by Auth.
// Reference, wire and lifetime are untrusted opaque client inputs; Auth does
// not validate MLS signatures, credentials or client trust. WireDigest is
// computed by the server from Wire. Consumed tombstones keep metadata and
// digest after Take returns Wire once; retired tombstones keep metadata and
// digest after permanent removal of ineligible Wire. Both clear Wire.
type KeyPackage struct {
	UserID       string
	DeviceID     string
	Reference    []byte
	WireDigest   []byte
	Wire         []byte
	TrustVersion uint64
	NotBefore    time.Time
	NotAfter     time.Time
	PublishedAt  time.Time
	ConsumedAt   *time.Time
	RetiredAt    *time.Time
}
