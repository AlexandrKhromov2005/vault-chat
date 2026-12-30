// Package ipacl implements an immutable IP allow/deny policy.
package ipacl

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	maxListBytes   = 16384
	maxListEntries = 256
)

var (
	errInvalidDefaultAction = errors.New(`ipacl: default action must be exactly "allow" or "deny"`)
	errListTooLarge         = fmt.Errorf("ipacl: list exceeds %d bytes", maxListBytes)
	errTooManyEntries       = fmt.Errorf("ipacl: list exceeds %d entries", maxListEntries)
	errBlankEntry           = errors.New("ipacl: blank list entry")
	errZoneNotAllowed       = errors.New("ipacl: zoned addresses are not allowed in policy entries")
	errAmbiguousMapped      = errors.New("ipacl: IPv4-mapped IPv6 prefix shorter than /96 is ambiguous")
	errHostBits             = errors.New("ipacl: CIDR prefix has host bits set")
	errInvalidEntry         = errors.New("ipacl: entry must be an IP address or strict CIDR prefix")
)

// Policy is an immutable IP allow/deny policy. Create one with Parse; a nil
// Policy is disabled and allows every remote address.
type Policy struct {
	allow        []netip.Prefix
	deny         []netip.Prefix
	defaultAllow bool
}

// Parse builds an immutable policy from an explicit default action and
// comma-separated allow and deny lists. If all three arguments are empty,
// Parse returns (nil, nil), leaving the policy disabled for backward
// compatibility.
//
// When any argument is set, defaultAction must be exactly "allow" or "deny".
// Entries are IPv4 or IPv6 addresses or strict CIDR prefixes. IPv4-mapped IPv6
// addresses are converted to IPv4, and mapped prefixes shorter than /96 are
// rejected as ambiguous. Each list is bounded to 16384 bytes and 256 entries.
// Error messages never include the raw input address.
func Parse(defaultAction, allowCSV, denyCSV string) (*Policy, error) {
	if defaultAction == "" && allowCSV == "" && denyCSV == "" {
		return nil, nil
	}

	var defaultAllow bool
	switch defaultAction {
	case "allow":
		defaultAllow = true
	case "deny":
		defaultAllow = false
	default:
		return nil, errInvalidDefaultAction
	}

	allow, err := parseList("allow", allowCSV)
	if err != nil {
		return nil, err
	}
	deny, err := parseList("deny", denyCSV)
	if err != nil {
		return nil, err
	}

	return &Policy{
		allow:        allow,
		deny:         deny,
		defaultAllow: defaultAllow,
	}, nil
}

// AllowsRemoteAddr reports whether remoteAddr is allowed by the policy.
//
// remoteAddr must be the actual net/http Request.RemoteAddr value in
// host:port or [ipv6]:port form; forwarding headers such as X-Forwarded-For
// and Forwarded are never consulted. A nil policy allows everything. When a
// policy is enabled, malformed remote addresses are denied. Link-local IPv6
// zones are stripped before matching.
func (p *Policy) AllowsRemoteAddr(remoteAddr string) bool {
	if p == nil {
		return true
	}

	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}

	for _, prefix := range p.deny {
		if prefix.Contains(addr) {
			return false
		}
	}
	for _, prefix := range p.allow {
		if prefix.Contains(addr) {
			return true
		}
	}
	return p.defaultAllow
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	addrPort, err := netip.ParseAddrPort(remoteAddr)
	if err == nil {
		addr := addrPort.Addr()
		if (addr.BitLen() == 128) != strings.HasPrefix(remoteAddr, "[") {
			return netip.Addr{}, false
		}
		return addr, true
	}

	// Accept a bracketed, zoned IPv6 literal with a valid port if the standard
	// parser rejects zones. Link-local zones are stripped by the caller.
	if !strings.HasPrefix(remoteAddr, "[") {
		return netip.Addr{}, false
	}
	end := strings.LastIndexByte(remoteAddr, ']')
	if end < 0 || end+1 >= len(remoteAddr) || remoteAddr[end+1] != ':' {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(remoteAddr[1:end])
	if err != nil || addr.BitLen() != 128 || addr.Zone() == "" {
		return netip.Addr{}, false
	}
	if _, err := netip.ParseAddrPort("[::1]:" + remoteAddr[end+2:]); err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func parseList(name, csv string) ([]netip.Prefix, error) {
	if len(csv) > maxListBytes {
		return nil, fmt.Errorf("%s list: %w", name, errListTooLarge)
	}
	if csv == "" {
		return nil, nil
	}

	parts := strings.Split(csv, ",")
	if len(parts) > maxListEntries {
		return nil, fmt.Errorf("%s list: %w", name, errTooManyEntries)
	}

	prefixes := make([]netip.Prefix, 0, len(parts))
	for i, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return nil, fmt.Errorf("%s entry %d: %w", name, i+1, errBlankEntry)
		}
		prefix, err := parseEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("%s entry %d: %w", name, i+1, err)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func parseEntry(entry string) (netip.Prefix, error) {
	if strings.Contains(entry, "/") {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, errInvalidEntry
		}
		if prefix.Addr().Zone() != "" {
			return netip.Prefix{}, errZoneNotAllowed
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, errAmbiguousMapped
			}
			if prefix != prefix.Masked() {
				return netip.Prefix{}, errHostBits
			}
			return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96), nil
		}
		if prefix != prefix.Masked() {
			return netip.Prefix{}, errHostBits
		}
		return prefix, nil
	}

	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, errInvalidEntry
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, errZoneNotAllowed
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
