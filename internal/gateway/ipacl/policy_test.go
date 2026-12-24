package ipacl

import (
	"strings"
	"testing"
)

func mustParsePolicy(t *testing.T, defaultAction, allowCSV, denyCSV string) *Policy {
	t.Helper()
	p, err := Parse(defaultAction, allowCSV, denyCSV)
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if p == nil {
		t.Fatal("Parse returned nil policy")
	}
	return p
}

func TestParseDisabledWhenAllEmpty(t *testing.T) {
	p, err := Parse("", "", "")
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if p != nil {
		t.Fatal("Parse returned an enabled policy for empty configuration")
	}

	var nilPolicy *Policy
	for _, remote := range []string{
		"",
		"192.0.2.1:443",
		"[2001:db8::1]:443",
		"not-an-address",
		"192.0.2.1:not-a-port",
	} {
		if !nilPolicy.AllowsRemoteAddr(remote) {
			t.Errorf("nil policy denied %q", remote)
		}
		if !p.AllowsRemoteAddr(remote) {
			t.Errorf("Parse result denied %q", remote)
		}
	}
}

func TestParseDefaultActions(t *testing.T) {
	tests := []struct {
		name          string
		defaultAction string
		wantAllowed   bool
	}{
		{name: "default allow", defaultAction: "allow", wantAllowed: true},
		{name: "default deny", defaultAction: "deny", wantAllowed: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustParsePolicy(t, tt.defaultAction, "", "")
			for _, remote := range []string{
				"192.0.2.1:443",
				"[2001:db8::1]:443",
			} {
				if got := p.AllowsRemoteAddr(remote); got != tt.wantAllowed {
					t.Errorf("AllowsRemoteAddr(%q) = %v, want %v", remote, got, tt.wantAllowed)
				}
			}
		})
	}
}

func TestPolicyExactAndPrefixMatching(t *testing.T) {
	tests := []struct {
		name          string
		defaultAction string
		allowCSV      string
		denyCSV       string
		remote        string
		want          bool
	}{
		{
			name:          "exact IPv4 allowed",
			defaultAction: "deny",
			allowCSV:      "192.0.2.10",
			remote:        "192.0.2.10:443",
			want:          true,
		},
		{
			name:          "exact IPv4 neighbor not allowed",
			defaultAction: "deny",
			allowCSV:      "192.0.2.10",
			remote:        "192.0.2.11:443",
			want:          false,
		},
		{
			name:          "IPv4 prefix boundary allowed",
			defaultAction: "deny",
			allowCSV:      "10.20.0.0/16",
			remote:        "10.20.255.255:80",
			want:          true,
		},
		{
			name:          "IPv4 prefix outside denied",
			defaultAction: "deny",
			allowCSV:      "10.20.0.0/16",
			remote:        "10.21.0.1:80",
			want:          false,
		},
		{
			name:          "strict /32 prefix allowed",
			defaultAction: "deny",
			allowCSV:      "192.0.2.10/32",
			remote:        "192.0.2.10:443",
			want:          true,
		},
		{
			name:          "exact IPv4 denied overrides default allow",
			defaultAction: "allow",
			denyCSV:       "192.0.2.10",
			remote:        "192.0.2.10:443",
			want:          false,
		},
		{
			name:          "IPv4 outside deny remains allowed",
			defaultAction: "allow",
			denyCSV:       "192.0.2.10",
			remote:        "192.0.2.11:443",
			want:          true,
		},
		{
			name:          "IPv6 exact compressed allowed",
			defaultAction: "deny",
			allowCSV:      "2001:db8::1",
			remote:        "[2001:db8::1]:443",
			want:          true,
		},
		{
			name:          "IPv6 exact equivalent form allowed",
			defaultAction: "deny",
			allowCSV:      "2001:db8::1",
			remote:        "[2001:0db8:0000:0000:0000:0000:0000:0001]:443",
			want:          true,
		},
		{
			name:          "IPv6 exact neighbor denied",
			defaultAction: "deny",
			allowCSV:      "2001:db8::1",
			remote:        "[2001:db8::2]:443",
			want:          false,
		},
		{
			name:          "IPv6 prefix inside allowed",
			defaultAction: "deny",
			allowCSV:      "2001:db8:1::/48",
			remote:        "[2001:db8:1:abcd::5]:443",
			want:          true,
		},
		{
			name:          "IPv6 prefix outside denied",
			defaultAction: "deny",
			allowCSV:      "2001:db8:1::/48",
			remote:        "[2001:db8:2::1]:443",
			want:          false,
		},
		{
			name:          "strict IPv6 /128 prefix allowed",
			defaultAction: "deny",
			allowCSV:      "2001:db8::1/128",
			remote:        "[2001:db8::1]:443",
			want:          true,
		},
		{
			name:          "IPv4 entry does not match IPv6 address",
			defaultAction: "allow",
			denyCSV:       "192.0.2.1",
			allowCSV:      "::1",
			remote:        "[2001:db8::1]:443",
			want:          true,
		},
		{
			name:          "IPv6 entry does not match IPv4 address",
			defaultAction: "deny",
			allowCSV:      "::1",
			remote:        "127.0.0.1:443",
			want:          false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustParsePolicy(t, tt.defaultAction, tt.allowCSV, tt.denyCSV)
			if got := p.AllowsRemoteAddr(tt.remote); got != tt.want {
				t.Errorf("AllowsRemoteAddr(%q) = %v, want %v", tt.remote, got, tt.want)
			}
		})
	}
}

func TestDenyPrecedenceOverAllow(t *testing.T) {
	tests := []struct {
		name          string
		defaultAction string
		allowCSV      string
		denyCSV       string
		remote        string
		want          bool
	}{
		{
			name:          "exact deny inside allow prefix",
			defaultAction: "allow",
			allowCSV:      "10.0.0.0/8",
			denyCSV:       "10.1.2.3",
			remote:        "10.1.2.3:443",
			want:          false,
		},
		{
			name:          "allow prefix still permits outside deny",
			defaultAction: "allow",
			allowCSV:      "10.0.0.0/8",
			denyCSV:       "10.1.2.3",
			remote:        "10.1.2.4:443",
			want:          true,
		},
		{
			name:          "broad deny beats exact allow",
			defaultAction: "deny",
			allowCSV:      "10.1.2.3",
			denyCSV:       "10.0.0.0/8",
			remote:        "10.1.2.3:443",
			want:          false,
		},
		{
			name:          "identical allow and deny with default allow",
			defaultAction: "allow",
			allowCSV:      "192.0.2.1",
			denyCSV:       "192.0.2.1",
			remote:        "192.0.2.1:443",
			want:          false,
		},
		{
			name:          "identical allow and deny with default deny",
			defaultAction: "deny",
			allowCSV:      "192.0.2.1",
			denyCSV:       "192.0.2.1",
			remote:        "192.0.2.1:443",
			want:          false,
		},
		{
			name:          "IPv6 exact deny inside allow prefix",
			defaultAction: "allow",
			allowCSV:      "2001:db8::/32",
			denyCSV:       "2001:db8::1",
			remote:        "[2001:db8::1]:443",
			want:          false,
		},
		{
			name:          "IPv6 deny prefix beats exact allow",
			defaultAction: "deny",
			allowCSV:      "2001:db8::1",
			denyCSV:       "2001:db8::/64",
			remote:        "[2001:db8::1]:443",
			want:          false,
		},
		{
			name:          "deny outside allow falls back to default allow",
			defaultAction: "allow",
			allowCSV:      "10.0.0.0/8",
			denyCSV:       "192.0.2.1",
			remote:        "192.0.2.1:443",
			want:          false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustParsePolicy(t, tt.defaultAction, tt.allowCSV, tt.denyCSV)
			if got := p.AllowsRemoteAddr(tt.remote); got != tt.want {
				t.Errorf("AllowsRemoteAddr(%q) = %v, want %v", tt.remote, got, tt.want)
			}
		})
	}
}

func TestIPv4MappedIPv6(t *testing.T) {
	t.Run("mapped remote cannot bypass IPv4 deny", func(t *testing.T) {
		p := mustParsePolicy(t, "allow", "", "192.0.2.1")
		if p.AllowsRemoteAddr("[::ffff:192.0.2.1]:443") {
			t.Fatal("mapped IPv6 remote bypassed IPv4 deny entry")
		}
		if !p.AllowsRemoteAddr("192.0.2.2:443") {
			t.Fatal("unrelated IPv4 address was denied")
		}
	})

	t.Run("mapped policy entry matches IPv4 remote", func(t *testing.T) {
		p := mustParsePolicy(t, "deny", "::ffff:192.0.2.1", "")
		if !p.AllowsRemoteAddr("192.0.2.1:443") {
			t.Fatal("IPv4 remote did not match mapped IPv6 entry")
		}
		if !p.AllowsRemoteAddr("[::ffff:192.0.2.1]:443") {
			t.Fatal("mapped IPv6 remote did not match mapped IPv6 entry")
		}
		if p.AllowsRemoteAddr("192.0.2.2:443") {
			t.Fatal("unrelated IPv4 remote was allowed by mapped IPv6 entry")
		}
	})

	t.Run("mapped prefix at or above /96 is converted", func(t *testing.T) {
		p := mustParsePolicy(t, "deny", "::ffff:192.0.2.0/120", "")
		if !p.AllowsRemoteAddr("192.0.2.55:443") {
			t.Fatal("IPv4 address did not match converted mapped /120 prefix")
		}
		if p.AllowsRemoteAddr("192.0.3.1:443") {
			t.Fatal("address outside converted mapped /120 prefix was allowed")
		}
		if !p.AllowsRemoteAddr("[::ffff:192.0.2.200]:443") {
			t.Fatal("mapped remote did not match converted mapped /120 prefix")
		}

		allIPv4 := mustParsePolicy(t, "deny", "::ffff:0:0/96", "")
		if !allIPv4.AllowsRemoteAddr("198.51.100.7:443") {
			t.Fatal("mapped /96 prefix did not convert to IPv4 /0")
		}
	})

	t.Run("mapped allow and IPv4 deny conflict", func(t *testing.T) {
		p := mustParsePolicy(t, "allow", "::ffff:192.0.2.1", "192.0.2.1")
		if p.AllowsRemoteAddr("192.0.2.1:443") {
			t.Fatal("IPv4 deny did not override mapped allow entry")
		}
		if p.AllowsRemoteAddr("[::ffff:192.0.2.1]:443") {
			t.Fatal("IPv4 deny did not override mapped remote")
		}
	})

	t.Run("ambiguous or non-strict mapped prefixes rejected", func(t *testing.T) {
		for _, entry := range []string{
			"::ffff:0:0/95",
			"::ffff:192.0.2.0/95",
			"::ffff:c000:200/95",
			"::ffff:192.0.2.1/120",
			"::ffff:192.0.2.1/96",
		} {
			if _, err := Parse("deny", entry, ""); err == nil {
				t.Errorf("Parse accepted invalid mapped prefix %q", entry)
			}
		}
	})
}

func TestIPv6DistinctAddresses(t *testing.T) {
	exact := mustParsePolicy(t, "deny", "2001:db8::1", "")
	if !exact.AllowsRemoteAddr("[2001:db8::1]:443") {
		t.Fatal("exact IPv6 address was denied")
	}
	if exact.AllowsRemoteAddr("[2001:db8::2]:443") {
		t.Fatal("neighbor IPv6 address matched exact entry")
	}

	prefix := mustParsePolicy(t, "deny", "2001:db8::/64", "")
	if !prefix.AllowsRemoteAddr("[2001:db8::2]:443") {
		t.Fatal("IPv6 address inside /64 was denied")
	}
	if prefix.AllowsRemoteAddr("[2001:db8:0:1::1]:443") {
		t.Fatal("IPv6 address outside /64 was allowed")
	}
}

func TestMalformedRemoteDeniedWhenEnabled(t *testing.T) {
	allowAll := mustParsePolicy(t, "allow", "", "")
	denyAll := mustParsePolicy(t, "deny", "", "")

	malformed := []string{
		"",
		"192.0.2.1",
		"192.0.2.1:",
		"192.0.2.1:http",
		"192.0.2.1:-1",
		"192.0.2.1:+443",
		"192.0.2.1:65536",
		"192.0.2.1:443:1",
		":443",
		"example.com:443",
		"192.0.2.01:443",
		"[192.0.2.1]:443",
		"[2001:db8::1]",
		"2001:db8::1:443",
		"[::1]:",
		"[::1]:http",
		" 192.0.2.1:443",
		"192.0.2.1:443 ",
		"192.0.2.1:443, 198.51.100.1",
		"192.0.2.1:443\nX-Forwarded-For: 198.51.100.1",
	}

	for _, p := range []*Policy{allowAll, denyAll} {
		for _, remote := range malformed {
			if p.AllowsRemoteAddr(remote) {
				t.Errorf("enabled policy allowed malformed remote %q", remote)
			}
		}
		for _, remote := range []string{
			"192.0.2.1:0",
			"192.0.2.1:443",
			"192.0.2.1:65535",
			"[2001:db8::1]:443",
		} {
			if p == allowAll && !p.AllowsRemoteAddr(remote) {
				t.Errorf("default-allow policy denied valid remote %q", remote)
			}
		}
	}
}

func TestLinkLocalZoneStrippedForMatching(t *testing.T) {
	denyExact := mustParsePolicy(t, "allow", "", "fe80::1")
	if denyExact.AllowsRemoteAddr("[fe80::1%eth0]:443") {
		t.Fatal("zoned link-local remote bypassed deny entry")
	}
	if denyExact.AllowsRemoteAddr("[fe80::1%3]:443") {
		t.Fatal("numeric-zone link-local remote bypassed deny entry")
	}

	allowExact := mustParsePolicy(t, "deny", "fe80::1", "")
	if !allowExact.AllowsRemoteAddr("[fe80::1%eth0]:443") {
		t.Fatal("zoned link-local remote did not match allow entry")
	}
	if allowExact.AllowsRemoteAddr("[fe80::2%eth0]:443") {
		t.Fatal("different link-local remote matched exact allow entry")
	}

	allowPrefix := mustParsePolicy(t, "deny", "fe80::/10", "")
	if !allowPrefix.AllowsRemoteAddr("[fe80::abcd%lo]:443") {
		t.Fatal("zoned link-local remote did not match allow prefix")
	}
}

func TestParseTrimsListElementWhitespace(t *testing.T) {
	p := mustParsePolicy(t, "deny", " 192.0.2.1 , 2001:db8::1 ", "")
	if !p.AllowsRemoteAddr("192.0.2.1:443") {
		t.Fatal("IPv4 entry with surrounding whitespace did not match")
	}
	if !p.AllowsRemoteAddr("[2001:db8::1]:443") {
		t.Fatal("IPv6 entry with surrounding whitespace did not match")
	}
}

func TestParseRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name          string
		defaultAction string
		allowCSV      string
		denyCSV       string
	}{
		{name: "missing default with allow list", defaultAction: "", allowCSV: "192.0.2.1"},
		{name: "missing default with deny list", defaultAction: "", denyCSV: "192.0.2.1"},
		{name: "wrong case default", defaultAction: "Allow"},
		{name: "uppercase default", defaultAction: "ALLOW"},
		{name: "leading space default", defaultAction: " allow"},
		{name: "trailing space default", defaultAction: "allow "},
		{name: "unsupported default", defaultAction: "permit"},
		{name: "zero default with whitespace list", defaultAction: "", allowCSV: " "},
		{name: "trailing comma allow", defaultAction: "allow", allowCSV: "192.0.2.1,"},
		{name: "leading comma allow", defaultAction: "allow", allowCSV: ",192.0.2.1"},
		{name: "middle blank allow", defaultAction: "allow", allowCSV: "192.0.2.1, ,192.0.2.2"},
		{name: "whitespace-only allow", defaultAction: "allow", allowCSV: "   "},
		{name: "comma-only allow", defaultAction: "allow", allowCSV: ",,"},
		{name: "tab trailing allow", defaultAction: "allow", allowCSV: "192.0.2.1,\t"},
		{name: "blank deny", defaultAction: "deny", denyCSV: "192.0.2.1,"},
		{name: "invalid textual allow", defaultAction: "allow", allowCSV: "not-an-ip"},
		{name: "wildcard star allow", defaultAction: "allow", allowCSV: "*"},
		{name: "wildcard any allow", defaultAction: "allow", allowCSV: "any"},
		{name: "wildcard all allow", defaultAction: "allow", allowCSV: "all"},
		{name: "wildcard dotted allow", defaultAction: "allow", allowCSV: "192.0.2.*"},
		{name: "short IPv4 allow", defaultAction: "allow", allowCSV: "192.0.2"},
		{name: "leading-zero IPv4 allow", defaultAction: "allow", allowCSV: "010.0.0.1"},
		{name: "address with port in policy", defaultAction: "allow", allowCSV: "192.0.2.1:443"},
		{name: "bracketed IPv6 in policy", defaultAction: "allow", allowCSV: "[2001:db8::1]"},
		{name: "host bits IPv4 CIDR", defaultAction: "allow", allowCSV: "192.0.2.1/24"},
		{name: "oversized IPv4 prefix", defaultAction: "allow", allowCSV: "10.0.0.0/33"},
		{name: "host bits IPv6 CIDR", defaultAction: "allow", allowCSV: "2001:db8::1/64"},
		{name: "oversized IPv6 prefix", defaultAction: "allow", allowCSV: "2001:db8::/129"},
		{name: "zoned IPv6 entry", defaultAction: "allow", allowCSV: "fe80::1%eth0"},
		{name: "zoned IPv6 CIDR entry", defaultAction: "allow", allowCSV: "fe80::1%eth0/64"},
		{name: "empty IPv4 prefix length", defaultAction: "allow", allowCSV: "192.0.2.1/"},
		{name: "missing IPv4 prefix address", defaultAction: "allow", allowCSV: "/24"},
		{name: "embedded space", defaultAction: "allow", allowCSV: "192.0.2.1 192.0.2.2"},
		{name: "invalid deny entry", defaultAction: "deny", allowCSV: "", denyCSV: "not-an-ip"},
		{name: "host bits deny CIDR", defaultAction: "deny", denyCSV: "192.0.2.1/24"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Parse(tt.defaultAction, tt.allowCSV, tt.denyCSV)
			if err == nil {
				t.Fatalf("Parse accepted invalid configuration: %+v", tt)
			}
			if p != nil {
				t.Fatalf("Parse returned non-nil policy with error")
			}
		})
	}
}

func TestParseErrorsDoNotIncludeRawAddress(t *testing.T) {
	tests := []struct {
		name      string
		entry     string
		sensitive string
	}{
		{name: "invalid text", entry: "secret-host-203.0.113.9", sensitive: "203.0.113.9"},
		{name: "host bits", entry: "198.51.100.77/24", sensitive: "198.51.100.77"},
		{name: "mapped ambiguous", entry: "::ffff:192.0.2.99/95", sensitive: "192.0.2.99"},
		{name: "IPv6 host bits", entry: "2001:db8:dead:beef::1/64", sensitive: "2001:db8:dead:beef::1"},
		{name: "zone rejected", entry: "fe80::1234%eth0", sensitive: "fe80::1234"},
		{name: "wildcard", entry: "wildcard-secret", sensitive: "wildcard-secret"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse("allow", tt.entry, "")
			if err == nil {
				t.Fatalf("Parse accepted invalid entry")
			}
			if strings.Contains(err.Error(), tt.sensitive) {
				t.Fatalf("Parse error leaked raw input: %v", err)
			}
			if strings.Contains(err.Error(), tt.entry) {
				t.Fatalf("Parse error contained full entry: %v", err)
			}
		})
	}
}

func TestParseListLimits(t *testing.T) {
	t.Run("valid max entries accepted", func(t *testing.T) {
		entries := make([]string, maxListEntries)
		for i := range entries {
			entries[i] = "1.1.1.1"
		}
		list := strings.Join(entries, ",")
		if len(list) > maxListBytes {
			t.Fatalf("test list length = %d, want <= %d", len(list), maxListBytes)
		}
		allowPolicy, err := Parse("deny", list, "")
		if err != nil {
			t.Fatalf("Parse rejected %d-entry allow list: %v", maxListEntries, err)
		}
		if !allowPolicy.AllowsRemoteAddr("1.1.1.1:443") {
			t.Fatal("max-entry allow list did not match its entries")
		}
		denyPolicy, err := Parse("allow", "", list)
		if err != nil {
			t.Fatalf("Parse rejected %d-entry deny list: %v", maxListEntries, err)
		}
		if denyPolicy.AllowsRemoteAddr("1.1.1.1:443") {
			t.Fatal("max-entry deny list did not deny its entries")
		}
	})

	t.Run("more than max entries rejected", func(t *testing.T) {
		entries := make([]string, maxListEntries+1)
		for i := range entries {
			entries[i] = "1.1.1.1"
		}
		list := strings.Join(entries, ",")
		if len(list) > maxListBytes {
			t.Fatalf("test list length = %d, want <= %d so only the entry limit applies", len(list), maxListBytes)
		}
		_, err := Parse("allow", list, "")
		if err == nil {
			t.Fatal("Parse accepted more than max entries")
		}
		if !strings.Contains(err.Error(), "entries") {
			t.Fatalf("Parse rejected %d entries for another reason: %v", len(entries), err)
		}
	})

	t.Run("byte limit separate from entry limit with excessive whitespace", func(t *testing.T) {
		exact := "1.1.1.1" + strings.Repeat(" ", maxListBytes-len("1.1.1.1"))
		if len(exact) != maxListBytes {
			t.Fatalf("test list length = %d, want %d", len(exact), maxListBytes)
		}
		allowPolicy, err := Parse("deny", exact, "")
		if err != nil {
			t.Fatalf("Parse rejected exactly max bytes allow list: %v", err)
		}
		if !allowPolicy.AllowsRemoteAddr("1.1.1.1:443") {
			t.Fatal("max-byte allow list did not match its entry")
		}
		denyPolicy, err := Parse("allow", "", exact)
		if err != nil {
			t.Fatalf("Parse rejected exactly max bytes deny list: %v", err)
		}
		if denyPolicy.AllowsRemoteAddr("1.1.1.1:443") {
			t.Fatal("max-byte deny list did not deny its entry")
		}

		tooLong := exact + " "
		if len(tooLong) != maxListBytes+1 {
			t.Fatalf("test list length = %d, want %d", len(tooLong), maxListBytes+1)
		}
		for name, parse := range map[string]func() (*Policy, error){
			"allow": func() (*Policy, error) { return Parse("deny", tooLong, "") },
			"deny":  func() (*Policy, error) { return Parse("allow", "", tooLong) },
		} {
			t.Run(name, func(t *testing.T) {
				_, err := parse()
				if err == nil {
					t.Fatal("Parse accepted list over max bytes")
				}
				if !strings.Contains(err.Error(), "bytes") {
					t.Fatalf("Parse rejected oversized list for another reason: %v", err)
				}
			})
		}
	})
}
