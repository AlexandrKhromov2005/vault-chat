package handler

import (
	"encoding/hex"
	"testing"
)

func FuzzDecodeDeviceTrustHex(f *testing.F) {
	for _, seed := range []struct {
		value      string
		allowEmpty bool
	}{
		{value: "00", allowEmpty: false},
		{value: "", allowEmpty: true},
		{value: "AB", allowEmpty: false},
		{value: "0", allowEmpty: false},
		{value: "zz", allowEmpty: true},
	} {
		f.Add(seed.value, seed.allowEmpty)
	}
	f.Fuzz(func(t *testing.T, value string, allowEmpty bool) {
		decoded, err := decodeDeviceTrustHex(value, allowEmpty)
		if err != nil {
			return
		}
		if len(decoded) > maxDeviceTrustWireBytes || (!allowEmpty && len(decoded) == 0) {
			t.Fatalf("accepted invalid wire size %d", len(decoded))
		}
		if hex.EncodeToString(decoded) != value {
			t.Fatal("accepted non-canonical hex")
		}
	})
}
