package validator_test

import (
	"testing"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

func FuzzValidateDeviceTrust(f *testing.F) {
	f.Add(uint64(1), []byte("list"), []byte(nil))
	f.Add(uint64(2), []byte("list"), []byte("link"))
	f.Add(uint64(0), []byte(nil), []byte(nil))
	f.Add(^uint64(0), make([]byte, validator.MaxDeviceTrustWireBytes+1), []byte{})

	f.Fuzz(func(t *testing.T, version uint64, listWire, linkWire []byte) {
		first := validator.ValidateDeviceTrust(version, listWire, linkWire)
		second := validator.ValidateDeviceTrust(version, listWire, linkWire)
		if (first == nil) != (second == nil) {
			t.Fatal("non-deterministic validation")
		}
		if first != nil {
			return
		}
		if version == 0 || version > validator.MaxDeviceTrustVersion {
			t.Fatalf("accepted invalid version %d", version)
		}
		if len(listWire) == 0 || len(listWire) > validator.MaxDeviceTrustWireBytes ||
			len(linkWire) > validator.MaxDeviceTrustWireBytes || (linkWire != nil && len(linkWire) == 0) {
			t.Fatalf("accepted invalid wire sizes %d/%d", len(listWire), len(linkWire))
		}
		if version == 1 && len(linkWire) != 0 {
			t.Fatal("accepted a bootstrap link")
		}
	})
}
