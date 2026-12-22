package validator_test

import (
	"testing"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

func FuzzValidateKeyPackage(f *testing.F) {
	user := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	device := "33333333-3333-4333-8333-333333333333"
	ref := make([]byte, validator.KeyPackageReferenceSize)
	f.Add(user, device, ref, []byte("wire"), uint64(1), int64(0), int64(3600))
	f.Add(user, device, ref[:31], []byte{}, uint64(0), int64(0), int64(0))
	f.Add("not-a-uuid", device, ref, make([]byte, validator.MaxKeyPackageWireBytes+1), ^uint64(0), int64(0), int64(1<<40))

	f.Fuzz(func(t *testing.T, userID, deviceID string, reference, wire []byte, trustVersion uint64, notBefore, notAfter int64) {
		nb := time.Unix(notBefore, 0).UTC()
		na := time.Unix(notAfter, 0).UTC()
		first := validator.ValidateKeyPackage(userID, deviceID, reference, wire, trustVersion, nb, na)
		second := validator.ValidateKeyPackage(userID, deviceID, reference, wire, trustVersion, nb, na)
		if (first == nil) != (second == nil) {
			t.Fatal("non-deterministic validation")
		}
		if first != nil {
			return
		}
		if len(reference) != validator.KeyPackageReferenceSize ||
			len(wire) == 0 || len(wire) > validator.MaxKeyPackageWireBytes ||
			trustVersion == 0 || trustVersion > validator.MaxDeviceTrustVersion ||
			!nb.Before(na) || na.Sub(nb) > validator.MaxKeyPackageLifetime {
			t.Fatal("accepted invalid key package metadata")
		}
	})
}
