package validator

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
)

func manifestFill(b byte) (out [32]byte) {
	for j := range out {
		out[j] = b
	}
	return
}
func manifestFixture() PairManifestScope {
	return PairManifestScope{Binding: manifestFill(0x11), Room: uuid.MustParse("00000000-0000-4000-8000-0000000000a1"), Group: uuid.MustParse("00000000-0000-4000-8000-0000000000b1"), OwnerUser: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), OwnerDevice: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01"), RecipientUser: uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"), RecipientDevice: uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01"), OwnerTrust: 3, RecipientTrust: 7, Epoch: 1, Reference: manifestFill(0xab), WireDigest: manifestFill(0xcd)}
}
func TestPairManifestFixedVector(t *testing.T) {
	// Independently generated synthetic OpenSSL Ed25519 vector, not real MLS.
	m, err := BuildPairManifest(manifestFixture(), []byte("synthetic commit NOT MLS wire"), []byte("synthetic welcome NOT MLS wire"), []byte("synthetic tree NOT MLS wire"))
	if err != nil {
		t.Fatal(err)
	}
	statement, err := CanonicalPairManifestStatement(m)
	if err != nil || len(statement) != 356 {
		t.Fatalf("statement len=%d err=%v", len(statement), err)
	}
	digest, err := PairManifestDigest(m)
	if err != nil || hex.EncodeToString(digest[:]) != "7496cab59cd9edf15c09a29239a08d50c0d991e55d560f34a8319aeb63beb0ab" {
		t.Fatalf("manifest digest %x", digest)
	}
	key, _ := hex.DecodeString("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c")
	sig, _ := hex.DecodeString("b72917a894372982e303116d8a895392c06be90a0ceb54abb2eafcd79f31e6fa88db64919accb335d484d3ce7ae8d7968d39c310bf189655a92d7dd7b8ff1207")
	if !VerifyPairManifestSignature(m, key, sig) {
		t.Fatal("independent signature rejected")
	}
	for name, change := range map[string]func(*PairManifest){"binding": func(x *PairManifest) { x.Scope.Binding[0] ^= 1 }, "room": func(x *PairManifest) { x.Scope.Room[15] ^= 1 }, "group": func(x *PairManifest) { x.Scope.Group[15] ^= 1 }, "owner user": func(x *PairManifest) { x.Scope.OwnerUser[15] ^= 1 }, "owner device": func(x *PairManifest) { x.Scope.OwnerDevice[15] ^= 1 }, "peer user": func(x *PairManifest) { x.Scope.RecipientUser[15] ^= 1 }, "peer device": func(x *PairManifest) { x.Scope.RecipientDevice[15] ^= 1 }, "owner version": func(x *PairManifest) { x.Scope.OwnerTrust++ }, "peer version": func(x *PairManifest) { x.Scope.RecipientTrust++ }, "epoch": func(x *PairManifest) { x.Scope.Epoch++ }, "ref": func(x *PairManifest) { x.Scope.Reference[0] ^= 1 }, "KP digest": func(x *PairManifest) { x.Scope.WireDigest[0] ^= 1 }, "commit length": func(x *PairManifest) { x.Commit.Size++ }, "commit digest": func(x *PairManifest) { x.Commit.Digest[0] ^= 1 }, "welcome length": func(x *PairManifest) { x.Welcome.Size++ }, "welcome digest": func(x *PairManifest) { x.Welcome.Digest[0] ^= 1 }, "tree length": func(x *PairManifest) { x.Tree.Size++ }, "tree digest": func(x *PairManifest) { x.Tree.Digest[0] ^= 1 }, "order": func(x *PairManifest) { x.Commit, x.Welcome = x.Welcome, x.Commit }} {
		t.Run(name, func(t *testing.T) {
			x := m
			change(&x)
			if VerifyPairManifestSignature(x, key, sig) {
				t.Fatal("changed manifest accepted")
			}
		})
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	if VerifyPairManifestSignature(m, other.Public().(ed25519.PublicKey), sig) || VerifyPairManifestSignature(m, make([]byte, 32), sig) || VerifyPairManifestSignature(m, key, sig[:63]) {
		t.Fatal("wrong key/signature accepted")
	}
	// Stable manifest must not verify an enrollment signature.
	legacy, err := CanonicalDeviceEnrollmentStatement(DeviceEnrollmentAudience, m.Scope.OwnerUser.String(), m.Scope.OwnerDevice.String(), bytes.Repeat([]byte{3}, 32), key)
	if err != nil {
		t.Fatal(err)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	if VerifyPairManifestSignature(m, key, ed25519.Sign(owner, legacy)) {
		t.Fatal("enrollment domain accepted")
	}
}
func TestPairManifestBoundsAndScope(t *testing.T) {
	s := manifestFixture()
	if _, err := BuildPairManifest(s, make([]byte, MaxPairCommitBytes), make([]byte, MaxPairWelcomeBytes), make([]byte, MaxPairTreeBytes)); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][3][]byte{{nil, []byte{1}, []byte{1}}, {[]byte{1}, nil, []byte{1}}, {[]byte{1}, []byte{1}, nil}, {make([]byte, MaxPairCommitBytes+1), []byte{1}, []byte{1}}, {[]byte{1}, make([]byte, MaxPairWelcomeBytes+1), []byte{1}}, {[]byte{1}, []byte{1}, make([]byte, MaxPairTreeBytes+1)}} {
		if _, err := BuildPairManifest(s, a[0], a[1], a[2]); err == nil {
			t.Fatal("invalid artifact bound accepted")
		}
	}
	for _, change := range []func(*PairManifestScope){func(x *PairManifestScope) { x.Binding = [32]byte{} }, func(x *PairManifestScope) { x.Reference = [32]byte{} }, func(x *PairManifestScope) { x.Room = uuid.Nil }, func(x *PairManifestScope) { x.Group = uuid.Nil }, func(x *PairManifestScope) { x.OwnerUser = uuid.Nil }, func(x *PairManifestScope) { x.OwnerDevice = uuid.Nil }, func(x *PairManifestScope) { x.RecipientUser = uuid.Nil }, func(x *PairManifestScope) { x.RecipientDevice = uuid.Nil }, func(x *PairManifestScope) { x.RecipientUser = x.OwnerUser }, func(x *PairManifestScope) { x.RecipientDevice = x.OwnerDevice }, func(x *PairManifestScope) { x.OwnerTrust = 0 }, func(x *PairManifestScope) { x.RecipientTrust = MaxDeviceTrustVersion + 1 }, func(x *PairManifestScope) { x.Epoch = 2 }} {
		x := s
		change(&x)
		if _, err := BuildPairManifest(x, []byte{1}, []byte{2}, []byte{3}); err == nil {
			t.Fatal("invalid scope accepted")
		}
	}
}
