package validator

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
)

func proofFill(b byte) (r [32]byte) {
	for j := range r {
		r[j] = b
	}
	return
}
func proofFixture() PairProofIntent {
	return PairProofIntent{Operation: PairProofPublish, Role: PairProofOwner,
		Deployment: uuid.MustParse("00000000-0000-4000-8000-0000000000d1"), Family: uuid.MustParse("00000000-0000-4000-8000-0000000000f1"),
		Room: uuid.MustParse("00000000-0000-4000-8000-0000000000a1"), Group: uuid.MustParse("00000000-0000-4000-8000-0000000000b1"),
		OwnerUser: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), OwnerDevice: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01"),
		RecipientUser: uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"), RecipientDevice: uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01"),
		OwnerTrust: 3, RecipientTrust: 7, Binding: proofFill(0x11), Reference: proofFill(0xab), Manifest: proofFill(0xcd)}
}
func TestPairProofFixedVector(t *testing.T) {
	i := proofFixture()
	c := proofFill(0x22)
	s, e := CanonicalPairProofStatement(i, c)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(s)
	if len(s) != 310 || hex.EncodeToString(h[:]) != "23371be7ba8c7271e71ac777e7138dee2d41256738e2bfa745681525c92ae7fd" {
		t.Fatalf("wrong statement %x", h)
	}
	d, e := PairProofIntentDigest(i)
	if e != nil || hex.EncodeToString(d[:]) != "49abad1c6cfc45b47137f8aee7c630d19ff13c06729e0b04042348eef79a9857" {
		t.Fatalf("wrong digest %x: %v", d, e)
	}
}

// Shared Kotlin owner TAKE vector: no caller-selected binding/reference/manifest.
func TestPairProofTakeFixedVector(t *testing.T) {
	i := proofFixture()
	i.Operation = PairProofTake
	i.Binding, i.Reference, i.Manifest = [32]byte{}, [32]byte{}, [32]byte{}
	s, err := CanonicalPairProofStatement(i, proofFill(0x22))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(s)
	if len(s) != 310 || hex.EncodeToString(h[:]) != "e308e58ae9ff24f75920961ebc3ede9b1fb67868687c34910f5fef36a92982b8" {
		t.Fatal("wrong TAKE proof vector")
	}
	d, err := PairProofIntentDigest(i)
	if err != nil || hex.EncodeToString(d[:]) != "929efdd379af6938e232f086e0efaac8b6c9c356a642e50b51e271aa709a316b" {
		t.Fatal("wrong TAKE intent vector")
	}
}

// Shared Kotlin PUBLISH proof ties the existing independent manifest vector.
func TestPairProofPublishManifestVector(t *testing.T) {
	i := proofFixture()
	m, err := BuildPairManifest(manifestFixture(), []byte("synthetic commit NOT MLS wire"), []byte("synthetic welcome NOT MLS wire"), []byte("synthetic tree NOT MLS wire"))
	if err != nil {
		t.Fatal(err)
	}
	i.Manifest, err = PairManifestDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := CanonicalPairProofStatement(i, proofFill(0x22))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(s)
	if len(s) != 310 || hex.EncodeToString(h[:]) != "a5f1f03134e03d9206cbd282b106300f85a4a5e39a964e64ee7f30405b821a4c" {
		t.Fatal("wrong PUBLISH proof vector")
	}
	d, err := PairProofIntentDigest(i)
	if err != nil || hex.EncodeToString(d[:]) != "3c3d5f8900364c26220f86265debe101110f392216d0ddf6b58a9df7d56f61ef" {
		t.Fatal("wrong PUBLISH intent vector")
	}
}

// Shared Kotlin READ proof ties the existing independent manifest vector.
func TestPairProofReadManifestVector(t *testing.T) {
	i := proofFixture()
	i.Operation, i.Role = PairProofRead, PairProofRecipient
	m, err := BuildPairManifest(manifestFixture(), []byte("synthetic commit NOT MLS wire"), []byte("synthetic welcome NOT MLS wire"), []byte("synthetic tree NOT MLS wire"))
	if err != nil {
		t.Fatal(err)
	}
	i.Manifest, err = PairManifestDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := CanonicalPairProofStatement(i, proofFill(0x22))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(s)
	if len(s) != 310 || hex.EncodeToString(h[:]) != "77ade9c67a32bf6f64f858010e80e41bba684c90d5b440c3656f06a5fb284ff2" {
		t.Fatal("wrong READ proof vector")
	}
	d, err := PairProofIntentDigest(i)
	if err != nil || hex.EncodeToString(d[:]) != "6260fe5d4086d490b5e7fb5c72b155a688657622fa28916bf9972ab45aa2d82d" {
		t.Fatal("wrong READ intent vector")
	}
}
func TestPairProofOwnerManifestStatusVector(t *testing.T) {
	i := proofFixture()
	i.Operation, i.Role = PairProofManifestStatus, PairProofOwner
	m, err := BuildPairManifest(manifestFixture(), []byte("synthetic commit NOT MLS wire"), []byte("synthetic welcome NOT MLS wire"), []byte("synthetic tree NOT MLS wire"))
	if err != nil {
		t.Fatal(err)
	}
	i.Manifest, err = PairManifestDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := CanonicalPairProofStatement(i, proofFill(0x22))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(s)
	if len(s) != 310 || hex.EncodeToString(h[:]) != "3c3b4ad86ea9e70356ad9cf27d78628805617e10a5e0075c9d015786c9c8ea55" {
		t.Fatal("wrong owner status proof vector")
	}
	d, err := PairProofIntentDigest(i)
	if err != nil || hex.EncodeToString(d[:]) != "9e751cf4b6c15ba2df52ee14bab28bdfc27a8f2e835fb240d6363b2b29110fe6" {
		t.Fatal("wrong owner status intent vector")
	}
}
func TestPairProofEveryFieldAndChallengeBound(t *testing.T) {
	i := proofFixture()
	c := proofFill(0x22)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	pub := key.Public().(ed25519.PublicKey)
	s, _ := CanonicalPairProofStatement(i, c)
	sig := ed25519.Sign(key, s)
	if !VerifyPairProofSignature(i, c, pub, sig) {
		t.Fatal("valid signature refused")
	}
	changes := map[string]func(*PairProofIntent){
		"deployment": func(x *PairProofIntent) { x.Deployment[15] ^= 1 }, "family": func(x *PairProofIntent) { x.Family[15] ^= 1 }, "room": func(x *PairProofIntent) { x.Room[15] ^= 1 }, "group": func(x *PairProofIntent) { x.Group[15] ^= 1 },
		"owner-user": func(x *PairProofIntent) { x.OwnerUser[15] ^= 1 }, "owner-device": func(x *PairProofIntent) { x.OwnerDevice[15] ^= 1 }, "recipient-user": func(x *PairProofIntent) { x.RecipientUser[15] ^= 1 }, "recipient-device": func(x *PairProofIntent) { x.RecipientDevice[15] ^= 1 },
		"owner-version": func(x *PairProofIntent) { x.OwnerTrust++ }, "recipient-version": func(x *PairProofIntent) { x.RecipientTrust++ }, "binding": func(x *PairProofIntent) { x.Binding[0] ^= 1 }, "ref": func(x *PairProofIntent) { x.Reference[0] ^= 1 }, "manifest": func(x *PairProofIntent) { x.Manifest[0] ^= 1 }, "op": func(x *PairProofIntent) { x.Operation = PairProofManifestStatus }, "role": func(x *PairProofIntent) { x.Role = PairProofRecipient }}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			x := i
			change(&x)
			if VerifyPairProofSignature(x, c, pub, sig) {
				t.Fatal("mutated intent accepted")
			}
			a, _ := PairProofIntentDigest(i)
			b, _ := PairProofIntentDigest(x)
			if a == b {
				t.Fatal("mutated digest unchanged")
			}
		})
	}
	wrong := c
	wrong[0] ^= 1
	if VerifyPairProofSignature(i, wrong, pub, sig) {
		t.Fatal("changed challenge accepted")
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)).Public().(ed25519.PublicKey)
	for _, k := range [][]byte{other, nil, make([]byte, 32), {1}} {
		if VerifyPairProofSignature(i, c, k, sig) {
			t.Fatal("wrong key accepted")
		}
	}
	for _, v := range [][]byte{nil, sig[:63], append(bytes.Clone(sig), 0)} {
		if VerifyPairProofSignature(i, c, pub, v) {
			t.Fatal("malformed signature accepted")
		}
	}
}
func TestPairProofRoleAndStageRules(t *testing.T) {
	base := proofFixture()
	zero := [32]byte{}
	for _, op := range []PairProofOperation{PairProofTake, PairProofPublish, PairProofRead, PairProofAck, PairProofBoundStatus, PairProofManifestStatus, 0, 255} {
		for _, role := range []PairProofRole{PairProofOwner, PairProofRecipient, 0, 255} {
			for m := 0; m < 8; m++ {
				i := base
				i.Operation = op
				i.Role = role
				if m&1 == 0 {
					i.Binding = zero
				}
				if m&2 == 0 {
					i.Reference = zero
				}
				if m&4 == 0 {
					i.Manifest = zero
				}
				owner := role == PairProofOwner
				recipient := role == PairProofRecipient
				want := op == PairProofTake && owner && m == 0 || op == PairProofPublish && owner && m == 7 || (op == PairProofRead || op == PairProofAck) && recipient && m == 7 || op == PairProofBoundStatus && (owner || recipient) && m == 3 || op == PairProofManifestStatus && (owner || recipient) && m == 7
				_, e := CanonicalPairProofStatement(i, proofFill(1))
				if (e == nil) != want {
					t.Fatalf("op=%d role=%d mask=%d: %v", op, role, m, e)
				}
				if want {
					u, d, e := i.Actor()
					if e != nil || owner && (u != i.OwnerUser || d != i.OwnerDevice) || recipient && (u != i.RecipientUser || d != i.RecipientDevice) {
						t.Fatal("wrong actor")
					}
				}
			}
		}
	}
}
func TestPairProofRejectMalformedScopeAndEnrollmentDomain(t *testing.T) {
	i := proofFixture()
	c := proofFill(1)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	pub := key.Public().(ed25519.PublicKey)
	e, _ := CanonicalDeviceEnrollmentStatement(DeviceEnrollmentAudience, i.OwnerUser.String(), i.OwnerDevice.String(), c[:], pub)
	if VerifyPairProofSignature(i, c, pub, ed25519.Sign(key, e)) {
		t.Fatal("enrollment signature accepted")
	}
	for _, change := range []func(*PairProofIntent){func(x *PairProofIntent) { x.Deployment = uuid.Nil }, func(x *PairProofIntent) { x.Family = uuid.Nil }, func(x *PairProofIntent) { x.Room = uuid.Nil }, func(x *PairProofIntent) { x.Group = uuid.Nil }, func(x *PairProofIntent) { x.OwnerUser = uuid.Nil }, func(x *PairProofIntent) { x.OwnerDevice = uuid.Nil }, func(x *PairProofIntent) { x.RecipientUser = uuid.Nil }, func(x *PairProofIntent) { x.RecipientDevice = uuid.Nil }, func(x *PairProofIntent) { x.RecipientUser = x.OwnerUser }, func(x *PairProofIntent) { x.RecipientDevice = x.OwnerDevice }, func(x *PairProofIntent) { x.OwnerTrust = 0 }, func(x *PairProofIntent) { x.OwnerTrust = MaxDeviceTrustVersion + 1 }, func(x *PairProofIntent) { x.RecipientTrust = 0 }, func(x *PairProofIntent) { x.RecipientTrust = MaxDeviceTrustVersion + 1 }} {
		x := i
		change(&x)
		if _, err := CanonicalPairProofStatement(x, c); err == nil {
			t.Fatal("invalid scope accepted")
		}
	}
	if _, err := CanonicalPairProofStatement(i, [32]byte{}); err == nil {
		t.Fatal("zero challenge accepted")
	}
}
