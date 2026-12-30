package validator

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func TestPairDeliveryAckFixedVector(t *testing.T) {
	// Same independently generated OpenSSL synthetic initial manifest as PUBLISH.
	m, err := BuildPairManifest(manifestFixture(), []byte("synthetic commit NOT MLS wire"), []byte("synthetic welcome NOT MLS wire"), []byte("synthetic tree NOT MLS wire"))
	if err != nil {
		t.Fatal(err)
	}
	statement, err := CanonicalPairDeliveryAckStatement(m)
	if err != nil || len(statement) != 252 {
		t.Fatalf("statement len=%d err=%v", len(statement), err)
	}
	digest, err := PairDeliveryAckDigest(m)
	if err != nil || hex.EncodeToString(digest[:]) != "cb0b33e234acee133cd0b25e251b39653ffcc51dcfc4801fdda8f3708083f61f" {
		t.Fatalf("ACK digest %x", digest)
	}
	key, _ := hex.DecodeString("8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394")
	sig, _ := hex.DecodeString("b1f113938c79107e22671b39266bcf2156dc2423ac03c28aa35a024fcff0388d99a2657eb0e887a25d44957c8652264bebb18b074f15dc3a6d6ee635185d0a02")
	if !VerifyPairDeliveryAckSignature(m, key, sig) {
		t.Fatal("independent recipient signature rejected")
	}
	for name, change := range map[string]func(*PairManifest){"binding": func(x *PairManifest) { x.Scope.Binding[0] ^= 1 }, "room": func(x *PairManifest) { x.Scope.Room[15] ^= 1 }, "group": func(x *PairManifest) { x.Scope.Group[15] ^= 1 }, "owner user": func(x *PairManifest) { x.Scope.OwnerUser[15] ^= 1 }, "owner device": func(x *PairManifest) { x.Scope.OwnerDevice[15] ^= 1 }, "recipient user": func(x *PairManifest) { x.Scope.RecipientUser[15] ^= 1 }, "recipient device": func(x *PairManifest) { x.Scope.RecipientDevice[15] ^= 1 }, "owner version": func(x *PairManifest) { x.Scope.OwnerTrust++ }, "recipient version": func(x *PairManifest) { x.Scope.RecipientTrust++ }, "epoch": func(x *PairManifest) { x.Scope.Epoch++ }, "ref": func(x *PairManifest) { x.Scope.Reference[0] ^= 1 }, "KP digest": func(x *PairManifest) { x.Scope.WireDigest[0] ^= 1 }, "commit": func(x *PairManifest) { x.Commit.Digest[0] ^= 1 }, "welcome": func(x *PairManifest) { x.Welcome.Digest[0] ^= 1 }, "tree": func(x *PairManifest) { x.Tree.Digest[0] ^= 1 }, "size": func(x *PairManifest) { x.Commit.Size++ }, "order": func(x *PairManifest) { x.Commit, x.Welcome = x.Welcome, x.Commit }} {
		t.Run(name, func(t *testing.T) {
			x := m
			change(&x)
			if VerifyPairDeliveryAckSignature(x, key, sig) {
				t.Fatal("mutated ACK accepted")
			}
		})
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	recipient := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	manifestStatement, err := CanonicalPairManifestStatement(m)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyPairDeliveryAckSignature(m, owner.Public().(ed25519.PublicKey), sig) || VerifyPairDeliveryAckSignature(m, key, ed25519.Sign(owner, statement)) || VerifyPairDeliveryAckSignature(m, key, ed25519.Sign(recipient, manifestStatement)) || VerifyPairDeliveryAckSignature(m, make([]byte, 32), sig) || VerifyPairDeliveryAckSignature(m, key, sig[:63]) {
		t.Fatal("wrong key, manifest domain or malformed signature accepted")
	}
}
