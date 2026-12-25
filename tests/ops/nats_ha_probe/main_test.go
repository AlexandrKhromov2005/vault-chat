package main

import (
	"encoding/json"
	"testing"
)

func TestSyntheticProbeScope(t *testing.T) {
	for _, name := range []string{"before", "after", "recovered"} {
		if !safeName(name) {
			t.Fatalf("fixture %q rejected", name)
		}
		var doc map[string]string
		if err := json.Unmarshal(payload(name), &doc); err != nil || len(doc) != 2 || doc["recipient"] != "synthetic-user" || doc["kind"] != name {
			t.Fatal("invalid bounded synthetic payload")
		}
	}
	if safeName("user-content") || safeName("../elsewhere") {
		t.Fatal("unexpected fixture accepted")
	}
	for name := range brokerNames {
		if want := "nats://" + name + ".nats-peer.vault-nats-ha-lab.svc.cluster.local:4222"; leaderURL(name) != want {
			t.Fatal("unexpected probe address")
		}
	}
}
