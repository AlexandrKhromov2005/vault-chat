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

func TestVPSFixtureScope(t *testing.T) {
	defer func() { _ = selectTopology("kind") }()
	if err := selectTopology("vps"); err != nil {
		t.Fatal(err)
	}
	if serviceURL != "nats://nats.vault-chat.svc.cluster.local:4222" || len(brokerNames) != 3 {
		t.Fatal("unexpected VPS fixture topology")
	}
	for _, name := range []string{"nats-ha-a-0", "nats-ha-b-0", "nats-ha-c-0"} {
		if !brokerNames[name] || leaderURL(name) != "nats://"+name+".nats-ha-peer.vault-chat.svc.cluster.local:4222" {
			t.Fatal("unexpected VPS fixture peer")
		}
	}
	if selectTopology("nats://arbitrary:4222") == nil {
		t.Fatal("arbitrary profile accepted")
	}
}
