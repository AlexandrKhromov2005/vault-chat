// A synthetic in-cluster probe for the disposable three-node NATS HA lab.
// This binary is not a Vault Chat service or a production image.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

var serviceURL = "nats://nats.vault-nats-ha-lab.svc.cluster.local:4222"
var peerSuffix = ".nats-peer.vault-nats-ha-lab.svc.cluster.local:4222"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))
var brokerNames = map[string]bool{"nats-a-0": true, "nats-b-0": true, "nats-c-0": true}

type state struct {
	Leader         string `json:"leader"`
	ConsumerLeader string `json:"consumer_leader"`
	Messages       uint64 `json:"messages"`
	Current        bool   `json:"current"`
}

func leaderURL(leader string) string {
	return "nats://" + leader + peerSuffix
}

// Two closed, fixture-only topologies; never accept arbitrary endpoints.
// vps is for the disposable K3s acceptance clone, not the live server.
func selectTopology(profile string) error {
	switch profile {
	case "", "kind":
		serviceURL = "nats://nats.vault-nats-ha-lab.svc.cluster.local:4222"
		peerSuffix = ".nats-peer.vault-nats-ha-lab.svc.cluster.local:4222"
		brokerNames = map[string]bool{"nats-a-0": true, "nats-b-0": true, "nats-c-0": true}
	case "vps":
		serviceURL = "nats://nats.vault-chat.svc.cluster.local:4222"
		peerSuffix = ".nats-ha-peer.vault-chat.svc.cluster.local:4222"
		brokerNames = map[string]bool{"nats-ha-a-0": true, "nats-ha-b-0": true, "nats-ha-c-0": true}
	default:
		return errors.New("unsupported fixture topology")
	}
	return nil
}
func payload(name string) []byte {
	return []byte(`{"recipient":"synthetic-user","kind":"` + name + `"}`)
}
func safeName(name string) bool { return name == "before" || name == "after" || name == "recovered" }
func retry(timeout time.Duration, f func() error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := f()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}
func getState(js jetstream.JetStream) (state, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := js.Stream(ctx, pushbus.StreamName)
	if err != nil {
		return state{}, err
	}
	si, err := stream.Info(ctx)
	if err != nil {
		return state{}, err
	}
	consumer, err := js.Consumer(ctx, pushbus.StreamName, pushbus.ConsumerName)
	if err != nil {
		return state{}, err
	}
	ci, err := consumer.Info(ctx)
	if err != nil {
		return state{}, err
	}
	if si.Config.Replicas != 3 || ci.Config.Replicas != 3 || si.Cluster == nil || ci.Cluster == nil || !brokerNames[si.Cluster.Leader] || !brokerNames[ci.Cluster.Leader] || len(si.Cluster.Replicas) != 2 || len(ci.Cluster.Replicas) != 2 {
		return state{}, errors.New("stream or consumer quorum is not configured")
	}
	current := true
	for _, cluster := range []*jetstream.ClusterInfo{si.Cluster, ci.Cluster} {
		names := map[string]bool{cluster.Leader: true}
		for _, peer := range cluster.Replicas {
			if !brokerNames[peer.Name] || names[peer.Name] {
				return state{}, errors.New("unexpected broker identity")
			}
			names[peer.Name] = true
			if !peer.Current || peer.Offline {
				current = false
			}
		}
	}
	return state{si.Cluster.Leader, ci.Cluster.Leader, si.State.Msgs, current}, nil
}
func consume(js jetstream.JetStream, name string) error {
	if !safeName(name) {
		return errors.New("invalid fixture name")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	consumer, err := js.Consumer(ctx, pushbus.StreamName, pushbus.ConsumerName)
	if err != nil {
		return err
	}
	msg, err := consumer.Next(jetstream.FetchMaxWait(10 * time.Second))
	if err != nil {
		return err
	}
	if string(msg.Data()) != string(payload(name)) {
		return errors.New("unexpected retained payload")
	}
	if err = msg.Ack(); err != nil {
		return err
	}
	return retry(20*time.Second, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		info, err := consumer.Info(ctx)
		if err != nil {
			return err
		}
		if info.NumPending != 0 || info.NumAckPending != 0 {
			return errors.New("signal still pending after ACK")
		}
		return nil
	})
}
func publish(conn *nats.Conn, name string) error {
	if !safeName(name) {
		return errors.New("invalid fixture name")
	}
	publisher, err := pushbus.NewPublisher(conn)
	if err != nil {
		return err
	}
	signal := pushbus.Signal{ID: pushbus.SignalID("kind-ha-fixture-"+name, 0), Payload: payload(name)}
	// A lost PubAck is safe to retry with the exact same stable signal ID.
	return retry(35*time.Second, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		lost, err := publisher.Publish(ctx, []pushbus.Signal{signal})
		if err != nil {
			return err
		}
		if lost != 0 {
			return errors.New("missing PubAck")
		}
		return nil
	})
}
func output(s state) error { return json.NewEncoder(os.Stdout).Encode(s) }
func run() error {
	if err := selectTopology(os.Getenv("VAULT_NATS_FIXTURE_PROFILE")); err != nil {
		return err
	}
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "idle" {
		for {
			time.Sleep(time.Hour)
		}
	}
	if len(args) < 2 || len(args) > 3 {
		return errors.New("expected <auth|chat|media> <command> [fixture or leader]")
	}
	service, command := args[0], args[1]
	if service != "auth" && service != "chat" && service != "media" {
		return errors.New("unsupported fixture identity")
	}
	if os.Getenv("RPC_TLS_MODE") != "mtls" || os.Getenv("RPC_TLS_DIR") != "/run/secrets/rpc" {
		return errors.New("explicit fixture mTLS required")
	}
	rpc, err := rpctls.Load(service)
	if err != nil {
		return err
	}
	url := serviceURL
	if command == "failover" {
		if service != "auth" || len(args) != 3 || !brokerNames[args[2]] {
			return errors.New("invalid failed leader")
		}
		url = leaderURL(args[2])
	}
	if command == "deny" {
		if service != "media" {
			return errors.New("wrong negative fixture identity")
		}
		c, e := pushbus.Connect(url, service, rpc, quiet, nats.RetryOnFailedConnect(false))
		if c != nil {
			c.Close()
		}
		if e == nil || !strings.Contains(strings.ToLower(e.Error()), "authorization") {
			return errors.New("unauthorized same-CA identity not explicitly rejected")
		}
		fmt.Println("UNAUTHORIZED_IDENTITY_DENIED")
		return nil
	}
	conn, err := pushbus.Connect(url, service, rpc, quiet)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = retry(45*time.Second, func() error {
		if !conn.IsConnected() {
			return errors.New("broker not connected")
		}
		return nil
	}); err != nil {
		return err
	}
	js, err := jetstream.New(conn)
	if err != nil {
		return err
	}
	switch command {
	case "prepare":
		if service != "auth" || len(args) != 2 {
			return errors.New("prepare requires auth")
		}
		if err = retry(90*time.Second, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			_, err := pushbus.DeclareWithReplicas(ctx, js, 3)
			return err
		}); err != nil {
			return err
		}
		var st state
		if err = retry(90*time.Second, func() error {
			var e error
			st, e = getState(js)
			if e != nil {
				return e
			}
			if !st.Current || st.Messages != 0 {
				return errors.New("quorum not current or stream not empty")
			}
			return nil
		}); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = pushbus.Declare(ctx, js)
		if err == nil || !strings.Contains(err.Error(), "refuse to downgrade") {
			return errors.New("replica downgrade was not refused")
		}
		return output(st)
	case "publish":
		if service != "chat" || len(args) != 3 {
			return errors.New("publish requires chat and fixture")
		}
		if err = publish(conn, args[2]); err != nil {
			return err
		}
		fmt.Println("PUBACK_VERIFIED")
		return nil
	case "consume":
		if service != "auth" || len(args) != 3 {
			return errors.New("consume requires auth and fixture")
		}
		if err = consume(js, args[2]); err != nil {
			return err
		}
		fmt.Println("PAYLOAD_ACK_VERIFIED")
		return nil
	case "state":
		if service != "auth" || len(args) != 2 {
			return errors.New("state requires auth")
		}
		st, e := getState(js)
		if e != nil {
			return e
		}
		return output(st)
	case "failover":
		leader := args[2]
		if conn.ConnectedServerName() != leader {
			return errors.New("did not connect to exact stream leader")
		}
		if err = retry(30*time.Second, func() error {
			if len(conn.Servers()) < 3 {
				return errors.New("client has not discovered all three advertised peers")
			}
			return nil
		}); err != nil {
			return err
		}
		fmt.Println("FAILOVER_READY", leader)
		started := time.Now()
		var st state
		err = retry(150*time.Second, func() error {
			if !conn.IsConnected() || conn.ConnectedServerName() == leader {
				return errors.New("client has not reconnected")
			}
			var e error
			st, e = getState(js)
			if e != nil {
				return e
			}
			if st.Leader == leader || st.ConsumerLeader == leader || st.Messages != 1 {
				return errors.New("survivor quorum or retained message unavailable")
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err = consume(js, "before"); err != nil {
			return err
		}
		fmt.Printf("FAILOVER_PASS elapsed_ms=%d stream=%s consumer=%s\n", time.Since(started).Milliseconds(), st.Leader, st.ConsumerLeader)
		return nil
	default:
		return errors.New("unsupported command")
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "NATS fixture failed:", err)
		os.Exit(1)
	}
}
