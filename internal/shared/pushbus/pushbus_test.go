package pushbus_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus/pushbustest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// connect returns a connection of service and the permission errors the
// broker reports to it.
func connect(t *testing.T, srv *pushbustest.Server, service string) (*nats.Conn, <-chan error) {
	t.Helper()
	tlsConfig := pushbustest.TLS(t, service, srv.CA.Issue(t, service))
	errs := make(chan error, 16)
	conn, err := pushbus.Connect(srv.URL(), service, tlsConfig, quiet, nats.RetryOnFailedConnect(false),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			select {
			case errs <- err:
			default:
			}
		}))
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	return conn, errs
}

func jetStream(t *testing.T, conn *nats.Conn) jetstream.JetStream {
	t.Helper()
	js, err := jetstream.New(conn)
	require.NoError(t, err)
	return js
}

func fetchStreamInfo(ctx context.Context, t *testing.T, js jetstream.JetStream) *jetstream.StreamInfo {
	t.Helper()
	stream, err := js.Stream(ctx, pushbus.StreamName)
	require.NoError(t, err)
	info, err := stream.Info(ctx)
	require.NoError(t, err)
	return info
}

func fetchConsumerInfo(ctx context.Context, t *testing.T, js jetstream.JetStream) *jetstream.ConsumerInfo {
	t.Helper()
	consumer, err := js.Consumer(ctx, pushbus.StreamName, pushbus.ConsumerName)
	require.NoError(t, err)
	info, err := consumer.Info(ctx)
	require.NoError(t, err)
	return info
}

func short(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

func requirePermissionViolation(t *testing.T, errs <-chan error) {
	t.Helper()
	select {
	case err := <-errs:
		require.ErrorContains(t, err, "Permissions Violation")
	case <-time.After(2 * time.Second):
		t.Fatal("expected a permissions violation")
	}
}

// Each service holds only its own part of the stream: Chat publishes, Auth
// declares and consumes. ADR 0003, acceptance test 12.
func TestBrokerPermissionsSeparateChatAndAuth(t *testing.T) {
	srv := pushbustest.Start(t)
	authConn, authErrs := connect(t, srv, "auth")
	chatConn, chatErrs := connect(t, srv, "chat")
	ctx := context.Background()

	consumer, err := pushbus.Declare(ctx, jetStream(t, authConn))
	require.NoError(t, err)
	publisher, err := pushbus.NewPublisher(chatConn)
	require.NoError(t, err)
	lost, err := publisher.Publish(ctx, []pushbus.Signal{{ID: pushbus.SignalID("m", 0), Payload: []byte(`{}`)}})
	require.NoError(t, err)
	require.Zero(t, lost)
	msg, err := consumer.Next(jetstream.FetchMaxWait(2 * time.Second))
	require.NoError(t, err)
	require.NoError(t, msg.Ack())

	t.Run("chat cannot read or manage the stream", func(t *testing.T) {
		chat := jetStream(t, chatConn)
		_, err := chat.Stream(short(t), pushbus.StreamName)
		require.Error(t, err)
		requirePermissionViolation(t, chatErrs)
		_, err = chat.Consumer(short(t), pushbus.StreamName, pushbus.ConsumerName)
		require.Error(t, err)
		requirePermissionViolation(t, chatErrs)
		_, err = chatConn.SubscribeSync(pushbus.Subject)
		require.NoError(t, err) // refused asynchronously
		requirePermissionViolation(t, chatErrs)
		_, err = chatConn.SubscribeSync("_INBOX_auth.>")
		require.NoError(t, err)
		requirePermissionViolation(t, chatErrs)
	})

	t.Run("auth cannot publish, delete or purge", func(t *testing.T) {
		auth := jetStream(t, authConn)
		_, err := auth.Publish(short(t), pushbus.Subject, []byte(`{}`))
		require.Error(t, err)
		requirePermissionViolation(t, authErrs)
		require.Error(t, auth.DeleteStream(short(t), pushbus.StreamName))
		requirePermissionViolation(t, authErrs)
		stream, err := auth.Stream(short(t), pushbus.StreamName)
		require.NoError(t, err)
		require.Error(t, stream.Purge(short(t)))
		requirePermissionViolation(t, authErrs)
		_, err = auth.CreateOrUpdateConsumer(short(t), pushbus.StreamName, jetstream.ConsumerConfig{Durable: "other"})
		require.Error(t, err)
		requirePermissionViolation(t, authErrs)
	})
}

// Only Chat's and Auth's certificates from the deployment CA get a session:
// other services of the same CA, a foreign CA and a client without a
// certificate are refused.
func TestBrokerRefusesOtherIdentities(t *testing.T) {
	srv := pushbustest.Start(t)
	for _, service := range []string{"gateway", "media", "preview"} {
		tlsConfig := pushbustest.TLS(t, service, srv.CA.Issue(t, service))
		_, err := pushbus.Connect(srv.URL(), service, tlsConfig, quiet, nats.RetryOnFailedConnect(false))
		require.ErrorIs(t, err, nats.ErrAuthorization, service)
	}

	foreign := pushbustest.TLS(t, "chat", pushbustest.NewAuthority(t).Issue(t, "chat"))
	_, err := pushbus.Connect(srv.URL(), "chat", foreign, quiet, nats.RetryOnFailedConnect(false))
	require.Error(t, err)

	chat := pushbustest.TLS(t, "chat", srv.CA.Issue(t, "chat"))
	tlsConfig, err := chat.ClientTLS("nats")
	require.NoError(t, err)
	tlsConfig.Certificates = nil
	_, err = nats.Connect(srv.URL(), nats.Secure(tlsConfig), nats.Timeout(2*time.Second))
	require.Error(t, err)
}

// The stream is bounded and keeps unread signals: when full it refuses new
// ones. ADR 0003, acceptance test 13 (the broker side).
func TestStreamConfigIsBounded(t *testing.T) {
	cfg := pushbus.StreamConfig()
	require.Equal(t, jetstream.WorkQueuePolicy, cfg.Retention)
	require.Equal(t, jetstream.DiscardNew, cfg.Discard)
	require.Equal(t, jetstream.FileStorage, cfg.Storage)
	require.Equal(t, time.Hour, cfg.MaxAge)
	require.Positive(t, cfg.MaxMsgs)
	require.Positive(t, cfg.MaxBytes)
	require.True(t, cfg.DenyDelete && cfg.DenyPurge)
	consumer := pushbus.ConsumerConfig()
	require.Equal(t, jetstream.AckExplicitPolicy, consumer.AckPolicy)
	require.Equal(t, 20, consumer.MaxAckPending)
	require.Equal(t, 5, consumer.MaxDeliver)
	require.Empty(t, consumer.BackOff)
}

func TestSignalIDIsOpaqueAndStable(t *testing.T) {
	id := pushbus.SignalID("0b5a4f8e-6c8b-4ad2-9c1e-2f0d1f0a1b2c", 0)
	require.True(t, pushbus.ValidSignalID(id))
	require.Equal(t, id, pushbus.SignalID("0b5a4f8e-6c8b-4ad2-9c1e-2f0d1f0a1b2c", 0))
	require.NotEqual(t, id, pushbus.SignalID("0b5a4f8e-6c8b-4ad2-9c1e-2f0d1f0a1b2c", 1))
	require.NotContains(t, id, "0b5a4f8e")
	for _, bad := range []string{"", "x", id[:63], id + "0", "G" + id[1:], "A" + id[1:]} {
		require.False(t, pushbus.ValidSignalID(bad), bad)
	}
}

func TestDeclareWithReplicasValidatesBeforeNATS(t *testing.T) {
	for _, replicas := range []int{-1, 0, 2, 4} {
		_, err := pushbus.DeclareWithReplicas(context.Background(), nil, replicas)
		require.ErrorContains(t, err, "must be 1 or 3", "replicas %d", replicas)
	}
}

func TestDeclareWithReplicasStandalone(t *testing.T) {
	srv := pushbustest.Start(t)
	authConn, _ := connect(t, srv, "auth")
	js := jetStream(t, authConn)

	declareCtx, cancelDeclare := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDeclare()
	_, err := pushbus.Declare(declareCtx, js)
	require.NoError(t, err)
	streamBefore := fetchStreamInfo(declareCtx, t, js)
	consumerBefore := fetchConsumerInfo(declareCtx, t, js)
	require.Equal(t, 1, streamBefore.Config.Replicas)
	require.LessOrEqual(t, consumerBefore.Config.Replicas, 1)

	upgradeCtx, cancelUpgrade := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelUpgrade()
	_, err = pushbus.DeclareWithReplicas(upgradeCtx, js, 3)
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)

	checkCtx, cancelCheck := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelCheck()
	require.Equal(t, streamBefore.Config.Replicas, fetchStreamInfo(checkCtx, t, js).Config.Replicas)
	require.Equal(t, consumerBefore.Config.Replicas, fetchConsumerInfo(checkCtx, t, js).Config.Replicas)
}

// A no-response publication has not been acknowledged and is safe to retry
// with the same stable ID. A successful PubAck is still required; any other
// error is terminal. This models recovery of the data plane after election.
func publishAcknowledged(t *testing.T, publisher *pushbus.Publisher, signal pushbus.Signal, brokers []*pushbustest.Server) {
	t.Helper()
	var lost int
	var err error
	for deadline := time.Now().Add(20 * time.Second); ; {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		lost, err = publisher.Publish(ctx, []pushbus.Signal{signal})
		stop()
		if err == nil || !errors.Is(err, jetstream.ErrNoStreamResponse) || time.Now().After(deadline) {
			break
		}
		for _, broker := range brokers {
			_, diagnostic := broker.InterestDiagnostics(pushbus.Subject)
			t.Log(diagnostic)
		}
		time.Sleep(150 * time.Millisecond)
	}
	require.NoError(t, err)
	require.Zero(t, lost)
}

func TestDeclareWithReplicasClusterFailover(t *testing.T) {
	servers := pushbustest.StartCluster(t)
	require.Len(t, servers, 3)

	authConn, _ := connect(t, servers[0], "auth")
	chatConn, _ := connect(t, servers[1], "chat")
	authJS := jetStream(t, authConn)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := pushbus.DeclareWithReplicas(ctx, authJS, 3)
	require.NoError(t, err)

	// Declaration may return before the route interests have propagated and
	// both Raft groups are current. Require a fully formed quorum before the
	// first acknowledged publication, rather than treating startup as loss.
	require.Eventually(t, func() bool {
		probe, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		stream, err := authJS.Stream(probe, pushbus.StreamName)
		if err != nil {
			return false
		}
		si, err := stream.Info(probe)
		if err != nil || si.Cluster == nil || si.Cluster.Leader == "" || len(si.Cluster.Replicas) != 2 {
			return false
		}
		for _, peer := range si.Cluster.Replicas {
			if !peer.Current || peer.Offline {
				return false
			}
		}
		consumer, err := authJS.Consumer(probe, pushbus.StreamName, pushbus.ConsumerName)
		if err != nil {
			return false
		}
		ci, err := consumer.Info(probe)
		if err != nil || ci.Cluster == nil || ci.Cluster.Leader == "" || len(ci.Cluster.Replicas) != 2 {
			return false
		}
		for _, peer := range ci.Cluster.Replicas {
			if !peer.Current || peer.Offline {
				return false
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond, "stream and consumer did not converge")

	info := fetchStreamInfo(ctx, t, authJS)
	require.Equal(t, 3, info.Config.Replicas)
	require.NotNil(t, info.Cluster)
	require.NotEmpty(t, info.Cluster.Leader)
	require.Len(t, info.Cluster.Replicas, 2)
	serverNames := make(map[string]struct{}, len(servers))
	for _, srv := range servers {
		serverNames[srv.Name()] = struct{}{}
	}
	for _, peer := range info.Cluster.Replicas {
		_, ok := serverNames[peer.Name]
		require.True(t, ok, "unexpected stream peer %q", peer.Name)
	}
	require.Equal(t, 3, fetchConsumerInfo(ctx, t, authJS).Config.Replicas)

	const secret = "synthetic-secret-not-in-signal"
	payload := []byte(`{"recipient":"synthetic-user","kind":"message"}`)
	require.NotContains(t, string(payload), secret)
	publisher, err := pushbus.NewPublisher(chatConn)
	require.NoError(t, err)
	signal := pushbus.Signal{ID: pushbus.SignalID("synthetic-message", 0), Payload: payload}
	publishAcknowledged(t, publisher, signal, servers)
	// Use a fresh deadline after initial data-plane convergence.
	cancel()
	ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	require.EqualValues(t, 1, fetchStreamInfo(ctx, t, authJS).State.Msgs)
	info = fetchStreamInfo(ctx, t, authJS)

	_, err = pushbus.Declare(ctx, authJS)
	require.ErrorContains(t, err, "refuse to downgrade push signal stream replicas from 3 to 1")
	require.Equal(t, 3, fetchStreamInfo(ctx, t, authJS).Config.Replicas)
	require.Equal(t, 3, fetchConsumerInfo(ctx, t, authJS).Config.Replicas)

	leaderName := info.Cluster.Leader
	var leader *pushbustest.Server
	var survivors []*pushbustest.Server
	for _, srv := range servers {
		if srv.Name() == leaderName {
			leader = srv
		} else {
			survivors = append(survivors, srv)
		}
	}
	require.NotNil(t, leader)
	require.Len(t, survivors, 2)

	failoverConn, _ := connect(t, leader, "auth")
	failoverJS := jetStream(t, failoverConn)
	leader.Shutdown()

	reconnected := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		url := failoverConn.ConnectedUrl()
		if failoverConn.IsConnected() && url != "" && url != leader.URL() {
			reconnected = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.True(t, reconnected, "client did not reconnect to a surviving broker")
	authJS = failoverJS

	var elected *jetstream.StreamInfo
	electionDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(electionDeadline) {
		pollCtx, cancelPoll := context.WithTimeout(context.Background(), time.Second)
		stream, streamErr := authJS.Stream(pollCtx, pushbus.StreamName)
		if streamErr == nil {
			pollInfo, infoErr := stream.Info(pollCtx)
			if infoErr == nil && pollInfo.Cluster != nil && pollInfo.Cluster.Leader != "" && pollInfo.Cluster.Leader != leaderName {
				elected = pollInfo
				cancelPoll()
				break
			}
		}
		cancelPoll()
		time.Sleep(100 * time.Millisecond)
	}
	require.NotNil(t, elected, "cluster did not elect a new stream leader after stopping %s", leaderName)
	require.Contains(t, []string{survivors[0].Name(), survivors[1].Name()}, elected.Cluster.Leader)

	// Stream and consumer use independent Raft groups: observing a new
	// stream leader does not imply the durable consumer is already available.
	// Poll the actual consumer leader on the reconnected client; never recreate
	// the consumer or skip the retained payload/ack assertions.
	var consumer jetstream.Consumer
	require.Eventually(t, func() bool {
		pollCtx, cancelPoll := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelPoll()
		candidate, consumerErr := authJS.Consumer(pollCtx, pushbus.StreamName, pushbus.ConsumerName)
		if consumerErr != nil {
			return false
		}
		consumerInfo, infoErr := candidate.Info(pollCtx)
		if infoErr != nil || consumerInfo.Cluster == nil || consumerInfo.Cluster.Leader == "" || consumerInfo.Cluster.Leader == leaderName {
			return false
		}
		if consumerInfo.Cluster.Leader != survivors[0].Name() && consumerInfo.Cluster.Leader != survivors[1].Name() {
			return false
		}
		consumer = candidate
		return true
	}, 25*time.Second, 200*time.Millisecond, "durable consumer did not elect a surviving leader")
	msg, err := consumer.Next(jetstream.FetchMaxWait(10 * time.Second))
	require.NoError(t, err)
	require.Equal(t, payload, msg.Data())
	require.NotContains(t, string(msg.Data()), secret)
	require.NoError(t, msg.Ack())
	require.Eventually(t, func() bool {
		infoCtx, cancelInfo := context.WithTimeout(context.Background(), time.Second)
		defer cancelInfo()
		consumerInfo, infoErr := consumer.Info(infoCtx)
		return infoErr == nil && consumerInfo.NumPending == 0 && consumerInfo.NumAckPending == 0
	}, 5*time.Second, 50*time.Millisecond, "acknowledged signal was not removed after failover")

	// Prove the surviving quorum accepts a new publication, not just reads.
	survivorChat, _ := connect(t, survivors[0], "chat")
	survivorPublisher, err := pushbus.NewPublisher(survivorChat)
	require.NoError(t, err)
	const newPayload = `{"recipient":"synthetic-user","kind":"after-failover"}`
	publishAcknowledged(t, survivorPublisher, pushbus.Signal{ID: pushbus.SignalID("synthetic-after-failover", 0), Payload: []byte(newPayload)}, survivors)

	msg, err = consumer.Next(jetstream.FetchMaxWait(5 * time.Second))
	require.NoError(t, err)
	require.Equal(t, newPayload, string(msg.Data()))
	require.NoError(t, msg.Ack())

	// Restart the exact former leader using its original store and route ports.
	leader.Restart()
	require.Eventually(t, func() bool {
		checkCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		stream, err := authJS.Stream(checkCtx, pushbus.StreamName)
		if err != nil {
			return false
		}
		info, err := stream.Info(checkCtx)
		if err != nil || info.Cluster == nil || info.Cluster.Leader == "" || len(info.Cluster.Replicas) != 2 {
			return false
		}
		for _, peer := range info.Cluster.Replicas {
			if !peer.Current || peer.Offline {
				return false
			}
		}
		return true
	}, 20*time.Second, 100*time.Millisecond, "former leader failed to rejoin and catch up")

}

// Interpose a real upgrade precisely between the stale default declaration's
// lookup and its write. A create-or-update call here would reduce durability.
type upgradeDuringCreate struct {
	jetstream.JetStream
	upgrade func()
}

func (j *upgradeDuringCreate) CreateStream(ctx context.Context, cfg jetstream.StreamConfig) (jetstream.Stream, error) {
	j.upgrade()
	return j.JetStream.CreateStream(ctx, cfg)
}
func (j *upgradeDuringCreate) CreateOrUpdateStream(ctx context.Context, cfg jetstream.StreamConfig) (jetstream.Stream, error) {
	j.upgrade()
	return j.JetStream.CreateOrUpdateStream(ctx, cfg)
}
func TestConcurrentUpgradeCannotBeDowngradedByStaleDeclaration(t *testing.T) {
	servers := pushbustest.StartCluster(t)
	conn, _ := connect(t, servers[0], "auth")
	js := jetStream(t, conn)
	// The stale caller must remain alive through the intervening real upgrade;
	// a timeout would not prove the broker rejected a downgrade.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	upgraded := false
	stale := &upgradeDuringCreate{JetStream: js, upgrade: func() {
		upgradeCtx, stop := context.WithTimeout(context.Background(), 35*time.Second)
		defer stop()
		_, err := pushbus.DeclareWithReplicas(upgradeCtx, js, 3)
		require.NoError(t, err)
		upgraded = true
	}}
	_, err := pushbus.Declare(ctx, stale)
	require.True(t, upgraded)
	require.ErrorIs(t, err, jetstream.ErrStreamNameAlreadyInUse)
	verifyCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	require.Equal(t, 3, fetchStreamInfo(verifyCtx, t, js).Config.Replicas)
	require.Equal(t, 3, fetchConsumerInfo(verifyCtx, t, js).Config.Replicas)
}
