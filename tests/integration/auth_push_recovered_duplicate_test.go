package integration

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/push"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/eventbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus/pushbustest"
)

// A fresh broker intentionally lacks the prior broker's deduplication index.
// This models a previously ACKed work-queue message whose ID is no longer
// remembered after snapshot restore. The same durable Auth database must still
// prevent a second provider call. This is not a native snapshot or FCM test.
func TestPushDispatch_CompletedSignalAcrossFreshBroker(t *testing.T) {
	pool, sessions, _ := newSessionFixture(t)
	ctx := context.Background()
	recipient := newTestUser()
	require.NoError(t, repository.NewUserRepository(pool).Create(ctx, recipient))
	login := newLogin(t, sessions, recipient.ID)
	require.NoError(t, sessions.RegisterPushToken(ctx, recipient.ID, login.ID, "fcm", "synthetic-phone"))
	room := uuid.NewString()
	id := pushbus.SignalID(uuid.NewString(), 0)
	payloads, err := eventbus.EncodePushSignals(room, []string{recipient.ID})
	require.NoError(t, err)
	require.Len(t, payloads, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	run := func(expected int) {
		t.Helper()
		broker := pushbustest.Start(t)
		connect := func(service string) *nats.Conn {
			conn, err := pushbus.Connect(broker.URL(), service, pushbustest.TLS(t, service, broker.CA.Issue(t, service)), logger)
			require.NoError(t, err)
			t.Cleanup(conn.Close)
			return conn
		}
		auth, err := jetstream.New(connect("auth"))
		require.NoError(t, err)
		declared, err := pushbus.Declare(ctx, auth)
		require.NoError(t, err)
		chat, err := jetstream.New(connect("chat"))
		require.NoError(t, err)
		publishCtx, cancelPublish := context.WithTimeout(ctx, 5*time.Second)
		defer cancelPublish()
		ack, err := chat.Publish(publishCtx, pushbus.Subject, payloads[0], jetstream.WithMsgID(id), jetstream.WithExpectStream(pushbus.StreamName))
		require.NoError(t, err)
		require.False(t, ack.Duplicate, "fresh broker must accept the duplicate ID as a new message")
		provider := &recordingProvider{invalid: map[string]bool{}}
		dispatcher := push.NewDispatcher(provider, sessions, sessions, logger, push.Config{Window: time.Second})
		consumer := push.NewConsumer(push.NewDeclaringSource(auth), dispatcher, sessions, logger, push.ConsumerConfig{})
		runCtx, cancel := context.WithCancel(ctx)
		consumerDone, dispatcherDone := make(chan struct{}), make(chan struct{})
		go func() { defer close(dispatcherDone); dispatcher.Run(runCtx) }()
		go func() { defer close(consumerDone); consumer.Run(runCtx) }()
		defer func() {
			cancel()
			select {
			case <-consumerDone:
			case <-time.After(5 * time.Second):
				t.Error("consumer did not stop")
			}
			select {
			case <-dispatcherDone:
			case <-time.After(5 * time.Second):
				t.Error("dispatcher did not stop")
			}
		}()
		require.Eventually(t, func() bool { return consumer.Stats().Acked == 1 }, 10*time.Second, 10*time.Millisecond)
		require.Eventually(t, func() bool {
			info, e := declared.Info(ctx)
			return e == nil && info.NumAckPending == 0 && info.NumPending == 0
		}, 5*time.Second, 20*time.Millisecond)
		require.Len(t, provider.messages(), expected)
		unmarked, err := sessions.UnmarkedPushRecipients(ctx, id, []string{recipient.ID})
		require.NoError(t, err)
		require.Empty(t, unmarked)
	}
	run(1)
	run(0)
}
