package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/push"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/events"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/eventbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus/pushbustest"
)

// capturingSignals records the exact NATS signal payloads while still
// publishing them through the real broker publisher.
type capturingSignals struct {
	inner    *pushbus.Publisher
	mu       sync.Mutex
	payloads [][]byte
}

func (c *capturingSignals) Publish(ctx context.Context, signals []pushbus.Signal) (int, error) {
	c.mu.Lock()
	for _, signal := range signals {
		c.payloads = append(c.payloads, append([]byte(nil), signal.Payload...))
	}
	c.mu.Unlock()
	return c.inner.Publish(ctx, signals)
}

func (c *capturingSignals) all() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.payloads...)
}

// TestPushDispatch_E2EEEncryptedMessageCarriesOnlyRoomHint runs the E2EE
// message through Chat's publisher, the deployment's NATS stream, Auth's
// consumer/dispatcher and the provider capture of the existing push fixture.
// The provider receives only a data-only sync hint for the room: no plaintext,
// placeholder, envelope/ciphertext, keys, sender, message id or content type.
func TestPushDispatch_E2EEEncryptedMessageCarriesOnlyRoomHint(t *testing.T) {
	pool, sessions, sender := newSessionFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	users := repository.NewUserRepository(pool)
	recipient := newTestUser()
	require.NoError(t, users.Create(ctx, recipient))

	senderLogin := newLogin(t, sessions, sender.ID)
	require.NoError(t, sessions.RegisterPushToken(ctx, sender.ID, senderLogin.ID, "fcm", "sender-phone"))
	phone := newLogin(t, sessions, recipient.ID)
	require.NoError(t, sessions.RegisterPushToken(ctx, recipient.ID, phone.ID, "fcm", "recipient-phone"))

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	broker := pushbustest.Start(t)
	connect := func(service string) *nats.Conn {
		conn, err := pushbus.Connect(broker.URL(), service, pushbustest.TLS(t, service, broker.CA.Issue(t, service)), logger)
		require.NoError(t, err)
		t.Cleanup(conn.Close)
		return conn
	}
	authJS, err := jetstream.New(connect("auth"))
	require.NoError(t, err)
	_, err = pushbus.Declare(ctx, authJS)
	require.NoError(t, err)
	realSignals, err := pushbus.NewPublisher(connect("chat"))
	require.NoError(t, err)
	captured := &capturingSignals{inner: realSignals}

	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	publisher := events.NewPublisher(client, logger, events.WithPushSignals(captured))

	room := uuid.NewString()
	message := &domain.Message{
		ID: uuid.NewString(), RoomID: room, SenderID: sender.ID, ClientID: uuid.NewString(),
		Text: domain.EncryptedMessagePlaceholder, AttachmentIDs: []string{uuid.NewString()},
		EncryptedEnvelope: []byte("\x01synthetic-envelope-ciphertext-key-material-content-type-marker\x00\xff"),
		Sequence:          1, CreatedAt: time.Now(),
	}
	publisher.Notify(ctx, domain.Event{Kind: domain.MessageCreated, RoomID: room, Message: message,
		Recipients: []string{sender.ID, recipient.ID}})
	closeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	require.NoError(t, publisher.Close(closeCtx))
	require.EqualValues(t, 1, publisher.Stats().SignalsStored)

	provider := &recordingProvider{invalid: map[string]bool{}}
	dispatcher := push.NewDispatcher(provider, sessions, sessions, logger, push.Config{Window: time.Second})
	consumer := push.NewConsumer(push.NewDeclaringSource(authJS), dispatcher, sessions, logger, push.ConsumerConfig{})
	go dispatcher.Run(ctx)
	go consumer.Run(ctx)

	require.Eventually(t, func() bool { return consumer.Stats().Acked == 1 }, 10*time.Second, 10*time.Millisecond)
	delivered := provider.messages()
	require.Len(t, delivered, 1)
	require.Equal(t, push.Message{Token: "recipient-phone", RoomID: room, TTL: delivered[0].TTL}, delivered[0],
		"the provider receives only token, room id and TTL")
	require.Positive(t, delivered[0].TTL)
	require.LessOrEqual(t, delivered[0].TTL, time.Hour)

	// The FCM adapter maps this captured value to exactly
	// {"type":"sync","room_id":"..."} (TestFCMSendsADataOnlySignal); no other
	// message content can be carried by the provider input.
	data := map[string]string{"type": "sync", "room_id": delivered[0].RoomID}
	require.Equal(t, map[string]string{"type": "sync", "room_id": room}, data)

	signals := captured.all()
	require.Len(t, signals, 1)
	var signal map[string]any
	require.NoError(t, json.Unmarshal(signals[0], &signal))
	require.Equal(t, map[string]any{"room_id": room, "user_ids": []any{recipient.ID}}, signal,
		"the stored signal carries only the room id and recipient UUIDs")
	decoded, err := eventbus.DecodePushSignal(signals[0])
	require.NoError(t, err)
	require.Equal(t, eventbus.PushSignal{RoomID: room, UserIDs: []string{recipient.ID}}, decoded)

	for _, forbidden := range []string{
		domain.EncryptedMessagePlaceholder,
		"synthetic-envelope-ciphertext-key-material-content-type-marker",
		base64.StdEncoding.EncodeToString(message.EncryptedEnvelope),
		message.ID,
		message.SenderID,
		message.ClientID,
		message.AttachmentIDs[0],
	} {
		require.NotContains(t, string(signals[0]), forbidden)
	}
	encodedProvider, err := json.Marshal(delivered[0])
	require.NoError(t, err)
	for _, forbidden := range []string{
		domain.EncryptedMessagePlaceholder,
		"synthetic-envelope-ciphertext-key-material-content-type-marker",
		base64.StdEncoding.EncodeToString(message.EncryptedEnvelope),
		message.ID,
		message.SenderID,
		message.ClientID,
		message.AttachmentIDs[0],
	} {
		require.NotContains(t, string(encodedProvider), forbidden)
	}
}
