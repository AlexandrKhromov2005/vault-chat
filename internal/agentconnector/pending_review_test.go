package agentconnector

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConnectorRetriesPendingWithoutReconnect(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	live := Message{ID: "live", RoomID: "room", SenderID: "human", Sequence: 1, Text: "@kimi-alex live"}
	poster := &pendingOutagePoster{failed: make(chan struct{}), onStore: cancel}
	gateway := &fakeGateway{rooms: []Room{{ID: "room"}}, latest: map[string]Message{}, accessToken: "access", poster: poster}
	processor := NewProcessor("agent", "kimi-alex", nil, &modelCall{answer: "answer"}, gateway)
	dials := 0
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		dials++
		return &fakeStream{events: []Event{{Type: "message.created", RoomID: "room", Message: live}}}, nil
	})
	connector.logger = slog.New(slog.DiscardHandler)

	require.NoError(t, connector.Run(ctx))
	require.Equal(t, 1, dials, "the WebSocket stayed connected")
	require.NotEmpty(t, poster.storedMessages(), "pending response must retry without waiting for a reconnect")
}

type pendingPolicyPoster struct {
	mu       sync.Mutex
	attempts map[string]int
	total    int
	ready    chan struct{}
	stored   chan postedMessage
}

func (p *pendingPolicyPoster) PostMessage(_ context.Context, roomID, clientID, text string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempts[roomID]++
	p.total++
	if p.total == 6 {
		close(p.ready)
	}
	if p.attempts[roomID] <= postAttempts {
		return errors.New("temporary Chat outage")
	}
	if roomID == "room-a" {
		return &APIError{Status: 403, Code: "permission_denied"}
	}
	p.stored <- postedMessage{roomID: roomID, clientID: clientID, text: text}
	return nil
}

func TestConnectorPermanentPendingFailureDoesNotBlockOtherRooms(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	poster := &pendingPolicyPoster{attempts: map[string]int{}, ready: make(chan struct{}), stored: make(chan postedMessage, 1)}
	processor := NewProcessor("agent", "kimi-alex", nil, &modelCall{answer: "answer"}, poster)
	connector := NewConnector("ws://gateway", "agent", nil, processor, nil)
	connector.logger = slog.New(slog.DiscardHandler)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		connector.worker(ctx)
	}()
	connector.queue <- Message{ID: "a", RoomID: "room-a", SenderID: "human", Text: "@kimi-alex a"}
	connector.queue <- Message{ID: "b", RoomID: "room-b", SenderID: "human", Text: "@kimi-alex b"}

	select {
	case <-poster.ready:
	case <-ctx.Done():
		require.FailNow(t, "initial attempts did not finish")
	}
	connector.requestPendingRetry()
	select {
	case stored := <-poster.stored:
		require.Equal(t, "room-b", stored.roomID)
		require.Equal(t, ResponseClientID("agent", "b"), stored.clientID)
	case <-ctx.Done():
		require.FailNow(t, "room-b remained blocked by the permanent room-a failure")
	}
	cancel()
	<-workerDone
}
