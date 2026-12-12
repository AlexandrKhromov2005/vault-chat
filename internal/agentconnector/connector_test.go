package agentconnector

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/stretchr/testify/require"
)

type fakeGateway struct {
	rooms       []Room
	latest      map[string]Message
	handshake   *Message
	connected   bool
	pages       map[string][]Message
	afterCalls  []string
	refresh     int
	onRefresh   func()
	accessToken string
	poster      Poster
}

func (g *fakeGateway) ListRooms(context.Context) ([]Room, error) { return g.rooms, nil }
func (g *fakeGateway) LatestMessage(_ context.Context, roomID string) (Message, bool, error) {
	if g.connected && g.handshake != nil {
		return *g.handshake, true, nil
	}
	message, ok := g.latest[roomID]
	return message, ok, nil
}
func (g *fakeGateway) MessagesAfter(_ context.Context, roomID, after string) ([]Message, string, error) {
	g.afterCalls = append(g.afterCalls, roomID+":"+after)
	return g.pages[roomID], "", nil
}
func (g *fakeGateway) AccessToken() string { return g.accessToken }
func (g *fakeGateway) Refresh(context.Context) error {
	g.refresh++
	if g.onRefresh != nil {
		g.onRefresh()
	}
	return nil
}
func (g *fakeGateway) PostMessage(ctx context.Context, roomID, clientID, text string) error {
	return g.poster.PostMessage(ctx, roomID, clientID, text)
}

type fakeStream struct {
	mu     sync.Mutex
	events []Event
	err    error
}

func (s *fakeStream) Read(ctx context.Context) (Event, error) {
	s.mu.Lock()
	if len(s.events) > 0 {
		event := s.events[0]
		s.events = s.events[1:]
		s.mu.Unlock()
		return event, nil
	}
	err := s.err
	s.mu.Unlock()
	if err != nil {
		return Event{}, err
	}
	<-ctx.Done()
	return Event{}, ctx.Err()
}
func (s *fakeStream) Close(websocket.StatusCode, string) error { return nil }

type pendingOutagePoster struct {
	mu       sync.Mutex
	attempts int
	failed   chan struct{}
	stored   []postedMessage
	onStore  func()
}

func (p *pendingOutagePoster) PostMessage(_ context.Context, roomID, clientID, text string) error {
	p.mu.Lock()
	p.attempts++
	if p.attempts <= postAttempts {
		if p.attempts == postAttempts {
			close(p.failed)
		}
		p.mu.Unlock()
		return errors.New("gateway unavailable")
	}
	p.stored = append(p.stored, postedMessage{roomID: roomID, clientID: clientID, text: text})
	p.mu.Unlock()
	if p.onStore != nil {
		p.onStore()
	}
	return nil
}

func (p *pendingOutagePoster) storedMessages() []postedMessage {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]postedMessage(nil), p.stored...)
}

type reconnectStream struct {
	message Message
	failed  <-chan struct{}
	reads   int
}

func (s *reconnectStream) Read(ctx context.Context) (Event, error) {
	s.reads++
	if s.reads == 1 {
		return Event{Type: "message.created", RoomID: s.message.RoomID, Message: s.message}, nil
	}
	select {
	case <-s.failed:
		return Event{}, errors.New("stream lost")
	case <-ctx.Done():
		return Event{}, ctx.Err()
	}
}

func (s *reconnectStream) Close(websocket.StatusCode, string) error { return nil }

func TestConnectorSkipsInitialHistoryAndProcessesLiveMention(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	poster := &posterCall{}
	gateway := &fakeGateway{
		rooms: []Room{{ID: "room"}}, latest: map[string]Message{"room": {ID: "old", RoomID: "room", Sequence: 5, Text: "@kimi-alex old"}},
		accessToken: "access", poster: poster,
	}
	model := &modelCall{answer: "answer"}
	processor := NewProcessor("agent", "kimi-alex", nil, model, gateway)
	stream := &fakeStream{events: []Event{
		{Type: "message.created", RoomID: "room", Message: Message{ID: "duplicate", RoomID: "room", SenderID: "human", Sequence: 5, Text: "@kimi-alex old"}},
		{Type: "message.created", RoomID: "room", Message: Message{ID: "new", RoomID: "room", SenderID: "human", Sequence: 6, Text: "@kimi-alex new"}},
	}}
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		return stream, nil
	})
	connector.logger = slog.New(slog.DiscardHandler)
	poster.onPost = cancel
	require.NoError(t, connector.Run(ctx))
	require.Equal(t, []string{"@kimi-alex new"}, model.calls)
	require.Equal(t, []string{"room:5"}, gateway.afterCalls)
}

func TestConnectorRetriesPendingResponseAfterReconnect(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	live := Message{ID: "live", RoomID: "room", SenderID: "human", Sequence: 1, Text: "@kimi-alex live"}
	poster := &pendingOutagePoster{failed: make(chan struct{}), onStore: cancel}
	gateway := &fakeGateway{
		rooms: []Room{{ID: "room"}}, latest: map[string]Message{}, accessToken: "access", poster: poster,
		pages: map[string][]Message{"room": {live}},
	}
	model := &modelCall{answer: "answer"}
	processor := NewProcessor("agent", "kimi-alex", nil, model, gateway)
	first := &reconnectStream{message: live, failed: poster.failed}
	dials := 0
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		dials++
		if dials == 1 {
			return first, nil
		}
		return &fakeStream{}, nil
	})
	connector.minBackoff = time.Millisecond
	connector.maxBackoff = time.Millisecond
	connector.logger = slog.New(slog.DiscardHandler)
	require.NoError(t, connector.Run(ctx))
	require.Equal(t, 2, dials)
	require.Equal(t, []postedMessage{{
		roomID: "room", clientID: ResponseClientID("agent", "live"), text: "answer",
	}}, poster.storedMessages())
	require.Equal(t, []string{"@kimi-alex live"}, model.calls)
}

func TestConnectorDoesNotSkipMessageArrivingDuringInitialHandshake(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	poster := &posterCall{}
	live := Message{ID: "live", RoomID: "room", SenderID: "human", Sequence: 2, Text: "@kimi-alex live"}
	gateway := &fakeGateway{
		rooms: []Room{{ID: "room"}}, latest: map[string]Message{"room": {ID: "old", RoomID: "room", Sequence: 1}},
		handshake: &live, accessToken: "access", poster: poster,
		pages: map[string][]Message{"room": {live}},
	}
	model := &modelCall{answer: "answer"}
	processor := NewProcessor("agent", "kimi-alex", nil, model, gateway)
	stream := &fakeStream{events: []Event{{Type: "message.created", RoomID: "room", Message: live}}}
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		gateway.connected = true
		return stream, nil
	})
	connector.logger = slog.New(slog.DiscardHandler)
	poster.onPost = cancel
	require.NoError(t, connector.Run(ctx))
	require.Equal(t, []string{"@kimi-alex live"}, model.calls)
}

func TestConnectorFillsSequenceGapBeforeLiveEvent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	poster := &posterCall{}
	gateway := &fakeGateway{
		rooms: []Room{{ID: "room"}}, latest: map[string]Message{"room": {ID: "old", RoomID: "room", Sequence: 5}},
		accessToken: "access", poster: poster,
	}
	gateway.pages = map[string][]Message{
		"room": {
			{ID: "six", RoomID: "room", SenderID: "human", Sequence: 6, Text: "@kimi-alex six"},
			{ID: "seven", RoomID: "room", SenderID: "human", Sequence: 7, Text: "not addressed"},
			{ID: "eight", RoomID: "room", SenderID: "human", Sequence: 8, Text: "@kimi-alex eight"},
		},
	}
	model := &modelCall{answer: "answer"}
	processor := NewProcessor("agent", "kimi-alex", nil, model, gateway)
	stream := &fakeStream{events: []Event{{Type: "message.created", RoomID: "room", Message: Message{
		ID: "eight", RoomID: "room", SenderID: "human", Sequence: 8, Text: "@kimi-alex eight",
	}}}}
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		return stream, nil
	})
	connector.logger = slog.New(slog.DiscardHandler)
	poster.onPost = func() {
		if len(poster.messages) == 2 {
			cancel()
		}
	}
	require.NoError(t, connector.Run(ctx))
	require.Equal(t, []string{"@kimi-alex six", "@kimi-alex eight"}, model.calls)
	require.Equal(t, []string{"room:5"}, gateway.afterCalls)
}

func TestConnectorRefreshesAfterUnauthorizedWebSocket(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	gateway := &fakeGateway{accessToken: "access", poster: &posterCall{}, onRefresh: cancel}
	processor := NewProcessor("agent", "kimi-alex", nil, &modelCall{}, gateway)
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		return &fakeStream{err: websocket.CloseError{Code: 4001, Reason: "expired"}}, nil
	})
	connector.logger = slog.New(slog.DiscardHandler)
	require.NoError(t, connector.Run(ctx))
	require.Equal(t, 1, gateway.refresh)
}

func TestConnectorQueueOverflowPublishesBoundedRefusal(t *testing.T) {
	t.Parallel()
	poster := &posterCall{}
	gateway := &fakeGateway{poster: poster}
	processor := NewProcessor("agent", "kimi-alex", nil, &modelCall{answer: "answer"}, gateway)
	connector := NewConnector("ws://gateway", "agent", gateway, processor, nil)
	connector.queue = make(chan Message, 1)
	first := Message{ID: "first", RoomID: "room", SenderID: "human", Text: "@kimi-alex first"}
	second := Message{ID: "second", RoomID: "room", SenderID: "human", Text: "@kimi-alex second"}
	connector.dispatch(context.Background(), first)
	connector.dispatch(context.Background(), second)
	require.Len(t, poster.messages, 1)
	require.Equal(t, overloadText, poster.messages[0].text)
	require.Equal(t, ResponseClientID("agent", "second"), poster.messages[0].clientID)
}

func TestWebSocketAuthenticatesAndReadsMessage(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = connection.Close(websocket.StatusNormalClosure, "done") }()
		var auth struct {
			Type  string `json:"type"`
			Token string `json:"token"`
		}
		if err := wsjson.Read(r.Context(), connection, &auth); err != nil {
			return
		}
		if auth.Type != "auth" || auth.Token != "access" {
			_ = connection.Close(4001, "unauthorized")
			return
		}
		_ = wsjson.Write(r.Context(), connection, map[string]any{"type": "ready", "user_id": "agent", "expires_at": time.Now().Add(time.Hour)})
		_ = wsjson.Write(r.Context(), connection, map[string]any{
			"type": "message.created", "room_id": "room", "message": map[string]any{
				"message_id": "message", "room_id": "room", "sender_id": "human", "text": "@kimi-alex hello", "sequence": 1,
			},
		})
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stream, err := connectWebSocket(ctx, server.URL, "access", "agent")
	require.NoError(t, err)
	defer func() { _ = stream.Close(websocket.StatusNormalClosure, "done") }()
	event, err := stream.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, "message.created", event.Type)
	require.Equal(t, "@kimi-alex hello", event.Message.Text)
}

func TestWebSocketRejectsWrongReadyIdentity(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = connection.Close(websocket.StatusNormalClosure, "done") }()
		var auth map[string]string
		_ = wsjson.Read(r.Context(), connection, &auth)
		_ = wsjson.Write(r.Context(), connection, map[string]any{"type": "ready", "user_id": "other", "expires_at": time.Now().Add(time.Hour)})
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := connectWebSocket(ctx, server.URL, "access", "agent")
	require.Error(t, err)
}

func TestWebSocketURL(t *testing.T) {
	t.Parallel()
	for input, expected := range map[string]string{
		"http://127.0.0.1:8080":  "ws://127.0.0.1:8080/api/v1/ws",
		"https://chat.example":   "wss://chat.example/api/v1/ws",
		"https://chat.example/":  "wss://chat.example/api/v1/ws",
		"https://chat.example/x": "",
	} {
		got, err := webSocketURL(input)
		if expected == "" {
			require.Error(t, err)
			continue
		}
		require.NoError(t, err)
		require.Equal(t, expected, got)
	}
}

func TestConnectorReturnsRefreshFailure(t *testing.T) {
	t.Parallel()
	gateway := &fakeGateway{accessToken: "access", poster: &posterCall{}}
	processor := NewProcessor("agent", "kimi-alex", nil, &modelCall{}, gateway)
	connector := NewConnector("ws://gateway", "agent", gateway, processor, func(context.Context, string, string) (Stream, error) {
		return nil, errors.New("permanent dial failure")
	})
	connector.minBackoff = time.Millisecond
	connector.maxBackoff = time.Millisecond
	connector.logger = slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.NoError(t, connector.Run(ctx))
}

func TestParseStreamIgnoresWhitespace(t *testing.T) {
	t.Parallel()
	_, err := parseKimiStream(strings.NewReader("\n"))
	require.Error(t, err)
}
