package agentconnector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/stretchr/testify/require"
)

type acceptanceServer struct {
	mu           sync.Mutex
	messages     []Message
	events       chan Event
	baseline     chan struct{}
	response     chan struct{}
	baselineOnce sync.Once
	responseOnce sync.Once
}

func newAcceptanceServer() *acceptanceServer {
	return &acceptanceServer{
		messages: []Message{{ID: "old", RoomID: "room", SenderID: "human", Text: "@kimi-alex old", Sequence: 1}},
		events:   make(chan Event, 8), baseline: make(chan struct{}), response: make(chan struct{}),
	}
}

func (s *acceptanceServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/v1/ws" {
		s.serveWebSocket(w, r)
		return
	}
	if r.URL.Path == "/api/v1/auth/login" {
		tokens := testTokens("access", "refresh")
		tokens["user_id"] = "agent"
		writeTestJSON(w, http.StatusOK, tokens)
		return
	}
	authorization := r.Header.Get("Authorization")
	if authorization != "Bearer access" && authorization != "Bearer human-access" {
		writeTestJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "unauthenticated"}})
		return
	}
	switch {
	case r.URL.Path == "/api/v1/auth/me":
		writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent", "username": "kimi-alex"})
	case r.URL.Path == "/api/v1/rooms":
		writeTestJSON(w, http.StatusOK, map[string]any{"rooms": []Room{{ID: "room"}}})
	case r.URL.Path == "/api/v1/rooms/room/messages" && r.Method == http.MethodGet:
		s.serveHistory(w, r)
	case r.URL.Path == "/api/v1/rooms/room/messages" && r.Method == http.MethodPost:
		s.servePost(w, r, authorization == "Bearer access")
	default:
		http.NotFound(w, r)
	}
}

func (s *acceptanceServer) serveHistory(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	after := int64(0)
	if value := r.URL.Query().Get("after"); value != "" {
		after, _ = strconv.ParseInt(value, 10, 64)
	} else {
		s.baselineOnce.Do(func() { close(s.baseline) })
	}
	messages := make([]Message, 0)
	for _, message := range s.messages {
		if message.Sequence > after {
			messages = append(messages, message)
		}
	}
	if r.URL.Query().Get("after") == "" && len(messages) > 1 {
		messages = messages[len(messages)-1:]
	}
	writeTestJSON(w, http.StatusOK, map[string]any{"messages": messages})
}

func (s *acceptanceServer) servePost(w http.ResponseWriter, r *http.Request, agent bool) {
	var body struct {
		ClientID string `json:"client_message_id"`
		Text     string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeTestJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "invalid_argument"}})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, message := range s.messages {
		if message.ClientID == body.ClientID {
			if message.Text != body.Text {
				writeTestJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "already_exists"}})
				return
			}
			writeTestJSON(w, http.StatusOK, message)
			return
		}
	}
	sender := "human"
	if agent {
		sender = "agent"
	}
	message := Message{ID: fmt.Sprintf("message-%d", len(s.messages)+1), RoomID: "room", SenderID: sender,
		ClientID: body.ClientID, Text: body.Text, Sequence: int64(len(s.messages) + 1)}
	s.messages = append(s.messages, message)
	s.events <- Event{Type: "message.created", RoomID: "room", Message: message}
	if agent && body.ClientID == ResponseClientID("agent", "message-2") {
		s.responseOnce.Do(func() { close(s.response) })
	}
	writeTestJSON(w, http.StatusOK, message)
}

func (s *acceptanceServer) serveWebSocket(w http.ResponseWriter, r *http.Request) {
	connection, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = connection.Close(websocket.StatusNormalClosure, "done") }()
	var auth map[string]string
	if err := wsjson.Read(r.Context(), connection, &auth); err != nil || auth["token"] != "access" {
		_ = connection.Close(4001, "unauthorized")
		return
	}
	if err := wsjson.Write(r.Context(), connection, map[string]any{
		"type": "ready", "user_id": "agent", "expires_at": time.Now().Add(time.Hour),
	}); err != nil {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case event := <-s.events:
			if err := wsjson.Write(r.Context(), connection, event); err != nil {
				return
			}
		}
	}
}

func TestConnectorEndToEndMentionAndIdempotentReport(t *testing.T) {
	backend := newAcceptanceServer()
	server := httptest.NewServer(backend)
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.Login(ctx))
	model := &modelCall{answer: "synthetic answer"}
	processor := NewProcessor(client.UserID(), client.Username(), nil, model, client)
	connector := NewConnector(server.URL, client.UserID(), client, processor, nil)
	humanError := make(chan error, 1)
	go func() {
		select {
		case <-backend.baseline:
			body := []byte(`{"client_message_id":"human-1","text":"@kimi-alex live"}`)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v1/rooms/room/messages", bytes.NewReader(body))
			if err == nil {
				req.Header.Set("Authorization", "Bearer human-access")
				req.Header.Set("Content-Type", "application/json")
				var response *http.Response
				response, err = server.Client().Do(req)
				if err == nil {
					_ = response.Body.Close()
					if response.StatusCode != http.StatusOK {
						err = fmt.Errorf("human post status %d", response.StatusCode)
					}
				}
			}
			humanError <- err
		case <-ctx.Done():
			humanError <- ctx.Err()
		}
	}()
	go func() {
		select {
		case <-backend.response:
			cancel()
		case <-ctx.Done():
		}
	}()
	require.NoError(t, connector.Run(ctx))
	require.NoError(t, <-humanError)
	require.Equal(t, []string{"@kimi-alex live"}, model.calls)
	backend.mu.Lock()
	require.Len(t, backend.messages, 3)
	response := backend.messages[2]
	backend.mu.Unlock()
	require.Equal(t, "agent", response.SenderID)
	require.Equal(t, "synthetic answer", response.Text)
	require.NoError(t, client.PostMessage(context.Background(), "room", response.ClientID, response.Text))
	backend.mu.Lock()
	require.Len(t, backend.messages, 3)
	backend.mu.Unlock()
}
