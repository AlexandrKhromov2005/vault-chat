package agentmcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
)

type fakeChat struct {
	mu            sync.Mutex
	rooms         []agentconnector.Room
	messages      []agentconnector.Message
	profiles      map[string]agentconnector.UserProfile
	stored        map[string]agentconnector.Message
	messagesCalls int
	userCalls     int
	sendCalls     int
	lastCursor    string
	lastLimit     int
	userStarted   chan struct{}
	userRelease   chan struct{}
}

func (c *fakeChat) ListRooms(context.Context) ([]agentconnector.Room, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]agentconnector.Room(nil), c.rooms...), nil
}
func (c *fakeChat) Messages(_ context.Context, _ string, cursor string, limit int) ([]agentconnector.Message, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.messagesCalls++
	c.lastCursor, c.lastLimit = cursor, limit
	return append([]agentconnector.Message(nil), c.messages...), "next", nil
}
func (c *fakeChat) User(_ context.Context, userID string) (agentconnector.UserProfile, error) {
	c.mu.Lock()
	c.userCalls++
	profile, ok := c.profiles[userID]
	c.mu.Unlock()
	if c.userStarted != nil {
		c.userStarted <- struct{}{}
		<-c.userRelease
	}
	if !ok {
		return agentconnector.UserProfile{}, errors.New("profile unavailable")
	}
	return profile, nil
}
func (c *fakeChat) SendMessage(_ context.Context, roomID, clientID, text string) (agentconnector.Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendCalls++
	if c.stored == nil {
		c.stored = make(map[string]agentconnector.Message)
	}
	if previous, exists := c.stored[clientID]; exists {
		if previous.Text != text {
			return agentconnector.Message{}, &agentconnector.APIError{Status: http.StatusConflict, Code: "already_exists"}
		}
		return previous, nil
	}
	message := agentconnector.Message{ID: "message-1", RoomID: roomID, SenderID: "agent-id", ClientID: clientID, Text: text, Sequence: 1, CreatedAt: time.Unix(1, 0).UTC()}
	c.stored[clientID] = message
	return message, nil
}

func newPolicy(t *testing.T, rooms []string, send bool) Policy {
	t.Helper()
	policy, err := LoadPolicy(func(key string) string {
		switch key {
		case "VAULT_AGENT_ALLOWED_ROOM_IDS":
			return rooms[0]
		case "VAULT_AGENT_MCP_ALLOW_SEND":
			if send {
				return "true"
			}
			return "false"
		default:
			return ""
		}
	})
	require.NoError(t, err)
	return policy
}

func newSession(t *testing.T, chat ChatClient, policy Policy) *mcp.ClientSession {
	t.Helper()
	server := NewServer(chat, policy, "agent-id")
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v1.0.0"}, nil)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	require.NoError(t, err)
	session, err := client.Connect(ctx, clientTransport, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = session.Close()
		_ = serverSession.Close()
	})
	return session
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, arguments any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	require.NoError(t, err)
	require.False(t, result.IsError)
	return result
}

func decodeResult[T any](t *testing.T, result *mcp.CallToolResult) T {
	t.Helper()
	encoded, err := json.Marshal(result.StructuredContent)
	require.NoError(t, err)
	var output T
	require.NoError(t, json.Unmarshal(encoded, &output))
	return output
}

func requireToolError(t *testing.T, session *mcp.ClientSession, name string, arguments any) {
	t.Helper()
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err == nil {
		require.True(t, result.IsError)
	}
}

func TestServerRegistersSendOnlyWithOptIn(t *testing.T) {
	t.Parallel()
	roomID := uuid.NewString()
	for _, test := range []struct {
		send      bool
		wantTools int
	}{{wantTools: 2}, {send: true, wantTools: 3}} {
		session := newSession(t, &fakeChat{}, newPolicy(t, []string{roomID}, test.send))
		result, err := session.ListTools(context.Background(), &mcp.ListToolsParams{})
		require.NoError(t, err)
		require.Len(t, result.Tools, test.wantTools)
		names := make([]string, 0, len(result.Tools))
		for _, tool := range result.Tools {
			names = append(names, tool.Name)
		}
		require.Contains(t, names, "rooms_list")
		require.Contains(t, names, "messages_read")
		if test.send {
			require.Contains(t, names, "message_send")
		} else {
			require.NotContains(t, names, "message_send")
		}
	}
}

func TestRoomsListFiltersLocalPolicy(t *testing.T) {
	t.Parallel()
	allowed, hidden := uuid.NewString(), uuid.NewString()
	chat := &fakeChat{rooms: []agentconnector.Room{{ID: allowed, Kind: "channel", Name: "backend"}, {ID: hidden, Kind: "channel", Name: "secret"}}}
	session := newSession(t, chat, newPolicy(t, []string{allowed}, false))
	output := decodeResult[RoomsOutput](t, callTool(t, session, "rooms_list", map[string]any{}))
	require.Equal(t, RoomsOutput{Rooms: []agentconnector.Room{{ID: allowed, Kind: "channel", Name: "backend"}}}, output)
}

func TestMessagesReadReturnsProfilesAndCachesSenders(t *testing.T) {
	t.Parallel()
	roomID := uuid.NewString()
	chat := &fakeChat{
		messages: []agentconnector.Message{
			{ID: "one", RoomID: roomID, SenderID: "human", Text: "first", Sequence: 2, CreatedAt: time.Unix(2, 0).UTC()},
			{ID: "two", RoomID: roomID, SenderID: "human", Text: "second", Sequence: 1, CreatedAt: time.Unix(1, 0).UTC()},
		},
		profiles: map[string]agentconnector.UserProfile{"human": {UserID: "human", Username: "alice"}},
	}
	session := newSession(t, chat, newPolicy(t, []string{roomID}, false))
	output := decodeResult[MessagesOutput](t, callTool(t, session, "messages_read", map[string]any{"room_id": roomID, "limit": 25, "cursor": "older"}))
	require.Equal(t, "next", output.NextCursor)
	require.Len(t, output.Messages, 2)
	require.Equal(t, "alice", output.Messages[0].SenderUsername)
	require.Equal(t, "first", output.Messages[0].Text)
	require.Equal(t, 1, chat.userCalls)
	require.Equal(t, "older", chat.lastCursor)
	require.Equal(t, 25, chat.lastLimit)
}

func TestMessagesReadRejectsInvalidBackendPage(t *testing.T) {
	t.Parallel()
	roomID := uuid.NewString()
	chat := &fakeChat{messages: []agentconnector.Message{
		{ID: "one", RoomID: roomID, SenderID: "human", Text: "one", Sequence: 2},
		{ID: "two", RoomID: roomID, SenderID: "human", Text: "two", Sequence: 1},
	}, profiles: map[string]agentconnector.UserProfile{"human": {UserID: "human", Username: "alice"}}}
	session := newSession(t, chat, newPolicy(t, []string{roomID}, false))
	requireToolError(t, session, "messages_read", map[string]any{"room_id": roomID, "limit": 1})
	require.Zero(t, chat.userCalls)
	chat.messages = []agentconnector.Message{{ID: "wrong", RoomID: uuid.NewString(), SenderID: "human", Text: "wrong", Sequence: 1}}
	requireToolError(t, session, "messages_read", map[string]any{"room_id": roomID, "limit": 1})
	require.Zero(t, chat.userCalls)
}

func TestServerRejectsDisallowedRoomAndInvalidInputBeforeGateway(t *testing.T) {
	t.Parallel()
	allowed, hidden := uuid.NewString(), uuid.NewString()
	chat := &fakeChat{}
	session := newSession(t, chat, newPolicy(t, []string{allowed}, true))
	for _, arguments := range []map[string]any{
		{"room_id": hidden},
		{"room_id": "not-a-uuid"},
		{"room_id": allowed, "limit": 51},
	} {
		requireToolError(t, session, "messages_read", arguments)
	}
	require.Zero(t, chat.messagesCalls)
	requireToolError(t, session, "message_send", map[string]any{"room_id": hidden, "text": "hello", "idempotency_key": "one"})
	require.Zero(t, chat.sendCalls)
}

func TestMessageSendIsIdempotentAndRejectsDifferentText(t *testing.T) {
	t.Parallel()
	roomID := uuid.NewString()
	chat := &fakeChat{}
	session := newSession(t, chat, newPolicy(t, []string{roomID}, true))
	arguments := map[string]any{"room_id": roomID, "text": "answer", "idempotency_key": "answer-1"}
	first := decodeResult[SendOutput](t, callTool(t, session, "message_send", arguments))
	require.Equal(t, "message-1", first.Message.ID)
	require.Equal(t, "answer", first.Message.Text)
	require.Equal(t, "agent-id", first.Message.SenderID)
	require.NotEmpty(t, first.Message.ClientID)
	second := decodeResult[SendOutput](t, callTool(t, session, "message_send", arguments))
	require.Equal(t, first.Message, second.Message)
	require.Len(t, chat.stored, 1)
	requireToolError(t, session, "message_send", map[string]any{"room_id": roomID, "text": "different", "idempotency_key": "answer-1"})
	require.Len(t, chat.stored, 1)
}

func TestMessageSendValidatesKeyAndReadOnlyRegistration(t *testing.T) {
	t.Parallel()
	roomID := uuid.NewString()
	chat := &fakeChat{}
	session := newSession(t, chat, newPolicy(t, []string{roomID}, true))
	for _, key := range []string{"", "contains space", string([]byte{'a', 0, 'b'})} {
		requireToolError(t, session, "message_send", map[string]any{"room_id": roomID, "text": "answer", "idempotency_key": key})
	}
	require.Zero(t, chat.sendCalls)
	for _, text := range []string{"answer\r\n", "answer\x00"} {
		requireToolError(t, session, "message_send", map[string]any{"room_id": roomID, "text": text, "idempotency_key": "control"})
	}
	require.Zero(t, chat.sendCalls)
	readOnly := newSession(t, chat, newPolicy(t, []string{roomID}, false))
	requireToolError(t, readOnly, "message_send", map[string]any{"room_id": roomID, "text": "answer", "idempotency_key": "one"})
	require.Zero(t, chat.sendCalls)
}

func TestProfileLookupDoesNotHoldCacheLockDuringGatewayRequest(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	chat := &fakeChat{
		profiles: map[string]agentconnector.UserProfile{
			"one": {UserID: "one", Username: "alice"}, "two": {UserID: "two", Username: "bob"},
		},
		userStarted: started, userRelease: release,
	}
	handler := &toolHandler{client: chat, profiles: make(map[string]agentconnector.UserProfile), order: make([]string, 0, maxProfiles)}
	errors := make(chan error, 2)
	go func() { _, err := handler.profile(context.Background(), "one"); errors <- err }()
	<-started
	go func() { _, err := handler.profile(context.Background(), "two"); errors <- err }()
	concurrent := true
	select {
	case <-started:
	case <-time.After(250 * time.Millisecond):
		concurrent = false
	}
	close(release)
	for range 2 {
		require.NoError(t, <-errors)
	}
	require.True(t, concurrent, "second profile lookup did not start while the first Gateway request was blocked")
}

func TestSendClientIDIsStableAndScoped(t *testing.T) {
	t.Parallel()
	roomID := uuid.NewString()
	first := SendClientID("agent", roomID, "key")
	require.Equal(t, first, SendClientID("agent", roomID, "key"))
	require.NotEqual(t, first, SendClientID("agent", roomID, "other"))
	require.NotEqual(t, first, SendClientID("other", roomID, "key"))
	_, err := uuid.Parse(first)
	require.NoError(t, err)
}
