package agentmcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
)

var acceptanceRoomID = uuid.NewString()

type mcpBackend struct {
	mu       sync.Mutex
	messages []agentconnector.Message
}

func (b *mcpBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	const roomPrefix = "/api/v1/rooms/"
	if strings.HasPrefix(r.URL.Path, roomPrefix) && strings.HasSuffix(r.URL.Path, "/messages") {
		rawID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, roomPrefix), "/messages")
		if roomID, err := uuid.Parse(rawID); err == nil {
			r.URL.Path = roomPrefix + roomID.String() + "/messages"
		}
	}
	switch r.URL.Path {
	case "/api/v1/auth/login":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"user_id": "agent-id", "access_token": "access", "refresh_token": "refresh",
			"access_expires_at": time.Now().Add(time.Hour), "refresh_expires_at": time.Now().Add(time.Hour),
		})
	case "/api/v1/auth/me":
		_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
	case "/api/v1/rooms":
		_ = json.NewEncoder(w).Encode(map[string]any{"rooms": []agentconnector.Room{{ID: acceptanceRoomID, Kind: "channel", Name: "backend"}}})
	case "/api/v1/rooms/" + acceptanceRoomID + "/messages":
		if r.Method == http.MethodGet {
			b.mu.Lock()
			messages := append([]agentconnector.Message(nil), b.messages...)
			b.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": messages})
			return
		}
		if r.Method == http.MethodPost {
			b.servePost(w, r)
			return
		}
		http.NotFound(w, r)
	case "/api/v1/users/human":
		_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "human", "username": "alice"})
	case "/api/v1/users/agent-id":
		_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
	default:
		http.NotFound(w, r)
	}
}

func (b *mcpBackend) servePost(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, message := range b.messages {
		if message.ClientID == body["client_message_id"] {
			_ = json.NewEncoder(w).Encode(message)
			return
		}
	}
	message := agentconnector.Message{ID: "stored-1", RoomID: acceptanceRoomID, SenderID: "agent-id",
		ClientID: body["client_message_id"], Text: body["text"], Sequence: int64(len(b.messages) + 2), CreatedAt: time.Now().UTC()}
	b.messages = append(b.messages, message)
	_ = json.NewEncoder(w).Encode(message)
}

func TestMCPHelperProcess(_ *testing.T) {
	if os.Getenv("VAULT_AGENT_MCP_TEST_HELPER") != "1" {
		return
	}
	client, err := agentconnector.NewClient(os.Getenv("VAULT_AGENT_MCP_TEST_GATEWAY"), "agent@example.invalid", "synthetic-password", nil)
	if err != nil {
		os.Exit(2)
	}
	if err := client.Login(context.Background()); err != nil {
		os.Exit(3)
	}
	policy, err := LoadPolicy(func(key string) string {
		if key == "VAULT_AGENT_ALLOWED_ROOM_IDS" {
			return "*"
		}
		if key == "VAULT_AGENT_MCP_ALLOW_SEND" {
			return "true"
		}
		return ""
	})
	if err != nil {
		os.Exit(4)
	}
	server := NewServer(client, policy, client.UserID())
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		os.Exit(5)
	}
	os.Exit(0)
}

func TestMCPCanonicalizesRoomBeforeSendRetryAndRead(t *testing.T) {
	backend := &mcpBackend{}
	httpServer := httptest.NewServer(backend)
	defer httpServer.Close()
	client, err := agentconnector.NewClient(httpServer.URL, "agent@example.invalid", "synthetic-password", httpServer.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	session := newSession(t, client, newPolicy(t, []string{acceptanceRoomID}, true))
	uppercaseRoomID := strings.ToUpper(acceptanceRoomID)
	arguments := map[string]any{"room_id": uppercaseRoomID, "text": "canonical answer", "idempotency_key": "canonical-1"}
	first := decodeResult[SendOutput](t, callTool(t, session, "message_send", arguments))
	require.Equal(t, acceptanceRoomID, first.Message.RoomID)
	arguments["room_id"] = "urn:uuid:" + acceptanceRoomID
	second := decodeResult[SendOutput](t, callTool(t, session, "message_send", arguments))
	require.Equal(t, first.Message, second.Message)
	messages := decodeResult[MessagesOutput](t, callTool(t, session, "messages_read", map[string]any{"room_id": uppercaseRoomID}))
	require.Len(t, messages.Messages, 1)
	require.Equal(t, first.Message.ID, messages.Messages[0].ID)
	backend.mu.Lock()
	require.Len(t, backend.messages, 1)
	backend.mu.Unlock()
}

func TestMCPCommandTransportEndToEnd(t *testing.T) {
	backend := &mcpBackend{messages: []agentconnector.Message{{
		ID: "source", RoomID: acceptanceRoomID, SenderID: "human", Text: "question", Sequence: 1, CreatedAt: time.Now().UTC(),
	}}}
	httpServer := httptest.NewServer(backend)
	defer httpServer.Close()
	command := exec.Command(os.Args[0], "-test.run=^TestMCPHelperProcess$")
	command.Env = append(os.Environ(), "VAULT_AGENT_MCP_TEST_HELPER=1", "VAULT_AGENT_MCP_TEST_GATEWAY="+httpServer.URL)
	client := mcp.NewClient(&mcp.Implementation{Name: "acceptance-client", Version: "v1.0.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	require.NoError(t, err)
	defer func() { _ = session.Close() }()
	tools, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	require.NoError(t, err)
	require.Len(t, tools.Tools, 3)
	rooms := decodeResult[RoomsOutput](t, callTool(t, session, "rooms_list", map[string]any{}))
	require.Equal(t, acceptanceRoomID, rooms.Rooms[0].ID)
	messages := decodeResult[MessagesOutput](t, callTool(t, session, "messages_read", map[string]any{"room_id": acceptanceRoomID}))
	require.Equal(t, "alice", messages.Messages[0].SenderUsername)
	sent := decodeResult[SendOutput](t, callTool(t, session, "message_send", map[string]any{
		"room_id": acceptanceRoomID, "text": "answer from MCP", "idempotency_key": "acceptance-answer-1",
	}))
	require.Equal(t, "stored-1", sent.Message.ID)
	require.Equal(t, "agent-id", sent.Message.SenderID)
	backend.mu.Lock()
	require.Len(t, backend.messages, 2)
	require.Equal(t, "answer from MCP", backend.messages[1].Text)
	backend.mu.Unlock()
}
