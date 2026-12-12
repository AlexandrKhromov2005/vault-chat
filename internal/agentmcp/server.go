package agentmcp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentconnector"
	chatvalidator "github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

const (
	defaultReadLimit = 20
	maxReadLimit     = 50
	maxProfiles      = 128
)

var validIdempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ChatClient is the bounded Gateway surface exposed through MCP.
type ChatClient interface {
	ListRooms(ctx context.Context) ([]agentconnector.Room, error)
	Messages(ctx context.Context, roomID, cursor string, limit int) ([]agentconnector.Message, string, error)
	User(ctx context.Context, userID string) (agentconnector.UserProfile, error)
	SendMessage(ctx context.Context, roomID, clientID, text string) (agentconnector.Message, error)
}

// RoomsOutput contains only rooms allowed by local policy.
type RoomsOutput struct {
	Rooms []agentconnector.Room `json:"rooms"`
}

// MessageView adds a public username without exposing account credentials.
type MessageView struct {
	ID             string    `json:"message_id"`
	RoomID         string    `json:"room_id"`
	SenderID       string    `json:"sender_id"`
	SenderUsername string    `json:"sender_username"`
	ClientID       string    `json:"client_message_id"`
	Text           string    `json:"text"`
	Sequence       int64     `json:"sequence"`
	CreatedAt      time.Time `json:"created_at"`
}

// MessagesOutput is one newest-first history page.
type MessagesOutput struct {
	Messages   []MessageView `json:"messages"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

// SendOutput proves which message Chat actually stored.
type SendOutput struct {
	Message agentconnector.Message `json:"message"`
}

type toolHandler struct {
	client   ChatClient
	policy   Policy
	agentID  string
	mu       sync.Mutex
	profiles map[string]agentconnector.UserProfile
	order    []string
}

// NewServer constructs the stdio-independent MCP server and its tool contract.
func NewServer(client ChatClient, policy Policy, agentID string) *mcp.Server {
	handler := &toolHandler{client: client, policy: policy, agentID: agentID,
		profiles: make(map[string]agentconnector.UserProfile), order: make([]string, 0, maxProfiles)}
	server := mcp.NewServer(&mcp.Implementation{Name: "vault-chat", Version: "0.1.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name: "rooms_list", Description: "List only the Vault Chat rooms allowed by the local operator policy",
	}, handler.roomsList)
	mcp.AddTool(server, &mcp.Tool{
		Name: "messages_read", Description: "Read up to 50 messages newest-first from an allowed room, including sender usernames",
	}, handler.messagesRead)
	if policy.SendAllowed() {
		mcp.AddTool(server, &mcp.Tool{
			Name: "message_send", Description: "Send one text message to an allowed room; reuse idempotency_key only for the same text",
		}, handler.messageSend)
	}
	return server
}

func (h *toolHandler) roomsList(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, RoomsOutput, error) {
	rooms, err := h.client.ListRooms(ctx)
	if err != nil {
		return nil, RoomsOutput{}, fmt.Errorf("list rooms: %w", err)
	}
	output := RoomsOutput{Rooms: make([]agentconnector.Room, 0, len(rooms))}
	for _, room := range rooms {
		if h.policy.Allows(room.ID) {
			output.Rooms = append(output.Rooms, room)
		}
	}
	return nil, output, nil
}

type messagesInput struct {
	RoomID string `json:"room_id" jsonschema:"UUID of an allowed room; equivalent representations are canonicalized"`
	Limit  int    `json:"limit,omitempty" jsonschema:"number of messages from 1 to 50; defaults to 20"`
	Cursor string `json:"cursor,omitempty" jsonschema:"previous next_cursor for an older page"`
}

func (h *toolHandler) messagesRead(ctx context.Context, _ *mcp.CallToolRequest, input messagesInput) (*mcp.CallToolResult, MessagesOutput, error) {
	roomID, allowed := h.policy.canonicalRoom(input.RoomID)
	if !allowed {
		return nil, MessagesOutput{}, errors.New("room is not allowed by local policy")
	}
	if input.Limit == 0 {
		input.Limit = defaultReadLimit
	}
	if input.Limit < 1 || input.Limit > maxReadLimit {
		return nil, MessagesOutput{}, errors.New("limit must be between 1 and 50")
	}
	if len(input.Cursor) > 256 || strings.IndexFunc(input.Cursor, unicode.IsControl) >= 0 {
		return nil, MessagesOutput{}, errors.New("cursor is invalid")
	}
	messages, next, err := h.client.Messages(ctx, roomID, input.Cursor, input.Limit)
	if err != nil {
		return nil, MessagesOutput{}, fmt.Errorf("read messages: %w", err)
	}
	if len(messages) > input.Limit {
		return nil, MessagesOutput{}, errors.New("gateway returned more messages than requested")
	}
	output := MessagesOutput{Messages: make([]MessageView, 0, len(messages)), NextCursor: next}
	for _, message := range messages {
		if message.RoomID != roomID {
			return nil, MessagesOutput{}, errors.New("gateway returned a message from another room")
		}
		profile, err := h.profile(ctx, message.SenderID)
		if err != nil {
			return nil, MessagesOutput{}, fmt.Errorf("resolve sender profile: %w", err)
		}
		output.Messages = append(output.Messages, MessageView{
			ID: message.ID, RoomID: message.RoomID, SenderID: message.SenderID, SenderUsername: profile.Username,
			ClientID: message.ClientID, Text: message.Text, Sequence: message.Sequence, CreatedAt: message.CreatedAt,
		})
	}
	return nil, output, nil
}

type sendInput struct {
	RoomID         string `json:"room_id" jsonschema:"UUID of an allowed room; equivalent representations are canonicalized"`
	Text           string `json:"text" jsonschema:"message text from 1 to 4096 Unicode code points"`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"1-128 ASCII letters digits dots underscores colons or dashes"`
}

func (h *toolHandler) messageSend(ctx context.Context, _ *mcp.CallToolRequest, input sendInput) (*mcp.CallToolResult, SendOutput, error) {
	roomID, allowed := h.policy.canonicalRoom(input.RoomID)
	if !h.policy.SendAllowed() || !allowed {
		return nil, SendOutput{}, errors.New("sending to this room is not allowed by local policy")
	}
	if err := chatvalidator.MessageText(input.Text); err != nil {
		return nil, SendOutput{}, errors.New("text must contain 1–4096 Unicode code points and only newline/tab controls")
	}
	if !validIdempotencyKey.MatchString(input.IdempotencyKey) {
		return nil, SendOutput{}, errors.New("idempotency_key has an invalid format")
	}
	clientID := SendClientID(h.agentID, roomID, input.IdempotencyKey)
	message, err := h.client.SendMessage(ctx, roomID, clientID, input.Text)
	if err != nil {
		return nil, SendOutput{}, fmt.Errorf("send message: %w", err)
	}
	return nil, SendOutput{Message: message}, nil
}

// SendClientID deterministically scopes an interactive retry to agent, room and key.
func SendClientID(agentID, roomID, key string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("vault-agent-mcp-send-v1\x00"+agentID+"\x00"+roomID+"\x00"+key)).String()
}

func (h *toolHandler) profile(ctx context.Context, userID string) (agentconnector.UserProfile, error) {
	h.mu.Lock()
	profile, ok := h.profiles[userID]
	h.mu.Unlock()
	if ok {
		return profile, nil
	}
	profile, err := h.client.User(ctx, userID)
	if err != nil {
		return agentconnector.UserProfile{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cached, ok := h.profiles[userID]; ok {
		return cached, nil
	}
	if len(h.order) == maxProfiles {
		delete(h.profiles, h.order[0])
		copy(h.order, h.order[1:])
		h.order = h.order[:maxProfiles-1]
	}
	h.profiles[userID] = profile
	h.order = append(h.order, userID)
	return profile, nil
}
