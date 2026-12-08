package agentconnector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClientSendMessageReturnsStoredMessageAndRejectsConflict(t *testing.T) {
	t.Parallel()
	stored := make(map[string]Message)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			writeTestJSON(w, http.StatusOK, testTokens("access", "refresh"))
		case "/api/v1/auth/me":
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/rooms/room-1/messages":
			var body map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			if previous, exists := stored[body["client_message_id"]]; exists {
				if previous.Text != body["text"] {
					writeTestJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "already_exists"}})
					return
				}
				writeTestJSON(w, http.StatusOK, previous)
				return
			}
			message := Message{ID: "message-1", RoomID: "room-1", SenderID: "agent-id",
				ClientID: body["client_message_id"], Text: body["text"], Sequence: 1}
			stored[body["client_message_id"]] = message
			writeTestJSON(w, http.StatusOK, message)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	message, err := client.SendMessage(context.Background(), "room-1", "client-1", "answer")
	require.NoError(t, err)
	require.Equal(t, "message-1", message.ID)
	require.Equal(t, "client-1", message.ClientID)
	retry, err := client.SendMessage(context.Background(), "room-1", "client-1", "answer")
	require.NoError(t, err)
	require.Equal(t, message, retry)
	_, err = client.SendMessage(context.Background(), "room-1", "client-1", "different")
	require.Error(t, err)
	require.Len(t, stored, 1)
}

func TestClientMessagesAndUserProfile(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			writeTestJSON(w, http.StatusOK, testTokens("access", "refresh"))
		case "/api/v1/auth/me":
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/rooms/room-1/messages":
			require.Equal(t, "older", r.URL.Query().Get("cursor"))
			require.Equal(t, "25", r.URL.Query().Get("limit"))
			writeTestJSON(w, http.StatusOK, map[string]any{
				"messages": []Message{{ID: "message-1", RoomID: "room-1", SenderID: "human", Text: "hello", Sequence: 4}}, "next_cursor": "next",
			})
		case "/api/v1/users/human":
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "human", "username": "alice"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	messages, next, err := client.Messages(context.Background(), "room-1", "older", 25)
	require.NoError(t, err)
	require.Equal(t, "next", next)
	require.Len(t, messages, 1)
	profile, err := client.User(context.Background(), "human")
	require.NoError(t, err)
	require.Equal(t, UserProfile{UserID: "human", Username: "alice"}, profile)
}

func TestClientMessagesCapsFullPageToResponseBudget(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		require.NoError(t, err)
		messages := make([]Message, limit)
		for i := range messages {
			messages[i] = Message{
				ID: "message-id", RoomID: "room-1", SenderID: "human", ClientID: "client-id",
				Text: strings.Repeat("<", 4096), Sequence: int64(i + 1), CreatedAt: time.Unix(1, 0).UTC(),
			}
		}
		writeTestJSON(w, http.StatusOK, map[string]any{"messages": messages, "next_cursor": strconv.Itoa(limit)})
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	messages, next, err := client.Messages(context.Background(), "room-1", "", 50)
	require.NoError(t, err)
	require.Len(t, messages, 25)
	require.Equal(t, "25", next)
}

func TestClientSendMessageRejectsWrongSender(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			writeTestJSON(w, http.StatusOK, testTokens("access", "refresh"))
		case "/api/v1/auth/me":
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/rooms/room-1/messages":
			writeTestJSON(w, http.StatusOK, Message{ID: "message-1", RoomID: "room-1", SenderID: "human",
				ClientID: "client-1", Text: "answer", Sequence: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	_, err = client.SendMessage(context.Background(), "room-1", "client-1", "answer")
	require.Error(t, err)
}

func TestClientAllowsConcurrentRequests(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			writeTestJSON(w, http.StatusOK, testTokens("access", "refresh"))
		case "/api/v1/auth/me":
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/users/one", "/api/v1/users/two":
			started <- struct{}{}
			<-release
			userID := r.URL.Path[len("/api/v1/users/"):]
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": userID, "username": userID + "-name"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for _, userID := range []string{"one", "two"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := client.User(context.Background(), userID)
			errors <- err
		}()
		if userID == "one" {
			<-started
		}
	}
	concurrent := true
	select {
	case <-started:
	case <-time.After(250 * time.Millisecond):
		concurrent = false
	}
	close(release)
	wg.Wait()
	for range 2 {
		require.NoError(t, <-errors)
	}
	require.True(t, concurrent, "second HTTP request did not start while the first request was blocked")
}

func TestClientDoesNotForwardCredentialsOnRedirect(t *testing.T) {
	t.Parallel()
	var redirected bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		writeTestJSON(w, http.StatusOK, testTokens("access", "refresh"))
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	err = client.Login(context.Background())
	require.Error(t, err)
	require.False(t, redirected)
}
