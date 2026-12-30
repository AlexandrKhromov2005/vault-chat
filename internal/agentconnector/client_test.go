package agentconnector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type testAuthState struct {
	mu           sync.Mutex
	refreshCalls int
	posts        int
	stored       map[string]string
}

func TestClientRefreshesOnceAndDeduplicatesResponse(t *testing.T) {
	t.Parallel()
	state := &testAuthState{stored: make(map[string]string)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/auth/login":
			writeTestJSON(w, http.StatusOK, map[string]any{
				"user_id": "agent-id", "access_token": "access-1", "refresh_token": "refresh-1",
				"access_expires_at": time.Now().Add(time.Hour), "refresh_expires_at": time.Now().Add(time.Hour),
			})
		case "/api/v1/auth/me":
			authorization := r.Header.Get("Authorization")
			if authorization != "Bearer access-1" && authorization != "Bearer access-2" {
				writeTestJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "unauthenticated"}})
				return
			}
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/auth/refresh":
			state.refreshCalls++
			var body map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Equal(t, "refresh-1", body["refresh_token"])
			writeTestJSON(w, http.StatusOK, map[string]any{
				"user_id": "agent-id", "access_token": "access-2", "refresh_token": "refresh-2",
				"access_expires_at": time.Now().Add(time.Hour), "refresh_expires_at": time.Now().Add(time.Hour),
			})
		case "/api/v1/rooms/room-1/messages":
			if r.Header.Get("Authorization") != "Bearer access-2" {
				writeTestJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "unauthenticated"}})
				return
			}
			state.posts++
			var body map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			if _, exists := state.stored[body["client_message_id"]]; exists {
				writeTestJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "already_exists"}})
				return
			}
			state.stored[body["client_message_id"]] = body["text"]
			writeTestJSON(w, http.StatusOK, map[string]any{"message_id": "response-1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	require.Equal(t, "agent-id", client.UserID())
	require.Equal(t, "kimi-alex", client.Username())
	clientID := ResponseClientID("agent-id", "source-1")
	const concurrent = 6
	var wg sync.WaitGroup
	for range concurrent {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, client.PostMessage(context.Background(), "room-1", clientID, "answer"))
			require.NoError(t, client.PostMessage(context.Background(), "room-1", clientID, "answer"))
		}()
	}
	wg.Wait()
	require.Equal(t, 1, state.refreshCalls)
	require.Equal(t, 1, len(state.stored))
}

func TestClientListsRoomsAndCatchUp(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/login" && r.URL.Path != "/api/v1/auth/refresh" &&
			r.Header.Get("Authorization") != "Bearer access-1" {
			writeTestJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "unauthenticated"}})
			return
		}
		switch r.URL.Path {
		case "/api/v1/auth/login":
			writeTestJSON(w, http.StatusOK, testTokens("access-1", "refresh-1"))
		case "/api/v1/auth/me":
			writeTestJSON(w, http.StatusOK, map[string]any{"user_id": "agent-id", "username": "kimi-alex"})
		case "/api/v1/rooms":
			if r.URL.Query().Get("cursor") == "next-rooms" {
				writeTestJSON(w, http.StatusOK, map[string]any{"rooms": []any{map[string]any{"room_id": "room-2"}}})
				return
			}
			writeTestJSON(w, http.StatusOK, map[string]any{"rooms": []any{map[string]any{"room_id": "room-1"}}, "next_cursor": "next-rooms"})
		case "/api/v1/rooms/room-1/messages":
			require.Equal(t, "7", r.URL.Query().Get("after"))
			writeTestJSON(w, http.StatusOK, map[string]any{"messages": []any{map[string]any{
				"message_id": "message-8", "room_id": "room-1", "sender_id": "human", "text": "hello", "sequence": 8,
			}}, "next_cursor": "8"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.Login(context.Background()))
	rooms, err := client.ListRooms(context.Background())
	require.NoError(t, err)
	require.Equal(t, []Room{{ID: "room-1"}, {ID: "room-2"}}, rooms)
	messages, next, err := client.MessagesAfter(context.Background(), "room-1", "7")
	require.NoError(t, err)
	require.Equal(t, "8", next)
	require.Equal(t, []Message{{ID: "message-8", RoomID: "room-1", SenderID: "human", Text: "hello", Sequence: 8}}, messages)
}

func TestClientAcceptsFullMaximumSizedCatchUpPage(t *testing.T) {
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
	messages, next, err := client.MessagesAfter(context.Background(), "room-1", "0")
	require.NoError(t, err)
	require.Len(t, messages, 25)
	require.Equal(t, "25", next)
}

func TestClientRejectsPlaintextRemoteGateway(t *testing.T) {
	t.Parallel()
	_, err := NewClient("http://example.com", "agent@example.invalid", "synthetic-password", nil)
	require.Error(t, err)
}

func TestClientErrorDoesNotIncludeCredentialsOrMessage(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, http.StatusInternalServerError, map[string]any{
			"error": map[string]string{"code": "internal", "message": "synthetic-password @kimi-alex secret"},
		})
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
	require.NoError(t, err)
	err = client.Login(context.Background())
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-password")
	require.NotContains(t, err.Error(), "secret")
}

func TestClientErrorCodeDoesNotReflectUpstreamContent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, payload, expected string
	}{
		{"known", `{"error":{"code":"already_exists","message":"synthetic-password"}}`, "already_exists"},
		{"reflected-secret", `{"error":{"code":"synthetic-password"}}`, "unknown"},
		{"control-characters", `{"error":{"code":"internal\nsynthetic-password"}}`, "unknown"},
		{"invalid-type", `{"error":{"code":"already_exists"},"error":{"code":1}}`, "unknown"},
		{"malformed", `{"error":{"code":"already_exists"}} trailing`, "unknown"},
		{"oversized-code", `{"error":{"code":"` + strings.Repeat("a", 4096) + `"}}`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(tc.payload))
			}))
			defer server.Close()
			client, err := NewClient(server.URL, "agent@example.invalid", "synthetic-password", server.Client())
			require.NoError(t, err)
			err = client.Login(context.Background())
			var apiErr *APIError
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, tc.expected, apiErr.Code)
			require.Equal(t, "login: gateway returned status 409 ("+tc.expected+")", err.Error())
		})
	}
	require.Equal(t, "gateway returned status 500 (unknown)", (&APIError{Status: 500, Code: "synthetic-password"}).Error())
}

func writeTestJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func testTokens(access, refresh string) map[string]any {
	return map[string]any{
		"user_id": "agent-id", "access_token": access, "refresh_token": refresh,
		"access_expires_at": time.Now().Add(time.Hour), "refresh_expires_at": time.Now().Add(time.Hour),
	}
}

func FuzzNewClient(f *testing.F) {
	for _, seed := range []string{"http://127.0.0.1:8080", "https://chat.example.com", "http://example.com", "://"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rawURL string) {
		if len(rawURL) > 2048 {
			t.Skip()
		}
		client, err := NewClient(rawURL, fmt.Sprintf("%s@example.invalid", t.Name()), "synthetic", nil)
		if err == nil && client == nil {
			t.Fatal("nil client without error")
		}
	})
}
