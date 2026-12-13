package handler_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/handler/mocks"
)

func TestRoomREST_MapsEncryptionMode(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode chatv1.RoomEncryptionMode
		want string
	}{
		{name: "legacy server", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_UNSPECIFIED, want: "plain"},
		{name: "plain", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_PLAIN, want: "plain"},
		{name: "E2EE", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_E2EE_V1, want: "e2ee_v1"},
		{name: "future mode", mode: chatv1.RoomEncryptionMode(99), want: "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := mocks.NewMockChatClient(t)
			h := handler.NewChatHandler(client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
			room := &chatv1.Room{Id: "room", Kind: chatv1.RoomKind_ROOM_KIND_CHANNEL, EncryptionMode: tt.mode}
			client.EXPECT().GetRoom(mock.Anything, &chatv1.GetRoomRequest{RoomId: "room"}).
				Return(&chatv1.GetRoomResponse{Room: room}, nil).Once()
			rec := httptest.NewRecorder()
			req := chatRequest(http.MethodGet, "")
			req.SetPathValue("room_id", "room")
			h.Room(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			var got map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
			require.Equal(t, tt.want, got["encryption_mode"])
		})
	}
}
