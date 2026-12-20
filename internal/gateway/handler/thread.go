package handler

import (
	"net/http"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

// ThreadReplies returns the root of a thread and one page of its replies
// (ADR 0017). The query is that of history: an older-page cursor or a
// catch-up position, not both, and a limit; Chat checks membership, the root
// and the room mode.
func (h *ChatHandler) ThreadReplies(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	cursor, after, limit, err := historyQuery(r.URL.RawQuery)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid thread query")
		return
	}
	resp, err := h.client.ListThreadReplies(ctx, &chatv1.ListThreadRepliesRequest{RoomId: r.PathValue("room_id"), ThreadRootId: r.PathValue("message_id"),
		Cursor: cursor, After: after, Limit: limit})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	page := struct {
		Root       messageResponse   `json:"root"`
		Messages   []messageResponse `json:"messages"`
		NextCursor string            `json:"next_cursor"`
	}{Root: messageJSON(resp.GetRoot()), Messages: make([]messageResponse, 0, len(resp.GetMessages())), NextCursor: resp.GetNextCursor()}
	for _, message := range resp.GetMessages() {
		page.Messages = append(page.Messages, messageJSON(message))
	}
	response.JSON(w, http.StatusOK, page)
}
