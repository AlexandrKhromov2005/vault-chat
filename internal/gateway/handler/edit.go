package handler

import (
	"net/http"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

// EditMessage replaces the text of the caller's message from the revision the
// client saw (ADR 0016) and answers 200 with the message as history shows it.
// Text equal to the current text is a repeat: 200 and no change. Another
// revision is 409 conflict; the client reads the message and decides again.
func (h *ChatHandler) EditMessage(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	// Both fields are required: a missing revision must not mean "from 0".
	var req struct {
		Text     *string `json:"text"`
		Revision *int64  `json:"revision"`
	}
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	if req.Text == nil || req.Revision == nil || *req.Revision < 0 {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "text and a non-negative revision are required")
		return
	}
	resp, err := h.client.EditMessage(ctx, &chatv1.EditMessageRequest{RoomId: r.PathValue("room_id"), MessageId: r.PathValue("message_id"),
		Text: *req.Text, Revision: *req.Revision})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	response.JSON(w, http.StatusOK, messageJSON(resp.GetMessage()))
}

// DeleteMessage leaves a tombstone of a message (ADR 0016): the sender may
// delete it, and in a channel its owner too. A repeat answers the tombstone.
func (h *ChatHandler) DeleteMessage(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	resp, err := h.client.DeleteMessage(ctx, &chatv1.DeleteMessageRequest{RoomId: r.PathValue("room_id"), MessageId: r.PathValue("message_id")})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	response.JSON(w, http.StatusOK, messageJSON(resp.GetMessage()))
}
