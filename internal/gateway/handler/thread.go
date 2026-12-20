package handler

import (
	"net/http"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

// ThreadReplies returns the root and one page of a thread (ADR 0017).
func (h *ChatHandler) ThreadReplies(w http.ResponseWriter, _ *http.Request) {
	response.Error(w, http.StatusNotImplemented, "unimplemented", "message threads not implemented")
}
