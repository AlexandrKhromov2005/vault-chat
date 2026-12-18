package handler

import (
	"net/http"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

// EditMessage replaces the text of the caller's message (ADR 0016).
func (h *ChatHandler) EditMessage(w http.ResponseWriter, _ *http.Request) {
	response.Error(w, http.StatusNotImplemented, "unimplemented", "message edits not implemented")
}

// DeleteMessage leaves a tombstone of a message (ADR 0016).
func (h *ChatHandler) DeleteMessage(w http.ResponseWriter, _ *http.Request) {
	response.Error(w, http.StatusNotImplemented, "unimplemented", "message deletion not implemented")
}
