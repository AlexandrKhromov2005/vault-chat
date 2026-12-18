package handler

import (
	"net/http"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

// PutReaction puts the caller's reaction on a message (ADR 0015).
func (h *ChatHandler) PutReaction(w http.ResponseWriter, _ *http.Request) {
	response.Error(w, http.StatusNotImplemented, "unimplemented", "reactions are not implemented")
}

// DeleteReaction removes the caller's reaction from a message (ADR 0015).
func (h *ChatHandler) DeleteReaction(w http.ResponseWriter, _ *http.Request) {
	response.Error(w, http.StatusNotImplemented, "unimplemented", "reactions are not implemented")
}
