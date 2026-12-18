package handler

import (
	"net/http"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

// reactionJSON is one reaction count read by the caller; me is the caller's own.
type reactionJSON struct {
	Reaction string `json:"reaction"`
	Count    int64  `json:"count"`
	Me       bool   `json:"me"`
}

// sharedReactionJSON is one reaction count of an event shared by all
// recipients, so it has no me.
type sharedReactionJSON struct {
	Reaction string `json:"reaction"`
	Count    int64  `json:"count"`
}

type reactionsResponse struct {
	MessageID        string         `json:"message_id"`
	Reactions        []reactionJSON `json:"reactions"`
	ReactionsVersion int64          `json:"reactions_version"`
}

func reactionsJSON(counts []*chatv1.ReactionCount) []reactionJSON {
	if len(counts) == 0 {
		return nil
	}
	out := make([]reactionJSON, len(counts))
	for i, count := range counts {
		out[i] = reactionJSON{Reaction: count.GetReaction(), Count: count.GetCount(), Me: count.GetMe()}
	}
	return out
}

// PutReaction puts the caller's reaction on a message (ADR 0015). It is
// idempotent and answers 200 with the message's aggregate.
func (h *ChatHandler) PutReaction(w http.ResponseWriter, r *http.Request) {
	h.setReaction(w, r, true)
}

// DeleteReaction removes the caller's reaction from a message (ADR 0015). It
// is idempotent and answers 200 with the message's aggregate.
func (h *ChatHandler) DeleteReaction(w http.ResponseWriter, r *http.Request) {
	h.setReaction(w, r, false)
}

func (h *ChatHandler) setReaction(w http.ResponseWriter, r *http.Request, reacted bool) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	resp, err := h.client.SetReaction(ctx, &chatv1.SetReactionRequest{RoomId: r.PathValue("room_id"), MessageId: r.PathValue("message_id"),
		Reaction: r.PathValue("reaction"), Reacted: reacted})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	reactions := reactionsJSON(resp.GetReactions())
	if reactions == nil {
		reactions = []reactionJSON{}
	}
	response.JSON(w, http.StatusOK, reactionsResponse{MessageID: resp.GetMessageId(), Reactions: reactions, ReactionsVersion: resp.GetReactionsVersion()})
}
