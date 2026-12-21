package handler

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
)

type messageResponse struct {
	AttachmentIDs []string  `json:"attachment_ids,omitempty"`
	ID            string    `json:"message_id"`
	RoomID        string    `json:"room_id"`
	SenderID      string    `json:"sender_id"`
	ClientID      string    `json:"client_message_id"`
	Text          string    `json:"text"`
	Sequence      int64     `json:"sequence"`
	CreatedAt     time.Time `json:"created_at"`
	// EncryptedEnvelope uses standard base64 at the JSON boundary.
	EncryptedEnvelope string `json:"encrypted_envelope,omitempty"`
	// Reactions and their version are omitted while a message has none.
	Reactions        []reactionJSON `json:"reactions,omitempty"`
	ReactionsVersion int64          `json:"reactions_version,omitempty"`
	// Revision, edited_at and deleted_at are omitted while unset (ADR 0016).
	Revision  int64      `json:"revision,omitempty"`
	EditedAt  *time.Time `json:"edited_at,omitempty"`
	DeletedAt *time.Time `json:"deleted_at,omitempty"`
	// A reply names its root; a root with replies carries their aggregate.
	// Each is omitted while unset (ADR 0017).
	ThreadRootID      string     `json:"thread_root_id,omitempty"`
	ReplyCount        int64      `json:"reply_count,omitempty"`
	LastReplySequence int64      `json:"last_reply_sequence,omitempty"`
	LastReplyAt       *time.Time `json:"last_reply_at,omitempty"`
}

func optionalTime(t interface {
	IsValid() bool
	AsTime() time.Time
}) *time.Time {
	if !t.IsValid() {
		return nil
	}
	value := t.AsTime()
	return &value
}

func messageJSON(message *chatv1.Message) messageResponse {
	return messageResponse{ID: message.GetId(), RoomID: message.GetRoomId(), SenderID: message.GetSenderId(), ClientID: message.GetClientMessageId(), Text: message.GetText(), Sequence: message.GetSequence(), CreatedAt: message.GetCreatedAt().AsTime(), AttachmentIDs: message.GetAttachmentIds(), EncryptedEnvelope: base64.StdEncoding.EncodeToString(message.GetEncryptedEnvelope()),
		Reactions: reactionsJSON(message.GetReactions()), ReactionsVersion: message.GetReactionsVersion(),
		Revision: message.GetRevision(), EditedAt: optionalTime(message.GetEditedAt()), DeletedAt: optionalTime(message.GetDeletedAt()),
		ThreadRootID: message.GetThreadRootId(), ReplyCount: message.GetReplyCount(), LastReplySequence: message.GetLastReplySequence(),
		LastReplyAt: optionalTime(message.GetLastReplyAt())}
}

// SendMessage returns 200 for both the initial send and an identical retry.
// With thread_root_id the message is a reply in that thread (ADR 0017).
func (h *ChatHandler) SendMessage(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	var req struct {
		AttachmentIDs []string `json:"attachment_ids"`
		ClientID      string   `json:"client_message_id"`
		Text          string   `json:"text"`
		ThreadRootID  string   `json:"thread_root_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	resp, err := h.client.SendMessage(ctx, &chatv1.SendMessageRequest{RoomId: r.PathValue("room_id"), ClientMessageId: req.ClientID, Text: req.Text, AttachmentIds: req.AttachmentIDs,
		ThreadRootId: req.ThreadRootID})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	response.JSON(w, http.StatusOK, messageJSON(resp.GetMessage()))
}

// SendEncryptedMessage accepts a bounded base64 envelope without plaintext fields.
func (h *ChatHandler) SendEncryptedMessage(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	var req struct {
		ClientID string `json:"client_message_id"`
		Envelope string `json:"envelope"`
	}
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	envelope, err := base64.StdEncoding.Strict().DecodeString(req.Envelope)
	if err != nil || len(envelope) == 0 {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid encrypted envelope")
		return
	}
	resp, err := h.client.SendEncryptedMessage(ctx, &chatv1.SendEncryptedMessageRequest{RoomId: r.PathValue("room_id"), ClientMessageId: req.ClientID, Envelope: envelope})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	response.JSON(w, http.StatusOK, messageJSON(resp.GetMessage()))
}

// Messages returns member-only newest-first history with an older-page cursor,
// or oldest-first messages after a catch-up position.
func (h *ChatHandler) Messages(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	cursor, after, limit, err := historyQuery(r.URL.RawQuery)
	if err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid history query")
		return
	}
	resp, err := h.client.ListMessages(ctx, &chatv1.ListMessagesRequest{RoomId: r.PathValue("room_id"), Cursor: cursor, After: after, Limit: limit})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	page := struct {
		Messages   []messageResponse `json:"messages"`
		NextCursor string            `json:"next_cursor"`
	}{Messages: make([]messageResponse, 0, len(resp.GetMessages())), NextCursor: resp.GetNextCursor()}
	for _, message := range resp.GetMessages() {
		page.Messages = append(page.Messages, messageJSON(message))
	}
	response.JSON(w, http.StatusOK, page)
}

// SearchMessages searches plaintext message text without putting the query in
// the URL. The backend remains the authorization and plain-room boundary.
func (h *ChatHandler) SearchMessages(w http.ResponseWriter, r *http.Request) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	var req struct {
		Query  string `json:"query"`
		Mode   string `json:"mode"`
		Cursor string `json:"cursor"`
		Limit  int32  `json:"limit"`
	}
	if err := decodeJSON(r, &req); err != nil {
		err.write(w)
		return
	}
	if err := validator.SearchQuery(req.Query); err != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid search query")
		return
	}
	var mode chatv1.SearchMatchMode
	switch req.Mode {
	case "prefix":
		mode = chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX
	case "phrase":
		mode = chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PHRASE
	default:
		response.Error(w, http.StatusBadRequest, "invalid_argument", "search mode must be prefix or phrase")
		return
	}
	if _, err := validator.HistoryCursor(req.Cursor); err != nil || req.Limit < 0 || req.Limit > 50 {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid search cursor or limit")
		return
	}
	resp, err := h.client.SearchMessages(ctx, &chatv1.SearchMessagesRequest{
		RoomId: r.PathValue("room_id"),
		Query:  req.Query,
		Mode:   mode,
		Cursor: req.Cursor,
		Limit:  req.Limit,
	})
	if err != nil {
		h.backendError(w, r, err)
		return
	}
	page := struct {
		Messages   []messageResponse `json:"messages"`
		NextCursor string            `json:"next_cursor"`
	}{Messages: make([]messageResponse, 0, len(resp.GetMessages())), NextCursor: resp.GetNextCursor()}
	for _, message := range resp.GetMessages() {
		page.Messages = append(page.Messages, messageJSON(message))
	}
	response.JSON(w, http.StatusOK, page)
}

// historyQuery accepts an older-page cursor or a catch-up position, not both.
func historyQuery(raw string) (string, string, int32, error) {
	query, limit, err := pageValues(raw, "cursor", "after")
	if err != nil {
		return "", "", 0, err
	}
	cursor, after := query.Get("cursor"), query.Get("after")
	if _, err := validator.HistoryCursor(cursor); err != nil {
		return "", "", 0, err
	}
	if _, catchUp := query["after"]; catchUp {
		if _, err := validator.CatchUpCursor(after); err != nil || query.Has("cursor") {
			return "", "", 0, fmt.Errorf("invalid catch-up position")
		}
	}
	return cursor, after, limit, nil
}

// pageQuery accepts at most one cursor and one canonical limit of 1–100;
// an absent limit is returned as zero so that the backend applies its default.
func pageQuery(raw string, validCursor func(string) error) (string, int32, error) {
	query, limit, err := pageValues(raw, "cursor")
	if err != nil {
		return "", 0, err
	}
	cursor := query.Get("cursor")
	if err := validCursor(cursor); err != nil {
		return "", 0, err
	}
	return cursor, limit, nil
}

// pageValues accepts only the named position parameters and limit, each at
// most once, and parses the limit; positions are left to the caller.
func pageValues(raw string, positions ...string) (url.Values, int32, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return nil, 0, err
	}
	for key, values := range query {
		if (key != "limit" && !slices.Contains(positions, key)) || len(values) != 1 {
			return nil, 0, fmt.Errorf("unexpected page parameter")
		}
	}
	var limit int64
	if value, exists := query["limit"]; exists {
		limit, err = strconv.ParseInt(value[0], 10, 32)
		if err != nil || limit < 1 || limit > 100 || strconv.FormatInt(limit, 10) != value[0] {
			return nil, 0, fmt.Errorf("invalid page limit")
		}
	}
	return query, int32(limit), nil
}
