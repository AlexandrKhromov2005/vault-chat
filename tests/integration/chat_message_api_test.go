package integration

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
)

func TestChatMessageAPI_ExchangeIsolationAndHistory(t *testing.T) {
	authConn, _ := startAuth(t)
	chatConn, _ := startChat(t, authConn)
	gateway := startGateway(t, authConn, 1000, chatConn)
	api := gateway.URL + "/api/v1"
	var ids []string
	var credentials []tokens
	for _, name := range []string{"sender", "recipient", "outsider"} {
		code, body := call(t, http.MethodPost, api+"/auth/register", "", fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"password1"}`, name, name))
		require.Equal(t, 201, code, body)
		ids = append(ids, body["user_id"].(string))
		credentials = append(credentials, login(t, api+"/auth", name+"@example.com"))
	}
	a, b, c := credentials[0], credentials[1], credentials[2]
	code, room := call(t, http.MethodPost, api+"/rooms/direct", a.access, `{"peer_user_id":"`+ids[1]+`"}`)
	require.Equal(t, 200, code, room)
	roomID := room["room_id"].(string)
	endpoint := api + "/rooms/" + roomID + "/messages"
	code, page := call(t, http.MethodGet, endpoint, a.access, "")
	require.Equal(t, 200, code, page)
	require.Empty(t, page["messages"])
	require.Empty(t, page["next_cursor"])
	key := uuid.NewString()
	body := `{"client_message_id":"` + key + `","text":"Привет\nмир"}`
	code, first := call(t, http.MethodPost, endpoint, a.access, body)
	require.Equal(t, 200, code, first)
	require.Equal(t, ids[0], first["sender_id"])
	code, retry := call(t, http.MethodPost, endpoint, a.access, body)
	require.Equal(t, 200, code, retry)
	require.Equal(t, first, retry)
	code, conflict := call(t, http.MethodPost, endpoint, a.access, `{"client_message_id":"`+key+`","text":"changed"}`)
	require.Equal(t, 409, code, conflict)
	code, second := call(t, http.MethodPost, endpoint, b.access, `{"client_message_id":"`+key+`","text":"reply"}`)
	require.Equal(t, 200, code, second)
	for _, token := range []string{"", a.refresh} {
		code, response := call(t, http.MethodPost, endpoint, token, body)
		require.Equal(t, 401, code, response)
		code, response = call(t, http.MethodGet, endpoint, token, "")
		require.Equal(t, 401, code, response)
	}
	code, denied := call(t, http.MethodPost, endpoint, c.access, body)
	require.Equal(t, 404, code, denied)
	code, denied = call(t, http.MethodGet, endpoint, c.access, "")
	require.Equal(t, 404, code, denied)
	code, absent := call(t, http.MethodGet, api+"/rooms/"+uuid.NewString()+"/messages", c.access, "")
	require.Equal(t, 404, code, absent)
	require.Equal(t, denied, absent)
	code, page = call(t, http.MethodGet, endpoint+"?limit=1", a.access, "")
	require.Equal(t, 200, code, page)
	require.Equal(t, second, page["messages"].([]any)[0])
	cursor := page["next_cursor"].(string)
	require.NotEmpty(t, cursor)
	// New sends cannot change which older records the issued cursor selects.
	code, newest := call(t, http.MethodPost, endpoint, a.access, `{"client_message_id":"`+uuid.NewString()+`","text":"new"}`)
	require.Equal(t, 200, code, newest)
	code, page = call(t, http.MethodGet, endpoint+"?limit=1&cursor="+cursor, b.access, "")
	require.Equal(t, 200, code, page)
	require.Equal(t, first, page["messages"].([]any)[0])
	require.Empty(t, page["next_cursor"])
	for _, invalid := range []string{`{"client_message_id":"` + uuid.NewString() + `","text":" "}`, `{"client_message_id":"bad","text":"ok"}`, `{"client_message_id":"` + uuid.NewString() + `","text":"ok","sender_id":"` + ids[1] + `"}`} {
		code, response := call(t, http.MethodPost, endpoint, a.access, invalid)
		require.Equal(t, 400, code, response)
	}
	client := chatv1.NewChatServiceClient(chatConn)
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+c.access, "x-user-id", ids[0]))
	_, err := client.SendMessage(ctx, &chatv1.SendMessageRequest{RoomId: roomID, ClientMessageId: key, Text: "spoof"})
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = client.ListMessages(ctx, &chatv1.ListMessagesRequest{RoomId: roomID})
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = client.ListMessages(context.Background(), &chatv1.ListMessagesRequest{RoomId: roomID})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	// Channels use the same membership boundary, including after invitation.
	code, channel := call(t, http.MethodPost, api+"/rooms/channels", a.access, `{"name":"general","private":false}`)
	require.Equal(t, 201, code, channel)
	channelURL := api + "/rooms/" + channel["room_id"].(string)
	code, response := call(t, http.MethodPost, channelURL+"/messages", b.access, body)
	require.Equal(t, 404, code, response)
	code, response = call(t, http.MethodPut, channelURL+"/members/"+ids[1], a.access, "")
	require.Equal(t, 204, code, response)
	code, response = call(t, http.MethodPost, channelURL+"/messages", b.access, body)
	require.Equal(t, 200, code, response)
	code, page = call(t, http.MethodGet, channelURL+"/messages", a.access, "")
	require.Equal(t, 200, code, page)
	require.Len(t, page["messages"], 1)
}

func TestChatEncryptedRoomAPI_EndToEnd(t *testing.T) {
	authConn, _ := startAuth(t)
	chatConn, _ := startChat(t, authConn)
	gateway := startGateway(t, authConn, 1000, chatConn)
	api := gateway.URL + "/api/v1"
	var ids []string
	var credentials []tokens
	for _, name := range []string{"encrypted-room-owner", "encrypted-room-peer"} {
		code, body := call(t, http.MethodPost, api+"/auth/register", "", fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"password1"}`, name, name))
		require.Equal(t, 201, code, body)
		ids = append(ids, body["user_id"].(string))
		credentials = append(credentials, login(t, api+"/auth", name+"@example.com"))
	}
	a, b := credentials[0], credentials[1]

	code, denied := call(t, http.MethodPost, api+"/rooms/encrypted/direct", "", `{"peer_user_id":"`+ids[1]+`"}`)
	require.Equal(t, http.StatusUnauthorized, code, denied)
	code, invalid := call(t, http.MethodPost, api+"/rooms/encrypted/direct", a.access, `{"peer_user_id":"`+ids[0]+`"}`)
	require.Equal(t, http.StatusBadRequest, code, invalid)
	code, invalid = call(t, http.MethodPost, api+"/rooms/encrypted/direct", a.access, `{"peer_user_id":"`+ids[1]+`","actor_id":"`+ids[1]+`"}`)
	require.Equal(t, http.StatusBadRequest, code, invalid)

	code, direct := call(t, http.MethodPost, api+"/rooms/encrypted/direct", a.access, `{"peer_user_id":"`+ids[1]+`"}`)
	require.Equal(t, http.StatusOK, code, direct)
	require.Equal(t, "e2ee_v1", direct["encryption_mode"])
	require.Equal(t, "direct", direct["kind"])
	require.ElementsMatch(t, []string{ids[0], ids[1]}, direct["participant_ids"])
	code, retry := call(t, http.MethodPost, api+"/rooms/encrypted/direct", b.access, `{"peer_user_id":"`+ids[0]+`"}`)
	require.Equal(t, http.StatusOK, code, retry)
	require.Equal(t, direct, retry)

	code, plain := call(t, http.MethodPost, api+"/rooms/direct", a.access, `{"peer_user_id":"`+ids[1]+`"}`)
	require.Equal(t, http.StatusOK, code, plain)
	require.Equal(t, "plain", plain["encryption_mode"])
	require.NotEqual(t, direct["room_id"], plain["room_id"])

	code, channel := call(t, http.MethodPost, api+"/rooms/encrypted/channels", a.access, `{"name":"secret","private":true}`)
	require.Equal(t, http.StatusCreated, code, channel)
	require.Equal(t, "e2ee_v1", channel["encryption_mode"])
	require.Equal(t, "channel", channel["kind"])
	require.Equal(t, ids[0], channel["owner_id"])
	require.Equal(t, true, channel["private"])
}

func TestChatEncryptedMessageAPI_EndToEnd(t *testing.T) {
	authConn, _ := startAuth(t)
	chatConn, _ := startChat(t, authConn)
	gateway := startGateway(t, authConn, 1000, chatConn)
	api := gateway.URL + "/api/v1"
	var ids []string
	var credentials []tokens
	for _, name := range []string{"encrypted-sender", "encrypted-recipient", "encrypted-outsider"} {
		code, body := call(t, http.MethodPost, api+"/auth/register", "", fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"password1"}`, name, name))
		require.Equal(t, 201, code, body)
		ids = append(ids, body["user_id"].(string))
		credentials = append(credentials, login(t, api+"/auth", name+"@example.com"))
	}
	a, b, c := credentials[0], credentials[1], credentials[2]
	client := chatv1.NewChatServiceClient(chatConn)
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+a.access))
	created, err := client.GetOrCreateEncryptedDirect(ctx, &chatv1.GetOrCreateEncryptedDirectRequest{PeerUserId: ids[1]})
	require.NoError(t, err)
	roomID := created.GetRoom().GetId()
	require.Equal(t, chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_E2EE_V1, created.GetRoom().GetEncryptionMode())

	endpoint := api + "/rooms/" + roomID + "/messages/encrypted"
	key := uuid.NewString()
	envelope := testEncryptedEnvelope(roomID, key)
	encoded := base64.StdEncoding.EncodeToString(envelope)
	body := `{"client_message_id":"` + key + `","envelope":"` + encoded + `"}`
	code, first := call(t, http.MethodPost, endpoint, a.access, body)
	require.Equal(t, 200, code, first)
	require.Equal(t, "Encrypted message. Update Vault Chat.", first["text"])
	require.Equal(t, encoded, first["encrypted_envelope"])
	code, retry := call(t, http.MethodPost, endpoint, a.access, body)
	require.Equal(t, 200, code, retry)
	require.Equal(t, first, retry)

	tampered := append([]byte(nil), envelope...)
	tampered[len(tampered)-1] ^= 1
	conflictBody := `{"client_message_id":"` + key + `","envelope":"` + base64.StdEncoding.EncodeToString(tampered) + `"}`
	code, conflict := call(t, http.MethodPost, endpoint, a.access, conflictBody)
	require.Equal(t, 409, code, conflict)
	code, page := call(t, http.MethodGet, api+"/rooms/"+roomID+"/messages", b.access, "")
	require.Equal(t, 200, code, page)
	require.Equal(t, []any{first}, page["messages"])

	code, mixed := call(t, http.MethodPost, api+"/rooms/"+roomID+"/messages", a.access, `{"client_message_id":"`+uuid.NewString()+`","text":"plaintext"}`)
	require.Equal(t, http.StatusConflict, code, mixed)
	require.Equal(t, "failed_precondition", mixed["error"].(map[string]any)["code"])
	code, plain := call(t, http.MethodPost, api+"/rooms/direct", a.access, `{"peer_user_id":"`+ids[1]+`"}`)
	require.Equal(t, 200, code, plain)
	plainRoomID := plain["room_id"].(string)
	plainKey := uuid.NewString()
	plainEnvelope := base64.StdEncoding.EncodeToString(testEncryptedEnvelope(plainRoomID, plainKey))
	code, mixed = call(t, http.MethodPost, api+"/rooms/"+plainRoomID+"/messages/encrypted", a.access, `{"client_message_id":"`+plainKey+`","envelope":"`+plainEnvelope+`"}`)
	require.Equal(t, http.StatusConflict, code, mixed)
	require.Equal(t, "failed_precondition", mixed["error"].(map[string]any)["code"])

	code, denied := call(t, http.MethodPost, endpoint, c.access, body)
	require.Equal(t, 404, code, denied)
	for _, token := range []string{"", a.refresh} {
		code, response := call(t, http.MethodPost, endpoint, token, body)
		require.Equal(t, 401, code, response)
	}
}

// The encrypted-message placeholder is reserved: a plain room refuses it as
// invalid text rather than failing in the database, so the sender sees 400,
// not 500, and nothing is stored or announced.
func TestChatMessageAPI_PlainRoomRefusesTheEncryptedPlaceholder(t *testing.T) {
	authConn, _ := startAuth(t)
	chatConn, _ := startChat(t, authConn)
	gateway := startGateway(t, authConn, 1000, chatConn)
	api := gateway.URL + "/api/v1"
	var ids []string
	var credentials []tokens
	for _, name := range []string{"plainsender", "plainpeer"} {
		code, body := call(t, http.MethodPost, api+"/auth/register", "", fmt.Sprintf(`{"email":"%s@example.com","username":"%s","password":"password1"}`, name, name))
		require.Equal(t, 201, code, body)
		ids = append(ids, body["user_id"].(string))
		credentials = append(credentials, login(t, api+"/auth", name+"@example.com"))
	}
	a := credentials[0]
	code, room := call(t, http.MethodPost, api+"/rooms/direct", a.access, `{"peer_user_id":"`+ids[1]+`"}`)
	require.Equal(t, 200, code, room)
	endpoint := api + "/rooms/" + room["room_id"].(string) + "/messages"
	code, response := call(t, http.MethodPost, endpoint, a.access, `{"client_message_id":"`+uuid.NewString()+`","text":"`+domain.EncryptedMessagePlaceholder+`"}`)
	require.Equal(t, http.StatusBadRequest, code, response)
	code, page := call(t, http.MethodGet, endpoint, a.access, "")
	require.Equal(t, 200, code, page)
	require.Empty(t, page["messages"])

	code, sent := call(t, http.MethodPost, endpoint, a.access, `{"client_message_id":"`+uuid.NewString()+`","text":"hello"}`)
	require.Equal(t, 200, code, sent)
	code, response = call(t, http.MethodPatch, endpoint+"/"+sent["message_id"].(string), a.access, `{"text":"`+domain.EncryptedMessagePlaceholder+`","revision":0}`)
	require.Equal(t, http.StatusBadRequest, code, response)
}
