//go:build compose

package compose

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const encryptedPlaceholder = "Encrypted message. Update Vault Chat."

func getJSON(t *testing.T, url, token string) (int, map[string]any) {
	t.Helper()
	code, data := fileRequest(t, http.MethodGet, url, token)
	var body map[string]any
	if len(data) > 0 {
		require.NoError(t, json.Unmarshal(data, &body), string(data))
	}
	return code, body
}

func errorCode(t *testing.T, body map[string]any) string {
	t.Helper()
	detail, ok := body["error"].(map[string]any)
	require.True(t, ok, "expected an error body, got %v", body)
	code, _ := detail["code"].(string)
	return code
}

func e2eeEnvelope(roomID, clientID string) []byte {
	data := []byte{1}
	room := uuid.MustParse(roomID)
	data = append(data, room[:]...)
	group := make([]byte, 16)
	group[15] = 1
	data = append(data, group...)
	data = binary.BigEndian.AppendUint64(data, 1)
	sender := uuid.MustParse("21222324-2526-4728-892a-2b2c2d2e2f30")
	data = append(data, sender[:]...)
	client := uuid.MustParse(clientID)
	data = append(data, client[:]...)
	data = append(data, 1)
	data = binary.BigEndian.AppendUint32(data, 4)
	return append(data, 1, 2, 3, 4)
}

// seedLegacyE2EEFile inserts an already-published Media row in an E2EE room to
// exercise the fail-closed metadata/content/preview path for pre-guard rows.
func seedLegacyE2EEFile(t *testing.T, roomID, ownerID string) string {
	t.Helper()
	dsn := os.Getenv("VAULT_CHAT_COMPOSE_MEDIA_DATABASE_URL")
	require.NotEmpty(t, dsn, "set VAULT_CHAT_COMPOSE_MEDIA_DATABASE_URL to seed the Media acceptance fixture")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	id := uuid.NewString()
	_, err = pool.Exec(ctx, `INSERT INTO files (id, room_id, owner_id, name, content_type, size, created_at, ready)
 VALUES ($1::uuid, $2::uuid, $3::uuid, 'legacy.png', 'image/png', 4, now(), true)`, id, roomID, ownerID)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = pool.Exec(cleanupCtx, `DELETE FROM files WHERE id=$1::uuid`, id)
	})
	return id
}

// TestCompose_E2EECompatibility exercises the real Gateway/Chat/Media/Calls
// stack for the #202 compatibility boundary: a separate immutable E2EE direct
// does not copy plain history, rejects legacy plaintext RPCs, search, Media and
// Calls, while plain rooms keep working. The Calls guard is finalized
// separately; this test records the expected failed_precondition contract.
func TestCompose_E2EECompatibility(t *testing.T) {
	base := gatewayURL(t)
	waitReady(t, base)
	api := base + "/api/v1"
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	ownerID, owner := signUp(t, api, "e2ee_a_"+suffix)
	peerID, peer := signUp(t, api, "e2ee_b_"+suffix)

	// Existing plain direct with a message carrying a real attachment reference.
	code, plain := post(t, api+"/rooms/direct", owner, `{"peer_user_id":"`+peerID+`"}`)
	require.Equal(t, http.StatusOK, code, plain)
	require.Equal(t, "plain", plain["encryption_mode"])
	require.Equal(t, "direct", plain["kind"])
	require.ElementsMatch(t, []string{ownerID, peerID}, plain["participant_ids"])
	plainID := plain["room_id"].(string)
	code, plainRetry := post(t, api+"/rooms/direct", peer, `{"peer_user_id":"`+ownerID+`"}`)
	require.Equal(t, http.StatusOK, code, plainRetry)
	require.Equal(t, plain, plainRetry)

	code, file := uploadFile(t, api+"/rooms/"+plainID+"/files", owner, "legacy.txt", []byte("legacy attachment content"))
	require.Equal(t, http.StatusCreated, code, file)
	attachmentID := file["file_id"].(string)
	plainKey := uuid.NewString()
	code, plainMessage := post(t, api+"/rooms/"+plainID+"/messages", owner,
		`{"client_message_id":"`+plainKey+`","text":"plain history before e2ee","attachment_ids":["`+attachmentID+`"]}`)
	require.Equal(t, http.StatusOK, code, plainMessage)
	require.Equal(t, []any{attachmentID}, plainMessage["attachment_ids"])
	plainMessageID := plainMessage["message_id"].(string)

	// A separate E2EE direct is distinct, idempotent and does not alter the plain one.
	code, direct := post(t, api+"/rooms/encrypted/direct", owner, `{"peer_user_id":"`+peerID+`"}`)
	require.Equal(t, http.StatusOK, code, direct)
	require.Equal(t, "e2ee_v1", direct["encryption_mode"])
	require.Equal(t, "direct", direct["kind"])
	require.ElementsMatch(t, []string{ownerID, peerID}, direct["participant_ids"])
	e2eeID := direct["room_id"].(string)
	require.NotEqual(t, plainID, e2eeID)
	code, directRetry := post(t, api+"/rooms/encrypted/direct", peer, `{"peer_user_id":"`+ownerID+`"}`)
	require.Equal(t, http.StatusOK, code, directRetry)
	require.Equal(t, direct, directRetry)
	code, plainAgain := post(t, api+"/rooms/direct", owner, `{"peer_user_id":"`+peerID+`"}`)
	require.Equal(t, http.StatusOK, code, plainAgain)
	require.Equal(t, plain, plainAgain)

	// Clean history and membership: no plain messages or attachment references leak in.
	code, e2eeHistory := getJSON(t, api+"/rooms/"+e2eeID+"/messages", owner)
	require.Equal(t, http.StatusOK, code, e2eeHistory)
	require.Empty(t, e2eeHistory["messages"])
	require.Equal(t, "", e2eeHistory["next_cursor"])
	code, e2eeMembers := getJSON(t, api+"/rooms/"+e2eeID+"/members", peer)
	require.Equal(t, http.StatusOK, code, e2eeMembers)
	members := e2eeMembers["members"].([]any)
	require.Len(t, members, 2)
	var memberIDs []string
	for _, raw := range members {
		memberIDs = append(memberIDs, raw.(map[string]any)["user_id"].(string))
	}
	require.ElementsMatch(t, []string{ownerID, peerID}, memberIDs)

	code, plainHistory := getJSON(t, api+"/rooms/"+plainID+"/messages", peer)
	require.Equal(t, http.StatusOK, code, plainHistory)
	require.Len(t, plainHistory["messages"], 1)
	original := plainHistory["messages"].([]any)[0].(map[string]any)
	require.Equal(t, plainMessageID, original["message_id"])
	require.Equal(t, "plain history before e2ee", original["text"])
	require.Equal(t, []any{attachmentID}, original["attachment_ids"])
	_, hasEnvelope := original["encrypted_envelope"]
	require.False(t, hasEnvelope, "the plain history must not contain an encrypted envelope")

	// Old plaintext RPC in an E2EE room fails before writing any history.
	code, mixed := post(t, api+"/rooms/"+e2eeID+"/messages", owner,
		`{"client_message_id":"`+uuid.NewString()+`","text":"plaintext must not become e2ee history"}`)
	require.Equal(t, http.StatusConflict, code, mixed)
	require.Equal(t, "failed_precondition", errorCode(t, mixed))
	mixedKey := uuid.NewString()
	mixedEnvelope := base64.StdEncoding.EncodeToString(e2eeEnvelope(plainID, mixedKey))
	code, mixedEncrypted := post(t, api+"/rooms/"+plainID+"/messages/encrypted", owner,
		`{"client_message_id":"`+mixedKey+`","envelope":"`+mixedEnvelope+`"}`)
	require.Equal(t, http.StatusConflict, code, mixedEncrypted)
	require.Equal(t, "failed_precondition", errorCode(t, mixedEncrypted))

	// An encrypted RPC stores only the fixed placeholder and returns the envelope.
	key := uuid.NewString()
	envelope := e2eeEnvelope(e2eeID, key)
	encoded := base64.StdEncoding.EncodeToString(envelope)
	encryptedBody := `{"client_message_id":"` + key + `","envelope":"` + encoded + `"}`
	code, encrypted := post(t, api+"/rooms/"+e2eeID+"/messages/encrypted", owner, encryptedBody)
	require.Equal(t, http.StatusOK, code, encrypted)
	require.Equal(t, encryptedPlaceholder, encrypted["text"])
	require.Equal(t, encoded, encrypted["encrypted_envelope"])
	require.Equal(t, e2eeID, encrypted["room_id"])
	require.NotContains(t, encrypted, "attachment_ids")
	code, encryptedRetry := post(t, api+"/rooms/"+e2eeID+"/messages/encrypted", owner, encryptedBody)
	require.Equal(t, http.StatusOK, code, encryptedRetry)
	require.Equal(t, encrypted, encryptedRetry)
	tampered := append([]byte(nil), envelope...)
	tampered[len(tampered)-1] ^= 1
	tamperedEncoded := base64.StdEncoding.EncodeToString(tampered)
	code, conflict := post(t, api+"/rooms/"+e2eeID+"/messages/encrypted", owner,
		`{"client_message_id":"`+key+`","envelope":"`+tamperedEncoded+`"}`)
	require.Equal(t, http.StatusConflict, code, conflict)
	require.Equal(t, "already_exists", errorCode(t, conflict))

	code, e2eeHistory = getJSON(t, api+"/rooms/"+e2eeID+"/messages", peer)
	require.Equal(t, http.StatusOK, code, e2eeHistory)
	require.Equal(t, []any{encrypted}, e2eeHistory["messages"])

	// Server-side search never falls back to the placeholder or ciphertext.
	for _, query := range []string{"plain", "Encrypted"} {
		code, search := post(t, api+"/rooms/"+e2eeID+"/messages/search", owner,
			`{"query":"`+query+`","mode":"prefix"}`)
		require.Equal(t, http.StatusConflict, code, search)
		require.Equal(t, "failed_precondition", errorCode(t, search))
	}

	// Media upload and preview fail closed for E2EE rooms without creating a file.
	code, upload := uploadFile(t, api+"/rooms/"+e2eeID+"/files", owner, "secret.txt", []byte("must not upload"))
	require.Equal(t, http.StatusConflict, code, upload)
	require.Equal(t, "failed_precondition", errorCode(t, upload))
	legacyFileID := seedLegacyE2EEFile(t, e2eeID, ownerID)
	code, preview := fileRequest(t, http.MethodGet, api+"/files/"+legacyFileID+"/preview", owner)
	require.Equal(t, http.StatusConflict, code, string(preview))
	var previewBody map[string]any
	require.NoError(t, json.Unmarshal(preview, &previewBody), string(preview))
	require.Equal(t, "failed_precondition", errorCode(t, previewBody))

	// Calls rejects an E2EE room before admission; clean up if an old stack admitted it.
	code, call := post(t, api+"/calls", owner, `{"room_id":"`+e2eeID+`","command_id":"`+uuid.NewString()+`"}`)
	if code == http.StatusCreated {
		if callID, ok := call["call_id"].(string); ok {
			_, _ = post(t, api+"/calls/"+callID+"/cancel", owner, `{"command_id":"`+uuid.NewString()+`"}`)
		}
	}
	require.Equal(t, http.StatusConflict, code, call)
	require.Equal(t, "failed_precondition", errorCode(t, call))
	require.NotContains(t, call, "call_id")
	code, active := getJSON(t, api+"/calls?active=true", owner)
	require.Equal(t, http.StatusOK, code, active)
	require.Empty(t, active["calls"], "a rejected E2EE call must not be admitted")

	// Calls in the plain direct still succeed.
	code, plainCall := post(t, api+"/calls", owner, `{"room_id":"`+plainID+`","command_id":"`+uuid.NewString()+`"}`)
	require.Equal(t, http.StatusCreated, code, plainCall)
	require.Equal(t, plainID, plainCall["room_id"])
	require.Equal(t, "ringing", plainCall["state"])
	require.Equal(t, ownerID, plainCall["caller_id"])
	require.Equal(t, peerID, plainCall["callee_id"])
	callID := plainCall["call_id"].(string)
	require.NotEmpty(t, callID)
	code, cancelled := post(t, api+"/calls/"+callID+"/cancel", owner, `{"command_id":"`+uuid.NewString()+`"}`)
	require.Equal(t, http.StatusOK, code, cancelled)
}
