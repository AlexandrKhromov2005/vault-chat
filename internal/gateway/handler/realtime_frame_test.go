package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/realtime"
)

func TestAuthFrame(t *testing.T) {
	token, err := authFrame([]byte(`{"type":"auth","token":"header.payload.signature"}`))
	require.NoError(t, err)
	require.Equal(t, "header.payload.signature", token)
	for _, frame := range []string{
		``, `{}`, `null`, `[]`, `"auth"`, `{"type":"auth"}`, `{"type":"auth","token":""}`,
		`{"type":"ping","token":"t"}`, `{"type":"AUTH","token":"t"}`, `{"token":"t"}`,
		`{"type":"auth","token":"t","user_id":"u"}`, `{"type":"auth","token":"t"} {}`, `{"type":"auth","token":"t"`,
		`{"type":"auth","token":"a b"}`, `{"type":"auth","token":"a\u0000"}`, `{"type":"auth","token":"токен"}`, `{"type":"auth","token":7}`,
	} {
		_, err := authFrame([]byte(frame))
		require.Error(t, err, frame)
	}
}

func FuzzAuthFrame(f *testing.F) {
	f.Add([]byte(`{"type":"auth","token":"a.b.c"}`))
	f.Add([]byte(`{"type":"auth","token":"a b"}`))
	f.Add([]byte(`{"type":"auth","token":"t","extra":1}`))
	f.Fuzz(func(t *testing.T, frame []byte) {
		token, err := authFrame(frame)
		if err != nil {
			require.Empty(t, token)
			return
		}
		require.NotEmpty(t, token)
		for i := 0; i < len(token); i++ {
			require.True(t, token[i] > ' ' && token[i] < 0x7f, "token byte %q", token[i])
		}
		again, err := authFrame([]byte(`{"type":"auth","token":"` + token + `"}`))
		if !strings.ContainsAny(token, `"\`) {
			require.NoError(t, err)
			require.Equal(t, token, again)
		}
	})
}

func TestEventFrame(t *testing.T) {
	created := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	message := &chatv1.Message{Id: "m", RoomId: "r", SenderId: "s", ClientMessageId: "c", Text: "hi", Sequence: 3, CreatedAt: timestamppb.New(created)}
	change := &chatv1.MemberChange{RoomId: "r", UserId: "u"}
	for _, tc := range []struct {
		event *chatv1.Event
		want  string
	}{
		{&chatv1.Event{Kind: &chatv1.Event_MessageCreated{MessageCreated: message}},
			`{"type":"message.created","room_id":"r","message":{"message_id":"m","room_id":"r","sender_id":"s","client_message_id":"c","text":"hi","sequence":3,"created_at":"2026-10-15T12:00:00Z"}}`},
		{&chatv1.Event{Kind: &chatv1.Event_MemberAdded{MemberAdded: change}}, `{"type":"member.added","room_id":"r","user_id":"u"}`},
		{&chatv1.Event{Kind: &chatv1.Event_MemberRemoved{MemberRemoved: change}}, `{"type":"member.removed","room_id":"r","user_id":"u"}`},
		{&chatv1.Event{Kind: &chatv1.Event_MemberLeft{MemberLeft: change}}, `{"type":"member.left","room_id":"r","user_id":"u"}`},
		{&chatv1.Event{Kind: &chatv1.Event_ReactionUpdated{ReactionUpdated: &chatv1.ReactionChange{
			RoomId: "r", MessageId: "m", UserId: "u", Reaction: "heart", Reacted: true, ReactionsVersion: 4,
			Reactions: []*chatv1.ReactionCount{{Reaction: "thumbs_up", Count: 1}, {Reaction: "heart", Count: 2}},
		}}}, `{"type":"reaction.updated","room_id":"r","message_id":"m","user_id":"u","reaction":"heart","reacted":true,"reactions_version":4,
			"reactions":[{"reaction":"thumbs_up","count":1},{"reaction":"heart","count":2}]}`},
		{&chatv1.Event{Kind: &chatv1.Event_ReactionUpdated{ReactionUpdated: &chatv1.ReactionChange{
			RoomId: "r", MessageId: "m", UserId: "u", Reaction: "heart", ReactionsVersion: 5,
		}}}, `{"type":"reaction.updated","room_id":"r","message_id":"m","user_id":"u","reaction":"heart","reacted":false,"reactions_version":5,"reactions":[]}`},
		{&chatv1.Event{Kind: &chatv1.Event_MessageUpdated{MessageUpdated: &chatv1.Message{Id: "m", RoomId: "r", SenderId: "s", ClientMessageId: "c",
			Text: "fixed", Sequence: 3, CreatedAt: timestamppb.New(created), Revision: 1, EditedAt: timestamppb.New(created.Add(time.Minute))}}},
			`{"type":"message.updated","room_id":"r","message":{"message_id":"m","room_id":"r","sender_id":"s","client_message_id":"c","text":"fixed",
			"sequence":3,"created_at":"2026-10-15T12:00:00Z","revision":1,"edited_at":"2026-10-15T12:01:00Z"}}`},
		{&chatv1.Event{Kind: &chatv1.Event_MessageUpdated{MessageUpdated: &chatv1.Message{Id: "m", RoomId: "r", SenderId: "s", ClientMessageId: "c",
			Sequence: 3, CreatedAt: timestamppb.New(created), Revision: 2, DeletedAt: timestamppb.New(created.Add(time.Hour))}}},
			`{"type":"message.updated","room_id":"r","message":{"message_id":"m","room_id":"r","sender_id":"s","client_message_id":"c","text":"",
			"sequence":3,"created_at":"2026-10-15T12:00:00Z","revision":2,"deleted_at":"2026-10-15T13:00:00Z"}}`},
	} {
		payload, err := proto.Marshal(tc.event)
		require.NoError(t, err)
		frame, known, err := eventFrame(payload)
		require.NoError(t, err)
		require.True(t, known)
		require.JSONEq(t, tc.want, string(frame))
	}
	// Kinds added by a newer Chat are skipped rather than treated as errors.
	unknown, err := proto.Marshal(&chatv1.Event{})
	require.NoError(t, err)
	_, known, err := eventFrame(unknown)
	require.NoError(t, err)
	require.False(t, known)
	_, _, err = eventFrame([]byte{0xff, 0xff})
	require.Error(t, err)
}

func TestCallEventFrame(t *testing.T) {
	for _, tc := range []struct {
		payload string
		want    string
	}{
		{`{"type":"call.accepted","call_id":"c","room_id":"r","state":"connecting","state_version":1}`, `{"type":"call.accepted","call_id":"c","room_id":"r","state":"connecting","state_version":1}`},
		{`{"type":"call.signal","call_id":"c","room_id":"r","signal":{"signal_seq":2,"sender_seq":1,"kind":"offer","payload":"sdp"}}`, `{"type":"call.signal","call_id":"c","room_id":"r","signal":{"signal_seq":2,"sender_seq":1,"kind":"offer","payload":"sdp"}}`},
	} {
		frame, known, err := eventFrame([]byte(tc.payload))
		require.NoError(t, err)
		require.True(t, known)
		require.JSONEq(t, tc.want, string(frame))
	}
	for _, payload := range []string{
		`{"type":"call.unknown","call_id":"c","room_id":"r","state":"active"}`,
		`{"type":"call.ended","call_id":"","room_id":"r","state":"ended"}`,
		`{"type":"call.signal","call_id":"c","room_id":"r","signal":{"signal_seq":2,"sender_seq":1,"kind":"offer","payload":"sdp"},"extra":true}`,
	} {
		_, known, err := eventFrame([]byte(payload))
		require.False(t, known)
		require.Error(t, err)
	}
}

func FuzzEventFrame(f *testing.F) {
	for _, event := range []*chatv1.Event{
		{Kind: &chatv1.Event_MessageCreated{MessageCreated: &chatv1.Message{Id: "m", Text: "hi", Sequence: 1}}},
		{Kind: &chatv1.Event_MemberLeft{MemberLeft: &chatv1.MemberChange{RoomId: "r", UserId: "u"}}},
	} {
		payload, err := proto.Marshal(event)
		require.NoError(f, err)
		f.Add(payload)
	}
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, payload []byte) {
		frame, known, err := eventFrame(payload)
		if err != nil || !known {
			require.Nil(t, frame)
			return
		}
		var decoded map[string]any
		require.NoError(t, json.Unmarshal(frame, &decoded))
		require.Contains(t, []any{"message.created", "member.added", "member.removed", "member.left", "reaction.updated", "message.updated"}, decoded["type"])
	})
}

func TestClientEnd(t *testing.T) {
	for reason, code := range map[realtime.Reason]websocket.StatusCode{
		realtime.ReasonLagging:     4002,
		realtime.ReasonInterrupted: websocket.StatusTryAgainLater,
		realtime.ReasonShutdown:    websocket.StatusGoingAway,
	} {
		end := clientEnd(reason)
		require.Equal(t, code, end.code)
		require.LessOrEqual(t, len(end.reason), 123, "close reasons are limited by the control frame size")
	}
}
