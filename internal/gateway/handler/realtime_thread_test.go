package handler

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
)

// A reply reaches clients as message.created with its root, and a change of a
// root carries its reply aggregate (ADR 0017).
func TestEventFrame_ThreadReplyAndRootAggregate(t *testing.T) {
	created := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		event *chatv1.Event
		want  string
	}{
		{&chatv1.Event{Kind: &chatv1.Event_MessageCreated{MessageCreated: &chatv1.Message{Id: "m", RoomId: "r", SenderId: "s", ClientMessageId: "c",
			Text: "agreed", Sequence: 9, CreatedAt: timestamppb.New(created), ThreadRootId: "root"}}},
			`{"type":"message.created","room_id":"r","message":{"message_id":"m","room_id":"r","sender_id":"s","client_message_id":"c","text":"agreed",
			"sequence":9,"created_at":"2026-12-20T12:00:00Z","thread_root_id":"root"}}`},
		{&chatv1.Event{Kind: &chatv1.Event_MessageUpdated{MessageUpdated: &chatv1.Message{Id: "root", RoomId: "r", SenderId: "s", ClientMessageId: "c",
			Sequence: 2, CreatedAt: timestamppb.New(created), Revision: 1, DeletedAt: timestamppb.New(created.Add(time.Hour)),
			ReplyCount: 4, LastReplySequence: 9, LastReplyAt: timestamppb.New(created.Add(time.Minute))}}},
			`{"type":"message.updated","room_id":"r","message":{"message_id":"root","room_id":"r","sender_id":"s","client_message_id":"c","text":"",
			"sequence":2,"created_at":"2026-12-20T12:00:00Z","revision":1,"deleted_at":"2026-12-20T13:00:00Z",
			"reply_count":4,"last_reply_sequence":9,"last_reply_at":"2026-12-20T12:01:00Z"}}`},
	} {
		payload, err := proto.Marshal(tc.event)
		require.NoError(t, err)
		frame, known, err := eventFrame(payload)
		require.NoError(t, err)
		require.True(t, known)
		require.JSONEq(t, tc.want, string(frame))
	}
}
