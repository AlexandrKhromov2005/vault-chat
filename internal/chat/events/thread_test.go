package events_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/events"
)

// A reply announces its root, so clients place it in the thread and count it
// into the root's aggregate; a change of a root carries the aggregate as of
// its commit (ADR 0017).
func TestEncode_ThreadRelationAndAggregate(t *testing.T) {
	room, user, root := uuid.NewString(), uuid.NewString(), uuid.NewString()
	created := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		event domain.Event
		want  *chatv1.Event
	}{
		{"reply created", domain.Event{Kind: domain.MessageCreated, RoomID: room, Message: &domain.Message{ID: "reply", RoomID: room, SenderID: user,
			ClientID: "c", Text: "agreed", Sequence: 9, CreatedAt: created, ThreadRootID: root}},
			&chatv1.Event{Kind: &chatv1.Event_MessageCreated{MessageCreated: &chatv1.Message{Id: "reply", RoomId: room, SenderId: user,
				ClientMessageId: "c", Text: "agreed", Sequence: 9, CreatedAt: timestamppb.New(created), ThreadRootId: root}}}},
		{"reply edited", domain.Event{Kind: domain.MessageUpdated, RoomID: room, Message: &domain.Message{ID: "reply", RoomID: room, SenderID: user,
			ClientID: "c", Text: "agreed!", Sequence: 9, CreatedAt: created, Revision: 1, EditedAt: created.Add(time.Minute), ThreadRootID: root}},
			&chatv1.Event{Kind: &chatv1.Event_MessageUpdated{MessageUpdated: &chatv1.Message{Id: "reply", RoomId: room, SenderId: user,
				ClientMessageId: "c", Text: "agreed!", Sequence: 9, CreatedAt: timestamppb.New(created), Revision: 1,
				EditedAt: timestamppb.New(created.Add(time.Minute)), ThreadRootId: root}}}},
		{"root deleted", domain.Event{Kind: domain.MessageUpdated, RoomID: room, Message: &domain.Message{ID: root, RoomID: room, SenderID: user,
			ClientID: "d", Sequence: 2, CreatedAt: created, Revision: 1, DeletedAt: created.Add(time.Hour),
			ReplyCount: 4, LastReplySequence: 9, LastReplyAt: created.Add(time.Minute)}},
			&chatv1.Event{Kind: &chatv1.Event_MessageUpdated{MessageUpdated: &chatv1.Message{Id: root, RoomId: room, SenderId: user,
				ClientMessageId: "d", Sequence: 2, CreatedAt: timestamppb.New(created), Revision: 1, DeletedAt: timestamppb.New(created.Add(time.Hour)),
				ReplyCount: 4, LastReplySequence: 9, LastReplyAt: timestamppb.New(created.Add(time.Minute))}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := events.Encode(tc.event)
			require.NoError(t, err)
			got := &chatv1.Event{}
			require.NoError(t, proto.Unmarshal(payload, got))
			require.True(t, proto.Equal(tc.want, got), "got %v", got)
		})
	}
}
