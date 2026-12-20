package handler

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
)

type testRooms struct {
	room *chatv1.Room
	err  error
	ids  []string
}

func (r *testRooms) GetRoom(_ context.Context, req *chatv1.GetRoomRequest, _ ...grpc.CallOption) (*chatv1.GetRoomResponse, error) {
	r.ids = append(r.ids, req.GetRoomId())
	if r.err != nil {
		return nil, r.err
	}
	return &chatv1.GetRoomResponse{Room: r.room}, nil
}

func TestGateRejectsE2EEAndUnknownEncryptionModes(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode chatv1.RoomEncryptionMode
	}{
		{name: "e2ee_v1", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_E2EE_V1},
		{name: "unknown_future", mode: chatv1.RoomEncryptionMode(99)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roomID := uuid.NewString()
			rooms := &testRooms{room: &chatv1.Room{Id: roomID, EncryptionMode: tc.mode}}
			err := (Gate{Client: rooms}).CheckRoom(context.Background(), roomID)
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("mode=%s err=%v code=%s, want FailedPrecondition", tc.mode, err, status.Code(err))
			}
			if len(rooms.ids) != 1 || rooms.ids[0] != roomID {
				t.Fatalf("GetRoom ids=%v, want [%s]", rooms.ids, roomID)
			}
		})
	}
}

func TestGateAcceptsPlainAndLegacyEncryptionModes(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode chatv1.RoomEncryptionMode
	}{
		{name: "plain", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_PLAIN},
		{name: "legacy_unspecified", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_UNSPECIFIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roomID := uuid.NewString()
			rooms := &testRooms{room: &chatv1.Room{Id: roomID, EncryptionMode: tc.mode}}
			if err := (Gate{Client: rooms}).CheckRoom(context.Background(), roomID); err != nil {
				t.Fatalf("mode=%s err=%v, want nil", tc.mode, err)
			}
			if len(rooms.ids) != 1 || rooms.ids[0] != roomID {
				t.Fatalf("GetRoom ids=%v, want [%s]", rooms.ids, roomID)
			}
		})
	}
}

func TestGatePropagatesRoomLookupErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "absent", err: status.Error(codes.NotFound, "room not found")},
		{name: "nonmember", err: status.Error(codes.PermissionDenied, "not a member")},
		{name: "dependency", err: status.Error(codes.Unavailable, "chat unavailable")},
		{name: "dependency_timeout", err: status.Error(codes.DeadlineExceeded, "chat timed out")},
		{name: "dependency_failure", err: errors.New("chat client failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rooms := &testRooms{err: tc.err}
			got := (Gate{Client: rooms}).CheckRoom(context.Background(), uuid.NewString())
			if got != tc.err {
				t.Fatalf("err=%v code=%s, want unchanged %v", got, status.Code(got), tc.err)
			}
		})
	}
}
