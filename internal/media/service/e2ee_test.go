package service

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/media/handler"
)

type roomModeClient struct{ mode chatv1.RoomEncryptionMode }

func (c roomModeClient) GetRoom(context.Context, *chatv1.GetRoomRequest, ...grpc.CallOption) (*chatv1.GetRoomResponse, error) {
	return &chatv1.GetRoomResponse{Room: &chatv1.Room{EncryptionMode: c.mode}}, nil
}

func TestE2EEUploadRejectedWithoutSideEffects(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode chatv1.RoomEncryptionMode
	}{
		{name: "e2ee_v1", mode: chatv1.RoomEncryptionMode_ROOM_ENCRYPTION_MODE_E2EE_V1},
		{name: "unknown_future", mode: chatv1.RoomEncryptionMode(99)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, repo, blobs, _ := fixture()
			s := New(repo, blobs, handler.Gate{Client: roomModeClient{mode: tc.mode}})
			_, err := s.Upload(context.Background(), uuid.NewString(), uuid.NewString(), "photo.png", previewFixture(t))
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "err=%v", err)
			require.Empty(t, repo.files, "pending or ready metadata must not be created")
			require.Empty(t, repo.ready, "ready metadata must not be created")
			require.Empty(t, repo.previewJobs, "preview job must not be created")
			require.Empty(t, blobs.blobs, "blob must not be created")
		})
	}
}
