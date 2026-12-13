package service_test

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

func serviceEnvelope(t *testing.T, roomID, clientID string) []byte {
	t.Helper()
	data := []byte{1}
	room := uuid.MustParse(roomID)
	data = append(data, room[:]...)
	group := make([]byte, 16)
	group[15] = 1
	data = append(data, group...)
	data = binary.BigEndian.AppendUint64(data, 1)
	device := uuid.MustParse("21222324-2526-4728-892a-2b2c2d2e2f30")
	data = append(data, device[:]...)
	client := uuid.MustParse(clientID)
	data = append(data, client[:]...)
	data = append(data, 1)
	data = binary.BigEndian.AppendUint32(data, 4)
	return append(data, 1, 2, 3, 4)
}

func TestEncryptedMessageBinding(t *testing.T) {
	ctx := context.Background()
	actor, room, key := uuid.NewString(), uuid.NewString(), uuid.NewString()
	envelope := serviceEnvelope(t, room, key)
	metadata, err := validator.ParseEncryptedEnvelope(envelope)
	require.NoError(t, err)
	require.Equal(t, room, metadata.RoomID)
	require.Equal(t, key, metadata.ClientMessageID)
	want := &domain.Message{ID: uuid.NewString(), Text: domain.EncryptedMessagePlaceholder, EncryptedEnvelope: envelope}
	repo := mocks.NewMockMessageRepository(t)
	repo.EXPECT().SendEncryptedMessage(ctx, room, actor, key, envelope).Return(want, nil).Once()
	svc := service.NewMessageService(repo)
	got, err := svc.SendEncryptedMessage(ctx, actor, room, key, envelope)
	require.NoError(t, err)
	require.Equal(t, want, got)

	for _, test := range []struct {
		name   string
		room   string
		key    string
		input  []byte
		target error
	}{
		{"malformed", room, key, []byte{1}, service.ErrInvalidEnvelope},
		{"wrong room", uuid.NewString(), key, envelope, service.ErrEnvelopeBinding},
		{"wrong client key", room, uuid.NewString(), envelope, service.ErrEnvelopeBinding},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := svc.SendEncryptedMessage(ctx, actor, test.room, test.key, test.input)
			require.ErrorIs(t, err, test.target)
		})
	}
}
