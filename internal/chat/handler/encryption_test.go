package handler_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler/mocks"
)

func TestEncryptedRoomCreation_UsesSeparateRPCs(t *testing.T) {
	service := chatv1.File_chat_v1_chat_proto.Services().ByName("ChatService")
	require.NotNil(t, service)

	for _, name := range []protoreflect.Name{"GetOrCreateEncryptedDirect", "CreateEncryptedChannel"} {
		method := service.Methods().ByName(name)
		require.NotNil(t, method, "encrypted room creation must not be an optional field on a legacy RPC")
		require.Equal(t, protoreflect.FullName("chat.v1."+name+"Request"), method.Input().FullName())
		require.Equal(t, protoreflect.FullName("chat.v1."+name+"Response"), method.Output().FullName())
	}
}

func TestRoomMetadata_DeclaresEncryptionMode(t *testing.T) {
	room := chatv1.File_chat_v1_chat_proto.Messages().ByName("Room")
	require.NotNil(t, room)
	field := room.Fields().ByName("encryption_mode")
	require.NotNil(t, field)
	require.NotNil(t, field.Enum())
	require.Equal(t, protoreflect.FullName("chat.v1.RoomEncryptionMode"), field.Enum().FullName())
}

type directCreation func(context.Context, string, string) (*domain.Room, error)
type channelCreation func(context.Context, string, string, bool) (*domain.Room, error)

type roomCreationService struct {
	handler.RoomService
	direct           directCreation
	encryptedDirect  directCreation
	channel          channelCreation
	encryptedChannel channelCreation
}

func (s *roomCreationService) GetOrCreateDirect(ctx context.Context, actor, peer string) (*domain.Room, error) {
	if s.direct == nil {
		return nil, errors.New("unexpected plain direct creation")
	}
	return s.direct(ctx, actor, peer)
}

func (s *roomCreationService) GetOrCreateEncryptedDirect(ctx context.Context, actor, peer string) (*domain.Room, error) {
	if s.encryptedDirect == nil {
		return nil, errors.New("unexpected encrypted direct creation")
	}
	return s.encryptedDirect(ctx, actor, peer)
}

func (s *roomCreationService) CreateChannel(ctx context.Context, actor, name string, private bool) (*domain.Room, error) {
	if s.channel == nil {
		return nil, errors.New("unexpected plain channel creation")
	}
	return s.channel(ctx, actor, name, private)
}

func (s *roomCreationService) CreateEncryptedChannel(ctx context.Context, actor, name string, private bool) (*domain.Room, error) {
	if s.encryptedChannel == nil {
		return nil, errors.New("unexpected encrypted channel creation")
	}
	return s.encryptedChannel(ctx, actor, name, private)
}

type roomResponse interface {
	proto.Message
	GetRoom() *chatv1.Room
}

func invokeRoomCreation(t *testing.T, h *handler.GRPCHandler, method string, request, response proto.Message) error {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	chatv1.RegisterChatServiceServer(server, h)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	t.Cleanup(func() { _ = listener.Close() })

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer access"))
	return conn.Invoke(ctx, "/chat.v1.ChatService/"+method, request, response)
}

func newCreationHandler(t *testing.T) (*handler.GRPCHandler, *roomCreationService, *mocks.MockIdentityClient) {
	t.Helper()
	rooms := &roomCreationService{}
	auth := mocks.NewMockIdentityClient(t)
	return handler.NewGRPCHandler(rooms, nil, auth, slog.New(slog.NewJSONHandler(io.Discard, nil))), rooms, auth
}

func TestRoomCreationRPCs_PreserveEncryptionBoundary(t *testing.T) {
	for _, tt := range []struct {
		name         string
		method       string
		direct       bool
		expectedMode protoreflect.Name
	}{
		{name: "plain direct", method: "GetOrCreateDirect", direct: true, expectedMode: "ROOM_ENCRYPTION_MODE_PLAIN"},
		{name: "encrypted direct", method: "GetOrCreateEncryptedDirect", direct: true, expectedMode: "ROOM_ENCRYPTION_MODE_E2EE_V1"},
		{name: "plain channel", method: "CreateChannel", expectedMode: "ROOM_ENCRYPTION_MODE_PLAIN"},
		{name: "encrypted channel", method: "CreateEncryptedChannel", expectedMode: "ROOM_ENCRYPTION_MODE_E2EE_V1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, rooms, auth := newCreationHandler(t)
			actor, peer := uuid.NewString(), uuid.NewString()
			auth.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "access"}).
				Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Once()

			mode := domain.Plain
			if tt.method == "GetOrCreateEncryptedDirect" || tt.method == "CreateEncryptedChannel" {
				mode = domain.E2EEV1
			}
			var request proto.Message
			var response roomResponse
			if tt.direct {
				room := &domain.Room{ID: uuid.NewString(), Kind: domain.Direct, EncryptionMode: mode, Private: true, ParticipantIDs: []string{actor, peer}}
				create := func(_ context.Context, gotActor, gotPeer string) (*domain.Room, error) {
					require.Equal(t, actor, gotActor)
					require.Equal(t, peer, gotPeer)
					return room, nil
				}
				if tt.method == "GetOrCreateEncryptedDirect" {
					rooms.encryptedDirect = create
				} else {
					rooms.direct = create
				}
				auth.EXPECT().GetUser(mock.Anything, &authv1.GetUserRequest{AccessToken: "access", UserId: peer}).
					Return(&authv1.GetUserResponse{UserId: peer}, nil).Once()
				request = &chatv1.GetOrCreateDirectRequest{PeerUserId: peer}
				response = &chatv1.GetOrCreateDirectResponse{}
			} else {
				room := &domain.Room{ID: uuid.NewString(), Kind: domain.Channel, EncryptionMode: mode, OwnerID: actor, Name: "general", Private: true}
				create := func(_ context.Context, gotActor, gotName string, gotPrivate bool) (*domain.Room, error) {
					require.Equal(t, actor, gotActor)
					require.Equal(t, "general", gotName)
					require.True(t, gotPrivate)
					return room, nil
				}
				if tt.method == "CreateEncryptedChannel" {
					rooms.encryptedChannel = create
				} else {
					rooms.channel = create
				}
				request = &chatv1.CreateChannelRequest{Name: "general", Private: true}
				response = &chatv1.CreateChannelResponse{}
			}

			require.NoError(t, invokeRoomCreation(t, h, tt.method, request, response))
			room := response.GetRoom().ProtoReflect()
			field := room.Descriptor().Fields().ByName("encryption_mode")
			require.NotNil(t, field)
			value := field.Enum().Values().ByNumber(room.Get(field).Enum())
			require.NotNil(t, value)
			require.Equal(t, tt.expectedMode, value.Name())
		})
	}
}

func TestEncryptedRoomCreation_RequiresAuthentication(t *testing.T) {
	for _, method := range []string{"GetOrCreateEncryptedDirect", "CreateEncryptedChannel"} {
		t.Run(method, func(t *testing.T) {
			h, _, _ := newCreationHandler(t)
			listener := bufconn.Listen(1024 * 1024)
			server := grpc.NewServer()
			chatv1.RegisterChatServiceServer(server, h)
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(server.Stop)
			t.Cleanup(func() { _ = listener.Close() })
			conn, err := grpc.NewClient("passthrough:///bufnet",
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
					return listener.DialContext(ctx)
				}), grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			err = conn.Invoke(context.Background(), "/chat.v1.ChatService/"+method,
				&chatv1.GetOrCreateDirectRequest{PeerUserId: uuid.NewString()}, &chatv1.GetOrCreateDirectResponse{})
			require.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}
}

func TestGetOrCreateEncryptedDirect_UnknownPeerDoesNotCreateRoom(t *testing.T) {
	h, _, auth := newCreationHandler(t)
	actor, peer := uuid.NewString(), uuid.NewString()
	auth.EXPECT().ValidateToken(mock.Anything, &authv1.ValidateTokenRequest{Token: "access"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Once()
	auth.EXPECT().GetUser(mock.Anything, &authv1.GetUserRequest{AccessToken: "access", UserId: peer}).
		Return(nil, status.Error(codes.NotFound, "user not found")).Once()

	err := invokeRoomCreation(t, h, "GetOrCreateEncryptedDirect",
		&chatv1.GetOrCreateDirectRequest{PeerUserId: peer}, &chatv1.GetOrCreateDirectResponse{})
	require.Equal(t, codes.NotFound, status.Code(err))
}
