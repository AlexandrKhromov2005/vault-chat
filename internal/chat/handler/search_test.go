package handler_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

type searchCall struct {
	actor, room, query string
	mode               chatv1.SearchMatchMode
	cursor             string
	limit              int
}

// searchMessageService embeds the current service surface so it satisfies the
// handler while production adds SearchMessages to that surface.
type searchMessageService struct {
	handler.MessageService
	calls  chan<- searchCall
	result func(searchCall) (*service.MessagePage, error)
}

func (s *searchMessageService) SearchMessages(_ context.Context, actorID, roomID, query string, mode chatv1.SearchMatchMode, cursor string, limit int) (*service.MessagePage, error) {
	call := searchCall{actor: actorID, room: roomID, query: query, mode: mode, cursor: cursor, limit: limit}
	if s.calls != nil {
		s.calls <- call
	}
	return s.result(call)
}

type searchIdentity struct {
	actor string
}

func (s *searchIdentity) ValidateToken(context.Context, *authv1.ValidateTokenRequest, ...grpc.CallOption) (*authv1.ValidateTokenResponse, error) {
	return &authv1.ValidateTokenResponse{Valid: true, UserId: s.actor}, nil
}

func (s *searchIdentity) GetUser(context.Context, *authv1.GetUserRequest, ...grpc.CallOption) (*authv1.GetUserResponse, error) {
	return nil, status.Error(codes.NotFound, "not used by search")
}

func newSearchHandler(t *testing.T, actor string, result func(searchCall) (*service.MessagePage, error)) (*handler.GRPCHandler, chan searchCall) {
	t.Helper()
	calls := make(chan searchCall, 4)
	messages := &searchMessageService{calls: calls, result: result}
	h := handler.NewGRPCHandler(nil, messages, &searchIdentity{actor: actor}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	return h, calls
}

func callSearch(t *testing.T, h *handler.GRPCHandler, request *chatv1.SearchMessagesRequest) (*chatv1.SearchMessagesResponse, error) {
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
	response := &chatv1.SearchMessagesResponse{}
	err = conn.Invoke(ctx, "/chat.v1.ChatService/SearchMessages", request, response)
	return response, err
}

func searchMessage(roomID, actorID string, sequence int64, text string) *domain.Message {
	return &domain.Message{
		ID:        uuid.NewString(),
		RoomID:    roomID,
		SenderID:  actorID,
		ClientID:  uuid.NewString(),
		Text:      text,
		Sequence:  sequence,
		CreatedAt: time.Unix(sequence, 0).UTC(),
	}
}

func TestSearchMessagesRPC_PrefixAndPhrase(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  chatv1.SearchMatchMode
		query string
		seq   int64
		text  string
	}{
		{name: "prefix", mode: chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX, query: "cat", seq: 12, text: "category plan"},
		{name: "phrase", mode: chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PHRASE, query: "quick brown", seq: 7, text: "the quick brown fox"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor, room := uuid.NewString(), uuid.NewString()
			want := searchMessage(room, actor, tc.seq, tc.text)
			h, calls := newSearchHandler(t, actor, func(searchCall) (*service.MessagePage, error) {
				return &service.MessagePage{Messages: []*domain.Message{want}}, nil
			})

			response, err := callSearch(t, h, &chatv1.SearchMessagesRequest{
				RoomId: room,
				Query:  tc.query,
				Mode:   tc.mode,
				Limit:  10,
			})
			require.NoError(t, err)

			call := <-calls
			require.Equal(t, actor, call.actor)
			require.Equal(t, room, call.room)
			require.Equal(t, tc.query, call.query)
			require.Equal(t, tc.mode, call.mode)
			require.Empty(t, call.cursor)
			require.Equal(t, 10, call.limit)
			require.Len(t, response.GetMessages(), 1)
			require.Equal(t, want.ID, response.GetMessages()[0].GetId())
			require.Equal(t, tc.text, response.GetMessages()[0].GetText())
			require.Equal(t, tc.seq, response.GetMessages()[0].GetSequence())
			require.Empty(t, response.GetNextCursor())
		})
	}
}

func TestSearchMessagesRPC_NewestFirstPaginationAndFinalPage(t *testing.T) {
	actor, room := uuid.NewString(), uuid.NewString()
	newest := searchMessage(room, actor, 12, "category plan")
	middle := searchMessage(room, actor, 9, "cat photo")
	oldest := searchMessage(room, actor, 7, "cat nap")
	h, calls := newSearchHandler(t, actor, func(call searchCall) (*service.MessagePage, error) {
		switch call.cursor {
		case "":
			return &service.MessagePage{Messages: []*domain.Message{newest, middle}, NextCursor: "9"}, nil
		case "9":
			return &service.MessagePage{Messages: []*domain.Message{oldest}}, nil
		default:
			return nil, errors.New("unexpected search cursor")
		}
	})

	first, err := callSearch(t, h, &chatv1.SearchMessagesRequest{
		RoomId: room,
		Query:  "cat",
		Mode:   chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX,
		Limit:  2,
	})
	require.NoError(t, err)
	firstCall := <-calls
	require.Empty(t, firstCall.cursor)
	require.Equal(t, 2, firstCall.limit)
	require.Len(t, first.GetMessages(), 2)
	require.Equal(t, int64(12), first.GetMessages()[0].GetSequence())
	require.Equal(t, int64(9), first.GetMessages()[1].GetSequence())
	require.Equal(t, "9", first.GetNextCursor())

	second, err := callSearch(t, h, &chatv1.SearchMessagesRequest{
		RoomId: room,
		Query:  "cat",
		Mode:   chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX,
		Cursor: first.GetNextCursor(),
		Limit:  2,
	})
	require.NoError(t, err)
	secondCall := <-calls
	require.Equal(t, "9", secondCall.cursor)
	require.Equal(t, 2, secondCall.limit)
	require.Len(t, second.GetMessages(), 1)
	require.Equal(t, int64(7), second.GetMessages()[0].GetSequence())
	require.Empty(t, second.GetNextCursor())
}

func TestSearchMessagesRPC_EncryptedRoomRejectionIsFailedPrecondition(t *testing.T) {
	actor, room := uuid.NewString(), uuid.NewString()
	h, calls := newSearchHandler(t, actor, func(searchCall) (*service.MessagePage, error) {
		return nil, domain.ErrMixedMode
	})

	response, err := callSearch(t, h, &chatv1.SearchMessagesRequest{
		RoomId: room,
		Query:  "Encrypted message",
		Mode:   chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PHRASE,
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, response.GetMessages())
	call := <-calls
	require.Equal(t, actor, call.actor)
	require.Equal(t, room, call.room)
}

func TestSearchMessagesRPC_EncryptedRoomUnsupportedErrorIsFailedPrecondition(t *testing.T) {
	actor, room := uuid.NewString(), uuid.NewString()
	h, calls := newSearchHandler(t, actor, func(searchCall) (*service.MessagePage, error) {
		return nil, domain.ErrEncryptedSearchUnsupported
	})
	_, err := callSearch(t, h, &chatv1.SearchMessagesRequest{
		RoomId: room,
		Query:  "anything",
		Mode:   chatv1.SearchMatchMode_SEARCH_MATCH_MODE_PREFIX,
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	<-calls
}
