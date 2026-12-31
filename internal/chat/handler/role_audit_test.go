package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

func TestSetMemberRole_AuditsEffectiveChangeOnly(t *testing.T) {
	var logs bytes.Buffer
	rooms, auth := mocks.NewMockRoomService(t), mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(rooms, nil, auth, slog.New(slog.NewJSONHandler(&logs, nil)))
	requestID := uuid.NewString()
	ctx := requestid.NewContext(authorizedContext(), requestID)
	actor, room, target := uuid.NewString(), uuid.NewString(), uuid.NewString()
	auth.EXPECT().ValidateToken(ctx, &authv1.ValidateTokenRequest{Token: "access"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Times(2)
	rooms.EXPECT().SetMemberRole(ctx, actor, strings.ToUpper(room), strings.ToUpper(target), "moderator").Return(true, nil).Once()
	rooms.EXPECT().SetMemberRole(ctx, actor, strings.ToUpper(room), strings.ToUpper(target), "moderator").Return(false, nil).Once()
	req := &chatv1.SetMemberRoleRequest{RoomId: strings.ToUpper(room), UserId: strings.ToUpper(target), Role: "moderator"}
	resp, err := h.SetMemberRole(ctx, req)
	require.NoError(t, err)
	require.True(t, resp.GetChanged())
	resp, err = h.SetMemberRole(ctx, req)
	require.NoError(t, err)
	require.False(t, resp.GetChanged())
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.Len(t, lines, 1)
	var event map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &event))
	require.Equal(t, "room member role changed", event["msg"])
	require.Equal(t, actor, event["actor_id"])
	require.Equal(t, room, event["room_id"])
	require.Equal(t, target, event["target_id"])
	require.Equal(t, "moderator", event["role"])
	require.Equal(t, "success", event["outcome"])
	require.Equal(t, requestID, event["request_id"])
	for _, secret := range []string{"Bearer", "x-user-id", "authorization", "\"access\""} {
		require.NotContains(t, lines[0], secret)
	}
}

func TestSetMemberRole_AuditsAuthenticatedDenialOnly(t *testing.T) {
	var logs bytes.Buffer
	rooms, auth := mocks.NewMockRoomService(t), mocks.NewMockIdentityClient(t)
	h := handler.NewGRPCHandler(rooms, nil, auth, slog.New(slog.NewJSONHandler(&logs, nil)))
	requestID := uuid.NewString()
	ctx := requestid.NewContext(authorizedContext(), requestID)
	actor, room, target := uuid.NewString(), uuid.NewString(), uuid.NewString()
	req := &chatv1.SetMemberRoleRequest{RoomId: room, UserId: target, Role: "moderator"}
	_, err := h.SetMemberRole(context.Background(), req)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Empty(t, logs.String())

	auth.EXPECT().ValidateToken(ctx, &authv1.ValidateTokenRequest{Token: "access"}).
		Return(&authv1.ValidateTokenResponse{Valid: true, UserId: actor}, nil).Times(2)
	rooms.EXPECT().SetMemberRole(ctx, actor, room, target, "moderator").
		Return(false, domain.ErrNotFound).Once()
	_, err = h.SetMemberRole(ctx, req)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Empty(t, logs.String())

	rooms.EXPECT().SetMemberRole(ctx, actor, room, target, "moderator").
		Return(false, fmt.Errorf("SYNTHETIC-BACKEND-DETAIL: %w", domain.ErrForbidden)).Once()
	_, err = h.SetMemberRole(ctx, req)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.Len(t, lines, 1)
	var event map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &event))
	require.Len(t, event, 6)
	require.NotEmpty(t, event["time"])
	require.Equal(t, "WARN", event["level"])
	require.Equal(t, "room member role change denied", event["msg"])
	require.Equal(t, actor, event["actor_id"])
	require.Equal(t, "denied", event["outcome"])
	require.Equal(t, requestID, event["request_id"])
	for _, value := range []string{room, target, "moderator", "Bearer", "authorization", "\"access\"", "SYNTHETIC-BACKEND-DETAIL"} {
		require.NotContains(t, lines[0], value)
	}
}
