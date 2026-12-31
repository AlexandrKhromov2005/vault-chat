package handler

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

// ListMembers returns the roster only to a member verified through Auth.
func (h *GRPCHandler) ListMembers(ctx context.Context, req *chatv1.ListMembersRequest) (*chatv1.ListMembersResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	page, err := h.rooms.ListMembers(ctx, actor, req.GetRoomId(), req.GetCursor(), int(req.GetLimit()))
	if err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	response := &chatv1.ListMembersResponse{Members: make([]*chatv1.Member, 0, len(page.Members)), NextCursor: page.NextCursor}
	for _, member := range page.Members {
		response.Members = append(response.Members, &chatv1.Member{UserId: member.UserID, JoinedAt: timestamppb.New(member.JoinedAt), Role: string(member.Role)})
	}
	return response, nil
}

// SetMemberRole delegates the plain-channel owner check and atomic write to
// storage. The actor comes only from the verified token, never a request field.
func (h *GRPCHandler) SetMemberRole(ctx context.Context, req *chatv1.SetMemberRoleRequest) (*chatv1.SetMemberRoleResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	changed, err := h.rooms.SetMemberRole(ctx, actor, req.GetRoomId(), req.GetUserId(), req.GetRole())
	if err != nil {
		if errors.Is(err, service.ErrInvalidMemberRole) {
			return nil, status.Error(codes.InvalidArgument, "invalid member role")
		}
		if errors.Is(err, domain.ErrForbidden) {
			h.logRoleChangeDenied(ctx, actor)
		}
		return nil, h.roomStatus(ctx, err)
	}
	if changed {
		h.logRoleChange(ctx, actor, req.GetRoomId(), req.GetUserId(), req.GetRole())
	}
	return &chatv1.SetMemberRoleResponse{Changed: changed}, nil
}

// Only the already authenticated canonical actor and existing correlation ID
// belong in a denied administrative event. Never log the requested target,
// role, room, credentials or backend error details.
func (h *GRPCHandler) logRoleChangeDenied(ctx context.Context, actorID string) {
	attrs := []any{"actor_id", actorID, "outcome", "denied"}
	if id := requestid.FromContext(ctx); requestid.Valid(id) {
		attrs = append(attrs, "request_id", id)
	}
	h.logger.WarnContext(ctx, "room member role change denied", attrs...)
}

func (h *GRPCHandler) logRoleChange(ctx context.Context, actorID, roomID, targetID, role string) {
	if canonical, err := validator.CanonicalID(roomID); err == nil {
		roomID = canonical
	}
	if canonical, err := validator.CanonicalID(targetID); err == nil {
		targetID = canonical
	}
	attrs := []any{
		"actor_id", actorID,
		"room_id", roomID,
		"target_id", targetID,
		"role", role,
		"outcome", "success",
	}
	if id := requestid.FromContext(ctx); id != "" {
		attrs = append(attrs, "request_id", id)
	}
	h.logger.InfoContext(ctx, "room member role changed", attrs...)
}

// RemoveMember delegates the owner check to the atomic storage write. Unlike
// AddMember it does not resolve the target, which may no longer exist.
func (h *GRPCHandler) RemoveMember(ctx context.Context, req *chatv1.RemoveMemberRequest) (*chatv1.RemoveMemberResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.rooms.RemoveMember(ctx, actor, req.GetRoomId(), req.GetUserId()); err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.RemoveMemberResponse{}, nil
}

// LeaveRoom removes the verified caller's own channel membership.
func (h *GRPCHandler) LeaveRoom(ctx context.Context, req *chatv1.LeaveRoomRequest) (*chatv1.LeaveRoomResponse, error) {
	actor, _, err := h.identity(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.rooms.LeaveRoom(ctx, actor, req.GetRoomId()); err != nil {
		return nil, h.roomStatus(ctx, err)
	}
	return &chatv1.LeaveRoomResponse{}, nil
}
