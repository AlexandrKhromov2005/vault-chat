package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
)

type optionalEncryptedDirectRoomRepository struct {
	*mocks.MockRoomRepository
	calls []keyPackageRoomCall
	get   func(ctx context.Context, roomID, actorID, peerID string) (*domain.Room, error)
}

type keyPackageRoomCall struct {
	roomID, actorID, peerID string
}

func (r *optionalEncryptedDirectRoomRepository) GetEncryptedDirectForMembers(
	ctx context.Context,
	roomID, actorID, peerID string,
) (*domain.Room, error) {
	r.calls = append(r.calls, keyPackageRoomCall{roomID: roomID, actorID: actorID, peerID: peerID})
	if r.get == nil {
		return nil, errors.New("unexpected encrypted direct room call")
	}
	return r.get(ctx, roomID, actorID, peerID)
}

func newOptionalEncryptedDirectService(
	t *testing.T,
	get func(ctx context.Context, roomID, actorID, peerID string) (*domain.Room, error),
) (*service.Service, *optionalEncryptedDirectRoomRepository) {
	t.Helper()
	repo := &optionalEncryptedDirectRoomRepository{
		MockRoomRepository: mocks.NewMockRoomRepository(t),
		get:                get,
	}
	return service.NewService(repo), repo
}

func TestAuthorizeTakeKeyPackageForRoom(t *testing.T) {
	ctx := context.Background()
	actor := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	peer := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	roomID := "77777777-7777-4777-8777-777777777777"
	validRoom := func(mutate func(*domain.Room)) *domain.Room {
		room := &domain.Room{
			ID:             roomID,
			Kind:           domain.Direct,
			EncryptionMode: domain.E2EEV1,
			Private:        true,
			ParticipantIDs: []string{actor, peer},
		}
		if mutate != nil {
			mutate(room)
		}
		return room
	}

	t.Run("authorizes encrypted direct room in either participant order", func(t *testing.T) {
		for _, participants := range [][]string{{actor, peer}, {peer, actor}} {
			room := validRoom(func(r *domain.Room) {
				r.ParticipantIDs = append([]string(nil), participants...)
			})
			svc, repo := newOptionalEncryptedDirectService(t, func(
				context.Context, string, string, string,
			) (*domain.Room, error) {
				return room, nil
			})
			got, err := svc.AuthorizeTakeKeyPackageForRoom(ctx, actor, roomID, peer)
			require.NoError(t, err)
			require.Same(t, room, got)
			require.Equal(t, []keyPackageRoomCall{{roomID: roomID, actorID: actor, peerID: peer}}, repo.calls)
		}
	})

	t.Run("canonicalizes identifiers before storage", func(t *testing.T) {
		room := validRoom(nil)
		svc, repo := newOptionalEncryptedDirectService(t, func(
			context.Context, string, string, string,
		) (*domain.Room, error) {
			return room, nil
		})
		got, err := svc.AuthorizeTakeKeyPackageForRoom(ctx, strings.ToUpper(actor), strings.ToUpper(roomID), strings.ToUpper(peer))
		require.NoError(t, err)
		require.Same(t, room, got)
		require.Equal(t, []keyPackageRoomCall{{roomID: roomID, actorID: actor, peerID: peer}}, repo.calls)
	})

	for _, tc := range []struct {
		name string
		get  func(context.Context, string, string, string) (*domain.Room, error)
	}{
		{"nonmember or absent room", func(context.Context, string, string, string) (*domain.Room, error) {
			return nil, domain.ErrNotFound
		}},
		{"foreign room id", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) { r.ID = uuid.NewString() }), nil
		}},
		{"foreign participant", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) { r.ParticipantIDs = []string{actor, uuid.NewString()} }), nil
		}},
		{"plain direct room", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) { r.EncryptionMode = domain.Plain }), nil
		}},
		{"encrypted channel", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) {
				r.Kind = domain.Channel
				r.OwnerID = actor
			}), nil
		}},
		{"three participants", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) {
				r.ParticipantIDs = []string{actor, peer, uuid.NewString()}
			}), nil
		}},
		{"duplicate participant", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) { r.ParticipantIDs = []string{actor, actor} }), nil
		}},
		{"malformed participant", func(context.Context, string, string, string) (*domain.Room, error) {
			return validRoom(func(r *domain.Room) { r.ParticipantIDs = []string{actor, "not-a-uuid"} }), nil
		}},
		{"nil room", func(context.Context, string, string, string) (*domain.Room, error) {
			return nil, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo := newOptionalEncryptedDirectService(t, tc.get)
			got, err := svc.AuthorizeTakeKeyPackageForRoom(ctx, actor, roomID, peer)
			require.Nil(t, got)
			require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
			require.Len(t, repo.calls, 1)
		})
	}

	t.Run("preserves unexpected repository failures", func(t *testing.T) {
		down := errors.New("connection refused")
		svc, repo := newOptionalEncryptedDirectService(t, func(
			context.Context, string, string, string,
		) (*domain.Room, error) {
			return nil, down
		})
		got, err := svc.AuthorizeTakeKeyPackageForRoom(ctx, actor, roomID, peer)
		require.Nil(t, got)
		require.ErrorIs(t, err, down)
		require.NotErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
		require.Len(t, repo.calls, 1)
	})

	for _, tc := range []struct {
		name              string
		actor, room, peer string
	}{
		{"malformed actor", "bad", roomID, peer},
		{"malformed room", actor, "bad", peer},
		{"malformed peer", actor, roomID, "bad"},
		{"self peer", actor, roomID, strings.ToUpper(actor)},
	} {
		t.Run(tc.name+" before repository", func(t *testing.T) {
			svc, repo := newOptionalEncryptedDirectService(t, nil)
			got, err := svc.AuthorizeTakeKeyPackageForRoom(ctx, tc.actor, tc.room, tc.peer)
			require.Nil(t, got)
			require.Error(t, err)
			require.Empty(t, repo.calls)
		})
	}
}
