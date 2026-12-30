package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type pairRoomBoundaryRepo struct {
	*mocks.MockRoomRepository
	room                *domain.Room
	readErr, reserveErr error
	reads, reserves     [][2]string
}

func (r *pairRoomBoundaryRepo) GetPairDirectForActor(_ context.Context, room, actor string) (*domain.Room, error) {
	r.reads = append(r.reads, [2]string{room, actor})
	return r.room, r.readErr
}
func (r *pairRoomBoundaryRepo) ReservePairTakeForActor(_ context.Context, room, actor string) (*domain.Room, error) {
	r.reserves = append(r.reserves, [2]string{room, actor})
	return r.room, r.reserveErr
}

const (
	pairActor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	pairPeer  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	pairRoom  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

func pairBoundaryRoom() *domain.Room {
	return &domain.Room{ID: pairRoom, Kind: domain.Direct, EncryptionMode: domain.E2EEV1, Private: true, ParticipantIDs: []string{pairActor, pairPeer}}
}
func newPairBoundaryService(t *testing.T) (*service.Service, *pairRoomBoundaryRepo) {
	t.Helper()
	r := &pairRoomBoundaryRepo{MockRoomRepository: mocks.NewMockRoomRepository(t), room: pairBoundaryRoom()}
	return service.NewService(r), r
}

func TestPairRoomBoundaryDerivesRolesAndDoesNotChargeChallenge(t *testing.T) {
	ctx := context.Background()
	svc, r := newPairBoundaryService(t)
	for _, tc := range []struct {
		p                service.PairRoomPurpose
		role             service.PairRoomRole
		owner, recipient string
	}{
		{service.PairRoomTake, service.PairRoomOwner, pairActor, pairPeer}, {service.PairRoomPublish, service.PairRoomOwner, pairActor, pairPeer}, {service.PairRoomRead, service.PairRoomRecipient, pairPeer, pairActor}, {service.PairRoomAck, service.PairRoomRecipient, pairPeer, pairActor}, {service.PairRoomBoundStatus, service.PairRoomOwner, pairActor, pairPeer}, {service.PairRoomBoundStatus, service.PairRoomRecipient, pairPeer, pairActor}, {service.PairRoomManifestStatus, service.PairRoomOwner, pairActor, pairPeer}, {service.PairRoomManifestStatus, service.PairRoomRecipient, pairPeer, pairActor},
	} {
		out, err := svc.AuthorizePairRoom(ctx, pairActor, pairRoom, tc.p, tc.role)
		require.NoError(t, err)
		require.Equal(t, service.PairRoomAuthorization{RoomID: pairRoom, ActorUserID: pairActor, PeerUserID: pairPeer, OwnerUserID: tc.owner, RecipientUserID: tc.recipient, Purpose: tc.p, Role: tc.role}, out)
	}
	r.room.ParticipantIDs = []string{pairPeer, pairActor}
	out, err := svc.AuthorizePairRoom(ctx, pairActor, pairRoom, service.PairRoomAck, service.PairRoomRecipient)
	require.NoError(t, err)
	require.Equal(t, pairPeer, out.OwnerUserID)
	require.Equal(t, pairActor, out.RecipientUserID)
	require.Len(t, r.reads, 9)
	for _, call := range r.reads {
		require.Equal(t, [2]string{pairRoom, pairActor}, call)
	}
	require.Empty(t, r.reserves)
	out, err = svc.ReservePairRoomTake(ctx, pairActor, pairRoom)
	require.NoError(t, err)
	require.Equal(t, pairActor, out.OwnerUserID)
	require.Equal(t, pairPeer, out.RecipientUserID)
	require.Equal(t, service.PairRoomTake, out.Purpose)
	require.Equal(t, [][2]string{{pairRoom, pairActor}}, r.reserves)
	require.Len(t, r.reads, 9, "execute TAKE uses one atomic reservation boundary, not a separate read")
}
func TestPairRoomBoundaryRejectsInvalidPurposeIDsAndStorageProjection(t *testing.T) {
	ctx := context.Background()
	svc, r := newPairBoundaryService(t)
	for _, tc := range []struct {
		p    service.PairRoomPurpose
		role service.PairRoomRole
	}{{"unknown", service.PairRoomOwner}, {service.PairRoomTake, service.PairRoomRecipient}, {service.PairRoomPublish, service.PairRoomRecipient}, {service.PairRoomRead, service.PairRoomOwner}, {service.PairRoomAck, service.PairRoomOwner}, {service.PairRoomBoundStatus, "unknown"}, {service.PairRoomManifestStatus, ""}} {
		out, err := svc.AuthorizePairRoom(ctx, pairActor, pairRoom, tc.p, tc.role)
		require.ErrorIs(t, err, service.ErrPairRoomPurpose)
		require.Equal(t, service.PairRoomAuthorization{}, out)
	}
	for _, ids := range [][2]string{{strings.ToUpper(pairActor), pairRoom}, {pairActor, strings.ToUpper(pairRoom)}, {"", pairRoom}, {pairActor, "00000000-0000-0000-0000-000000000000"}} {
		out, err := svc.AuthorizePairRoom(ctx, ids[0], ids[1], service.PairRoomTake, service.PairRoomOwner)
		require.ErrorIs(t, err, validator.ErrInvalidID)
		require.Equal(t, service.PairRoomAuthorization{}, out)
		out, err = svc.ReservePairRoomTake(ctx, ids[0], ids[1])
		require.ErrorIs(t, err, validator.ErrInvalidID)
		require.Equal(t, service.PairRoomAuthorization{}, out)
	}
	require.Empty(t, r.reads)
	require.Empty(t, r.reserves)
	for _, change := range []func(*domain.Room){func(x *domain.Room) { x.ID = pairPeer }, func(x *domain.Room) { x.Kind = domain.Channel }, func(x *domain.Room) { x.EncryptionMode = domain.Plain }, func(x *domain.Room) { x.Private = false }, func(x *domain.Room) { x.ParticipantIDs = nil }, func(x *domain.Room) { x.ParticipantIDs = []string{pairActor, pairActor} }, func(x *domain.Room) { x.ParticipantIDs = []string{pairActor, pairPeer, pairRoom} }, func(x *domain.Room) { x.ParticipantIDs = []string{pairPeer, pairRoom} }, func(x *domain.Room) { x.ParticipantIDs = []string{pairActor, strings.ToUpper(pairPeer)} }, func(x *domain.Room) { x.ParticipantIDs = []string{pairActor, "bad"} }} {
		r.room = pairBoundaryRoom()
		change(r.room)
		out, err := svc.AuthorizePairRoom(ctx, pairActor, pairRoom, service.PairRoomTake, service.PairRoomOwner)
		require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
		require.Equal(t, service.PairRoomAuthorization{}, out)
		out, err = svc.ReservePairRoomTake(ctx, pairActor, pairRoom)
		require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
		require.Equal(t, service.PairRoomAuthorization{}, out)
	}
	r.room = nil
	out, err := svc.AuthorizePairRoom(ctx, pairActor, pairRoom, service.PairRoomTake, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	require.Equal(t, service.PairRoomAuthorization{}, out)
}
func TestPairRoomBoundaryFailsClosedOnMissingRepositoryAndReservationError(t *testing.T) {
	ctx := context.Background()
	base := service.NewService(mocks.NewMockRoomRepository(t))
	out, err := base.AuthorizePairRoom(ctx, pairActor, pairRoom, service.PairRoomTake, service.PairRoomOwner)
	require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
	require.Equal(t, service.PairRoomAuthorization{}, out)
	out, err = base.ReservePairRoomTake(ctx, pairActor, pairRoom)
	require.ErrorIs(t, err, service.ErrKeyPackageTakeUnavailable)
	require.Equal(t, service.PairRoomAuthorization{}, out)
	svc, r := newPairBoundaryService(t)
	for _, e := range []error{domain.ErrNotFound, domain.ErrForbidden} {
		r.readErr = e
		r.reserveErr = e
		out, err = svc.AuthorizePairRoom(ctx, pairActor, pairRoom, service.PairRoomAck, service.PairRoomRecipient)
		require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
		require.Equal(t, service.PairRoomAuthorization{}, out)
		out, err = svc.ReservePairRoomTake(ctx, pairActor, pairRoom)
		require.ErrorIs(t, err, service.ErrRoomKeyPackageIneligible)
		require.Equal(t, service.PairRoomAuthorization{}, out)
	}
	failure := errors.New("commit outcome uncertain")
	for _, e := range []error{domain.ErrKeyPackageTakeBudget, failure} {
		r.reserveErr = e
		out, err = svc.ReservePairRoomTake(ctx, pairActor, pairRoom)
		require.ErrorIs(t, err, e)
		require.Equal(t, service.PairRoomAuthorization{}, out)
	}
	require.Len(t, r.reserves, 4, "never retries a failed or uncertain reservation")
}
