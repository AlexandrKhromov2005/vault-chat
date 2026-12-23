package handler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	chatv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/chat/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

const takeKeyAccessToken = "synthetic-gateway-access-token"
const takeKeyActorID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const takeKeyPeerID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
const takeKeyOtherID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
const takeKeyRoomID = "77777777-7777-4777-8777-777777777777"
const takeKeyDeviceID = "44444444-4444-4444-8444-444444444444"
const takeKeyOtherDeviceID = "55555555-5555-4555-8555-555555555555"
const takeKeyTrustVersion = uint64(4)

const takeKeyEventValidateToken = "validate-token"
const takeKeyEventGetRoom = "get-room"
const takeKeyEventAuthorize = "authorize"
const takeKeyEventReserve = "reserve"
const takeKeyEventAuthTake = "auth-take"

type takeKeyPackageGetRoomCall struct {
	actorID string
	roomID  string
}

type takeKeyPackageAuthorizeCall struct {
	actorID    string
	roomID     string
	peerUserID string
}

type takeKeyPackageReserveCall struct {
	actorID    string
	peerUserID string
}

type takeKeyPackageRooms struct {
	handler.RoomService
	events         *[]string
	getRoom        func(context.Context, string, string) (*domain.Room, error)
	authorize      func(context.Context, string, string, string) (*domain.Room, error)
	reserve        func(context.Context, string, string) error
	getRoomCalls   []takeKeyPackageGetRoomCall
	authorizeCalls []takeKeyPackageAuthorizeCall
	reserveCalls   []takeKeyPackageReserveCall
}

func (s *takeKeyPackageRooms) GetRoom(ctx context.Context, actorID, roomID string) (*domain.Room, error) {
	recordTakeKeyPackageEvent(s.events, takeKeyEventGetRoom)
	s.getRoomCalls = append(s.getRoomCalls, takeKeyPackageGetRoomCall{actorID: actorID, roomID: roomID})
	if s.getRoom == nil {
		return nil, errors.New("unexpected get room call")
	}
	return s.getRoom(ctx, actorID, roomID)
}

func (s *takeKeyPackageRooms) AuthorizeTakeKeyPackageForRoom(
	ctx context.Context,
	actorID, roomID, peerUserID string,
) (*domain.Room, error) {
	recordTakeKeyPackageEvent(s.events, takeKeyEventAuthorize)
	s.authorizeCalls = append(s.authorizeCalls, takeKeyPackageAuthorizeCall{
		actorID:    actorID,
		roomID:     roomID,
		peerUserID: peerUserID,
	})
	if s.authorize == nil {
		return nil, errors.New("unexpected authorize call")
	}
	return s.authorize(ctx, actorID, roomID, peerUserID)
}

func (s *takeKeyPackageRooms) ReserveKeyPackageTake(ctx context.Context, actorID, peerUserID string) error {
	recordTakeKeyPackageEvent(s.events, takeKeyEventReserve)
	s.reserveCalls = append(s.reserveCalls, takeKeyPackageReserveCall{actorID: actorID, peerUserID: peerUserID})
	if s.reserve == nil {
		return errors.New("unexpected reserve call")
	}
	return s.reserve(ctx, actorID, peerUserID)
}

type takeKeyPackageAuth struct {
	handler.IdentityClient
	events                *[]string
	validateToken         func(context.Context, *authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error)
	takeKeyPackage        func(context.Context, *authv1.TakeKeyPackageForRoomRequest) (*authv1.TakeKeyPackageForRoomResponse, error)
	validateTokenRequests []*authv1.ValidateTokenRequest
	takeRequests          []*authv1.TakeKeyPackageForRoomRequest
}

func (c *takeKeyPackageAuth) ValidateToken(
	ctx context.Context,
	req *authv1.ValidateTokenRequest,
	_ ...grpc.CallOption,
) (*authv1.ValidateTokenResponse, error) {
	recordTakeKeyPackageEvent(c.events, takeKeyEventValidateToken)
	c.validateTokenRequests = append(c.validateTokenRequests, req)
	if c.validateToken == nil {
		return nil, errors.New("unexpected validate token call")
	}
	return c.validateToken(ctx, req)
}

func (c *takeKeyPackageAuth) TakeKeyPackageForRoom(
	ctx context.Context,
	req *authv1.TakeKeyPackageForRoomRequest,
	_ ...grpc.CallOption,
) (*authv1.TakeKeyPackageForRoomResponse, error) {
	recordTakeKeyPackageEvent(c.events, takeKeyEventAuthTake)
	c.takeRequests = append(c.takeRequests, req)
	if c.takeKeyPackage == nil {
		return nil, errors.New("unexpected auth take call")
	}
	return c.takeKeyPackage(ctx, req)
}

func recordTakeKeyPackageEvent(events *[]string, event string) {
	if events != nil {
		*events = append(*events, event)
	}
}

type takeKeyPackageFixture struct {
	handler *handler.GRPCHandler
	rooms   *takeKeyPackageRooms
	auth    *takeKeyPackageAuth
	events  []string
}

func newTakeKeyPackageFixture(t *testing.T) *takeKeyPackageFixture {
	t.Helper()
	f := &takeKeyPackageFixture{}
	f.rooms = &takeKeyPackageRooms{events: &f.events}
	f.auth = &takeKeyPackageAuth{events: &f.events}
	f.auth.validateToken = func(
		context.Context, *authv1.ValidateTokenRequest,
	) (*authv1.ValidateTokenResponse, error) {
		return &authv1.ValidateTokenResponse{Valid: true, UserId: takeKeyActorID}, nil
	}
	f.rooms.getRoom = func(context.Context, string, string) (*domain.Room, error) {
		return takeKeyPackageValidRoom(takeKeyActorID, takeKeyPeerID), nil
	}
	f.rooms.authorize = func(context.Context, string, string, string) (*domain.Room, error) {
		return takeKeyPackageValidRoom(takeKeyActorID, takeKeyPeerID), nil
	}
	f.rooms.reserve = func(context.Context, string, string) error { return nil }
	f.handler = handler.NewGRPCHandler(f.rooms, nil, f.auth, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	return f
}

func takeKeyPackageValidRoom(participants ...string) *domain.Room {
	if len(participants) == 0 {
		participants = []string{takeKeyActorID, takeKeyPeerID}
	}
	return &domain.Room{
		ID:             takeKeyRoomID,
		Kind:           domain.Direct,
		EncryptionMode: domain.E2EEV1,
		Private:        true,
		ParticipantIDs: append([]string(nil), participants...),
	}
}

func takeKeyPackageRoomWith(mutate func(*domain.Room)) *domain.Room {
	room := takeKeyPackageValidRoom()
	if mutate != nil {
		mutate(room)
	}
	return room
}

func takeKeyPackageRequest() *chatv1.TakeKeyPackageForRoomRequest {
	return &chatv1.TakeKeyPackageForRoomRequest{
		RoomId:           takeKeyRoomID,
		PeerDeviceId:     takeKeyDeviceID,
		PeerTrustVersion: takeKeyTrustVersion,
	}
}

func takeKeyPackageServiceCertificate(t *testing.T, serviceName string) *x509.Certificate {
	t.Helper()
	uri, err := url.Parse("spiffe://vault-chat/service/" + serviceName)
	require.NoError(t, err)
	return &x509.Certificate{URIs: []*url.URL{uri}}
}

func takeKeyPackageVerifiedServiceContext(t *testing.T, serviceName string) context.Context {
	t.Helper()
	cert := takeKeyPackageServiceCertificate(t, serviceName)
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{cert}},
		PeerCertificates: []*x509.Certificate{cert},
	}}})
}

func takeKeyPackageAuthorizedContext(t *testing.T) context.Context {
	t.Helper()
	return metadata.NewIncomingContext(
		takeKeyPackageVerifiedServiceContext(t, "gateway"),
		metadata.Pairs("authorization", "Bearer "+takeKeyAccessToken),
	)
}

func takeKeyPackageFullEvents() []string {
	return []string{
		takeKeyEventValidateToken,
		takeKeyEventGetRoom,
		takeKeyEventAuthorize,
		takeKeyEventReserve,
		takeKeyEventAuthTake,
	}
}

func requireTakeKeyPackageNoRoomCalls(t *testing.T, f *takeKeyPackageFixture) {
	t.Helper()
	require.Empty(t, f.rooms.getRoomCalls)
	require.Empty(t, f.rooms.authorizeCalls)
	require.Empty(t, f.rooms.reserveCalls)
	require.Empty(t, f.auth.takeRequests)
}

func requireTakeKeyPackageAuthRequest(t *testing.T, req *authv1.TakeKeyPackageForRoomRequest) {
	t.Helper()
	require.NotNil(t, req)
	require.Equal(t, takeKeyAccessToken, req.GetAccessToken())
	require.Equal(t, takeKeyRoomID, req.GetRoomId())
	require.Equal(t, takeKeyPeerID, req.GetPeerUserId())
	require.Equal(t, takeKeyDeviceID, req.GetPeerDeviceId())
	require.Equal(t, takeKeyTrustVersion, req.GetPeerTrustVersion())
}

func TestTakeKeyPackageForRoom_OrdersStagesAndReturnsExactResponse(t *testing.T) {
	for _, tc := range []struct {
		name         string
		participants []string
	}{
		{name: "actor first", participants: []string{takeKeyActorID, takeKeyPeerID}},
		{name: "peer first", participants: []string{takeKeyPeerID, takeKeyActorID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			ctx := takeKeyPackageAuthorizedContext(t)
			now := time.Now()
			notBefore := now.Add(-time.Hour)
			notAfter := now.Add(time.Hour)
			wire := []byte("synthetic-opaque-key-package-wire")
			digest := sha256.Sum256(wire)
			reference := bytes.Repeat([]byte{0x33}, 32)
			authResponse := &authv1.TakeKeyPackageForRoomResponse{
				RoomId:       takeKeyRoomID,
				UserId:       takeKeyPeerID,
				DeviceId:     takeKeyDeviceID,
				Reference:    append([]byte(nil), reference...),
				Wire:         append([]byte(nil), wire...),
				WireDigest:   append([]byte(nil), digest[:]...),
				TrustVersion: takeKeyTrustVersion,
				NotBefore:    timestamppb.New(notBefore),
				NotAfter:     timestamppb.New(notAfter),
			}
			f.rooms.getRoom = func(_ context.Context, actorID, roomID string) (*domain.Room, error) {
				require.Equal(t, takeKeyActorID, actorID)
				require.Equal(t, takeKeyRoomID, roomID)
				return takeKeyPackageValidRoom(tc.participants...), nil
			}
			f.rooms.authorize = func(
				_ context.Context,
				actorID, roomID, peerUserID string,
			) (*domain.Room, error) {
				require.Equal(t, takeKeyActorID, actorID)
				require.Equal(t, takeKeyRoomID, roomID)
				require.Equal(t, takeKeyPeerID, peerUserID)
				return takeKeyPackageValidRoom(tc.participants...), nil
			}
			f.rooms.reserve = func(_ context.Context, actorID, peerUserID string) error {
				require.Equal(t, takeKeyActorID, actorID)
				require.Equal(t, takeKeyPeerID, peerUserID)
				return nil
			}
			f.auth.takeKeyPackage = func(
				_ context.Context,
				req *authv1.TakeKeyPackageForRoomRequest,
			) (*authv1.TakeKeyPackageForRoomResponse, error) {
				requireTakeKeyPackageAuthRequest(t, req)
				return authResponse, nil
			}

			resp, err := f.handler.TakeKeyPackageForRoom(ctx, takeKeyPackageRequest())
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Equal(t, takeKeyPackageFullEvents(), f.events)
			require.Len(t, f.auth.validateTokenRequests, 1)
			require.Equal(t, takeKeyAccessToken, f.auth.validateTokenRequests[0].GetToken())
			require.Equal(t, []takeKeyPackageGetRoomCall{{
				actorID: takeKeyActorID,
				roomID:  takeKeyRoomID,
			}}, f.rooms.getRoomCalls)
			require.Equal(t, []takeKeyPackageAuthorizeCall{{
				actorID:    takeKeyActorID,
				roomID:     takeKeyRoomID,
				peerUserID: takeKeyPeerID,
			}}, f.rooms.authorizeCalls)
			require.Equal(t, []takeKeyPackageReserveCall{{
				actorID:    takeKeyActorID,
				peerUserID: takeKeyPeerID,
			}}, f.rooms.reserveCalls)
			require.Len(t, f.auth.takeRequests, 1)
			requireTakeKeyPackageAuthRequest(t, f.auth.takeRequests[0])

			require.Equal(t, takeKeyRoomID, resp.GetRoomId())
			require.Equal(t, takeKeyPeerID, resp.GetUserId())
			require.Equal(t, takeKeyDeviceID, resp.GetDeviceId())
			require.Equal(t, reference, resp.GetReference())
			require.Equal(t, wire, resp.GetWire())
			require.Equal(t, digest[:], resp.GetWireDigest())
			require.Equal(t, takeKeyTrustVersion, resp.GetTrustVersion())
			require.Equal(t, notBefore.Unix(), resp.GetNotBefore().GetSeconds())
			require.Equal(t, int32(notBefore.Nanosecond()), resp.GetNotBefore().GetNanos())
			require.Equal(t, notAfter.Unix(), resp.GetNotAfter().GetSeconds())
			require.Equal(t, int32(notAfter.Nanosecond()), resp.GetNotAfter().GetNanos())

			authResponse.Reference[0] ^= 0xff
			authResponse.Wire[0] ^= 0xff
			authResponse.WireDigest[0] ^= 0xff
			require.Equal(t, reference, resp.GetReference())
			require.Equal(t, wire, resp.GetWire())
			require.Equal(t, digest[:], resp.GetWireDigest())
		})
	}
}

func TestTakeKeyPackageForRoom_RejectsUntrustedOrMisRoledMTLS(t *testing.T) {
	req := takeKeyPackageRequest()
	unverifiedGateway := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{takeKeyPackageServiceCertificate(t, "gateway")},
	}}})
	spoofed := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"x-service-identity", "gateway",
		"x-forwarded-service", "gateway",
		"x-spiffe-id", "spiffe://vault-chat/service/gateway",
	))
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		code    codes.Code
		message string
	}{
		{"missing certificate", context.Background(), codes.Unauthenticated, "RPC peer certificate required"},
		{"plaintext peer", peer.NewContext(context.Background(), &peer.Peer{}), codes.Unauthenticated, "verified RPC certificate required"},
		{"unverified gateway certificate", unverifiedGateway, codes.Unauthenticated, "verified RPC certificate required"},
		{"unknown service certificate", takeKeyPackageVerifiedServiceContext(t, "unknown"), codes.Unauthenticated, "unknown RPC identity"},
		{"spoofed headers without certificate", spoofed, codes.Unauthenticated, "RPC peer certificate required"},
		{"chat certificate", takeKeyPackageVerifiedServiceContext(t, "chat"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"auth certificate", takeKeyPackageVerifiedServiceContext(t, "auth"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"media certificate", takeKeyPackageVerifiedServiceContext(t, "media"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"calls certificate", takeKeyPackageVerifiedServiceContext(t, "calls"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"preview certificate", takeKeyPackageVerifiedServiceContext(t, "preview"), codes.PermissionDenied, "RPC not permitted for this service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			resp, err := f.handler.TakeKeyPackageForRoom(tc.ctx, req)
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			require.Empty(t, f.events)
			require.Empty(t, f.auth.validateTokenRequests)
			requireTakeKeyPackageNoRoomCalls(t, f)
		})
	}
}

func TestTakeKeyPackageForRoom_RejectsInvalidIdentityBeforeRoom(t *testing.T) {
	gatewayContext := func(t *testing.T) context.Context {
		return takeKeyPackageVerifiedServiceContext(t, "gateway")
	}
	authorizedContext := func(t *testing.T) context.Context {
		return takeKeyPackageAuthorizedContext(t)
	}
	for _, tc := range []struct {
		name          string
		ctx           func(*testing.T) context.Context
		validateToken func(*authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error)
		validateCalls int
		code          codes.Code
		message       string
		secret        string
	}{
		{
			name:          "missing authorization credential",
			ctx:           gatewayContext,
			validateCalls: 0,
			code:          codes.Unauthenticated,
			message:       "authentication required",
		},
		{
			name: "malformed authorization credential",
			ctx: func(t *testing.T) context.Context {
				return metadata.NewIncomingContext(
					takeKeyPackageVerifiedServiceContext(t, "gateway"),
					metadata.Pairs("authorization", "Basic private-credential"),
				)
			},
			validateCalls: 0,
			code:          codes.Unauthenticated,
			message:       "authentication required",
			secret:        "private-credential",
		},
		{
			name:          "rejected token",
			ctx:           authorizedContext,
			validateCalls: 1,
			validateToken: func(*authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error) {
				return &authv1.ValidateTokenResponse{Valid: false, UserId: takeKeyActorID}, nil
			},
			code:    codes.Unauthenticated,
			message: "invalid access token",
		},
		{
			name:          "invalid identity",
			ctx:           authorizedContext,
			validateCalls: 1,
			validateToken: func(*authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error) {
				return &authv1.ValidateTokenResponse{Valid: true, UserId: "not-a-uuid"}, nil
			},
			code:    codes.Unauthenticated,
			message: "invalid identity",
		},
		{
			name:          "unauthenticated validation failure sanitized",
			ctx:           authorizedContext,
			validateCalls: 1,
			validateToken: func(*authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error) {
				return nil, status.Error(codes.Unauthenticated, "private identity rejection detail")
			},
			code:    codes.Unauthenticated,
			message: "invalid access token",
			secret:  "private identity rejection detail",
		},
		{
			name:          "unavailable validation failure sanitized",
			ctx:           authorizedContext,
			validateCalls: 1,
			validateToken: func(*authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error) {
				return nil, status.Error(codes.Unavailable, "private auth address")
			},
			code:    codes.Unavailable,
			message: "identity service unavailable",
			secret:  "private auth address",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			if tc.validateToken != nil {
				f.auth.validateToken = func(
					_ context.Context,
					req *authv1.ValidateTokenRequest,
				) (*authv1.ValidateTokenResponse, error) {
					return tc.validateToken(req)
				}
			}
			resp, err := f.handler.TakeKeyPackageForRoom(tc.ctx(t), takeKeyPackageRequest())
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			if tc.secret != "" {
				require.NotContains(t, status.Convert(err).Message(), tc.secret)
			}
			require.Len(t, f.auth.validateTokenRequests, tc.validateCalls)
			if tc.validateCalls == 0 {
				require.Empty(t, f.events)
			} else {
				require.Equal(t, []string{takeKeyEventValidateToken}, f.events)
				require.Equal(t, takeKeyAccessToken, f.auth.validateTokenRequests[0].GetToken())
			}
			requireTakeKeyPackageNoRoomCalls(t, f)
		})
	}
}

func TestTakeKeyPackageForRoom_RejectsInvalidInputsBeforeRoomLookup(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*chatv1.TakeKeyPackageForRoomRequest)
		code    codes.Code
		message string
	}{
		{
			name: "invalid room id",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.RoomId = "not-a-uuid"
			},
			code:    codes.NotFound,
			message: "room not found",
		},
		{
			name: "nil room id",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.RoomId = "00000000-0000-0000-0000-000000000000"
			},
			code:    codes.NotFound,
			message: "room not found",
		},
		{
			name: "noncanonical room id",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.RoomId = strings.ReplaceAll(takeKeyRoomID, "-", "")
			},
			code:    codes.NotFound,
			message: "room not found",
		},
		{
			name: "invalid device id",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.PeerDeviceId = "not-a-uuid"
			},
			code:    codes.InvalidArgument,
			message: "invalid device identifier",
		},
		{
			name: "nil device id",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.PeerDeviceId = "00000000-0000-0000-0000-000000000000"
			},
			code:    codes.InvalidArgument,
			message: "invalid device identifier",
		},
		{
			name: "noncanonical device id",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.PeerDeviceId = strings.ReplaceAll(takeKeyDeviceID, "-", "")
			},
			code:    codes.InvalidArgument,
			message: "invalid device identifier",
		},
		{
			name: "zero trust version",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.PeerTrustVersion = 0
			},
			code:    codes.InvalidArgument,
			message: "invalid peer trust version",
		},
		{
			name: "trust version overflow",
			mutate: func(req *chatv1.TakeKeyPackageForRoomRequest) {
				req.PeerTrustVersion = uint64(1) << 63
			},
			code:    codes.InvalidArgument,
			message: "invalid peer trust version",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := takeKeyPackageRequest()
			tc.mutate(req)
			f := newTakeKeyPackageFixture(t)
			resp, err := f.handler.TakeKeyPackageForRoom(takeKeyPackageAuthorizedContext(t), req)
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			require.Equal(t, []string{takeKeyEventValidateToken}, f.events)
			require.Len(t, f.auth.validateTokenRequests, 1)
			require.Equal(t, takeKeyAccessToken, f.auth.validateTokenRequests[0].GetToken())
			requireTakeKeyPackageNoRoomCalls(t, f)
		})
	}
}

func TestTakeKeyPackageForRoom_RejectsIneligibleRoomAndMembershipBeforeBudget(t *testing.T) {
	membershipIneligible := fmt.Errorf("key package room: %w", service.ErrRoomKeyPackageIneligible)
	privateMembershipDetail := "private membership authorization failure"
	for _, tc := range []struct {
		name           string
		room           *domain.Room
		getErr         error
		authorizeErr   error
		authorizeCalls int
		code           codes.Code
		message        string
		secret         string
	}{
		{
			name:           "absent room",
			getErr:         domain.ErrNotFound,
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name:           "nil room",
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "plain direct room",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.EncryptionMode = domain.Plain
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "channel room",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.Kind = domain.Channel
				room.OwnerID = takeKeyActorID
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "foreign room id",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.ID = takeKeyOtherID
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "foreign participant",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.ParticipantIDs = []string{takeKeyOtherID, takeKeyPeerID}
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "public direct room",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.Private = false
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "duplicate participant pair",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.ParticipantIDs = []string{takeKeyActorID, takeKeyActorID}
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "malformed participant pair",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.ParticipantIDs = []string{takeKeyActorID, "not-a-uuid"}
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name: "three participant pair",
			room: takeKeyPackageRoomWith(func(room *domain.Room) {
				room.ParticipantIDs = []string{takeKeyActorID, takeKeyPeerID, takeKeyOtherID}
			}),
			authorizeCalls: 0,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name:           "membership ineligible",
			room:           takeKeyPackageValidRoom(),
			authorizeErr:   membershipIneligible,
			authorizeCalls: 1,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name:           "membership forbidden",
			room:           takeKeyPackageValidRoom(),
			authorizeErr:   domain.ErrForbidden,
			authorizeCalls: 1,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name:           "membership invalid id",
			room:           takeKeyPackageValidRoom(),
			authorizeErr:   validator.ErrInvalidID,
			authorizeCalls: 1,
			code:           codes.NotFound,
			message:        "room not found",
		},
		{
			name:           "membership unexpected error",
			room:           takeKeyPackageValidRoom(),
			authorizeErr:   errors.New(privateMembershipDetail),
			authorizeCalls: 1,
			code:           codes.Internal,
			message:        "internal error",
			secret:         privateMembershipDetail,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			f.rooms.getRoom = func(context.Context, string, string) (*domain.Room, error) {
				return tc.room, tc.getErr
			}
			if tc.authorizeErr != nil {
				f.rooms.authorize = func(context.Context, string, string, string) (*domain.Room, error) {
					return nil, tc.authorizeErr
				}
			}
			resp, err := f.handler.TakeKeyPackageForRoom(takeKeyPackageAuthorizedContext(t), takeKeyPackageRequest())
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			if tc.secret != "" {
				require.NotContains(t, status.Convert(err).Message(), tc.secret)
			}
			require.Len(t, f.auth.validateTokenRequests, 1)
			require.Equal(t, []takeKeyPackageGetRoomCall{{
				actorID: takeKeyActorID,
				roomID:  takeKeyRoomID,
			}}, f.rooms.getRoomCalls)
			require.Len(t, f.rooms.authorizeCalls, tc.authorizeCalls)
			if tc.authorizeCalls == 1 {
				require.Equal(t, []takeKeyPackageAuthorizeCall{{
					actorID:    takeKeyActorID,
					roomID:     takeKeyRoomID,
					peerUserID: takeKeyPeerID,
				}}, f.rooms.authorizeCalls)
			}
			require.Empty(t, f.rooms.reserveCalls)
			require.Empty(t, f.auth.takeRequests)
			expectedEvents := []string{takeKeyEventValidateToken, takeKeyEventGetRoom}
			if tc.authorizeCalls == 1 {
				expectedEvents = append(expectedEvents, takeKeyEventAuthorize)
			}
			require.Equal(t, expectedEvents, f.events)
		})
	}
}

func TestTakeKeyPackageForRoom_BudgetFailuresStopBeforeAuth(t *testing.T) {
	privateBudgetDetail := "private durable budget repository failure"
	for _, tc := range []struct {
		name    string
		err     error
		code    codes.Code
		message string
		secret  string
	}{
		{
			name:    "budget sentinel",
			err:     domain.ErrKeyPackageTakeBudget,
			code:    codes.ResourceExhausted,
			message: "key package take limit reached",
		},
		{
			name:    "wrapped budget sentinel",
			err:     fmt.Errorf("%s: %w", privateBudgetDetail, domain.ErrKeyPackageTakeBudget),
			code:    codes.ResourceExhausted,
			message: "key package take limit reached",
			secret:  privateBudgetDetail,
		},
		{
			name:    "budget unavailable",
			err:     service.ErrKeyPackageTakeUnavailable,
			code:    codes.Unimplemented,
			message: "key package take unavailable",
		},
		{
			name:    "reserve deadline",
			err:     fmt.Errorf("%s: %w", privateBudgetDetail, context.DeadlineExceeded),
			code:    codes.DeadlineExceeded,
			message: "request timed out",
			secret:  privateBudgetDetail,
		},
		{
			name:    "reserve canceled",
			err:     fmt.Errorf("%s: %w", privateBudgetDetail, context.Canceled),
			code:    codes.Canceled,
			message: "request canceled",
			secret:  privateBudgetDetail,
		},
		{
			name:    "arbitrary repository error",
			err:     errors.New(privateBudgetDetail),
			code:    codes.Internal,
			message: "key package reservation failed",
			secret:  privateBudgetDetail,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			f.rooms.reserve = func(context.Context, string, string) error {
				return tc.err
			}
			resp, err := f.handler.TakeKeyPackageForRoom(takeKeyPackageAuthorizedContext(t), takeKeyPackageRequest())
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			if tc.secret != "" {
				require.NotContains(t, status.Convert(err).Message(), tc.secret)
			}
			require.Len(t, f.auth.validateTokenRequests, 1)
			require.Len(t, f.rooms.getRoomCalls, 1)
			require.Len(t, f.rooms.authorizeCalls, 1)
			require.Equal(t, []takeKeyPackageReserveCall{{
				actorID:    takeKeyActorID,
				peerUserID: takeKeyPeerID,
			}}, f.rooms.reserveCalls)
			require.Empty(t, f.auth.takeRequests)
			require.Equal(t, []string{
				takeKeyEventValidateToken,
				takeKeyEventGetRoom,
				takeKeyEventAuthorize,
				takeKeyEventReserve,
			}, f.events)
		})
	}
}

func TestTakeKeyPackageForRoom_AuthFailuresSanitizeAndDoNotRetry(t *testing.T) {
	privateAuthDetail := "private-auth-detail-must-not-leak"
	for _, tc := range []struct {
		name    string
		err     error
		code    codes.Code
		message string
	}{
		{
			name:    "unauthenticated",
			err:     status.Error(codes.Unauthenticated, privateAuthDetail),
			code:    codes.Unauthenticated,
			message: "invalid access token",
		},
		{
			name:    "permission denied",
			err:     status.Error(codes.PermissionDenied, privateAuthDetail),
			code:    codes.PermissionDenied,
			message: "key package request not permitted",
		},
		{
			name:    "not found",
			err:     status.Error(codes.NotFound, privateAuthDetail),
			code:    codes.NotFound,
			message: "key package unavailable",
		},
		{
			name:    "invalid argument",
			err:     status.Error(codes.InvalidArgument, privateAuthDetail),
			code:    codes.InvalidArgument,
			message: "invalid key package request",
		},
		{
			name:    "failed precondition",
			err:     status.Error(codes.FailedPrecondition, privateAuthDetail),
			code:    codes.FailedPrecondition,
			message: "key package unavailable",
		},
		{
			name:    "resource exhausted",
			err:     status.Error(codes.ResourceExhausted, privateAuthDetail),
			code:    codes.ResourceExhausted,
			message: "key package take limit reached",
		},
		{
			name:    "deadline exceeded status",
			err:     status.Error(codes.DeadlineExceeded, privateAuthDetail),
			code:    codes.DeadlineExceeded,
			message: "key package request timed out",
		},
		{
			name:    "canceled status",
			err:     status.Error(codes.Canceled, privateAuthDetail),
			code:    codes.Canceled,
			message: "request canceled",
		},
		{
			name:    "unavailable",
			err:     status.Error(codes.Unavailable, privateAuthDetail),
			code:    codes.Unavailable,
			message: "identity service unavailable",
		},
		{
			name:    "internal",
			err:     status.Error(codes.Internal, privateAuthDetail),
			code:    codes.Internal,
			message: "key package take failed",
		},
		{
			name:    "unknown",
			err:     status.Error(codes.Unknown, privateAuthDetail),
			code:    codes.Internal,
			message: "key package take failed",
		},
		{
			name:    "context deadline",
			err:     fmt.Errorf("%s: %w", privateAuthDetail, context.DeadlineExceeded),
			code:    codes.DeadlineExceeded,
			message: "identity lookup timed out",
		},
		{
			name:    "context canceled",
			err:     fmt.Errorf("%s: %w", privateAuthDetail, context.Canceled),
			code:    codes.Canceled,
			message: "request canceled",
		},
		{
			name:    "plain error",
			err:     errors.New(privateAuthDetail),
			code:    codes.Internal,
			message: "key package take failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			f.auth.takeKeyPackage = func(
				context.Context,
				*authv1.TakeKeyPackageForRoomRequest,
			) (*authv1.TakeKeyPackageForRoomResponse, error) {
				return nil, tc.err
			}
			resp, err := f.handler.TakeKeyPackageForRoom(takeKeyPackageAuthorizedContext(t), takeKeyPackageRequest())
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			require.NotContains(t, status.Convert(err).Message(), privateAuthDetail)
			require.NotContains(t, err.Error(), privateAuthDetail)
			require.Len(t, f.auth.validateTokenRequests, 1)
			require.Len(t, f.rooms.getRoomCalls, 1)
			require.Len(t, f.rooms.authorizeCalls, 1)
			require.Len(t, f.rooms.reserveCalls, 1)
			require.Len(t, f.auth.takeRequests, 1)
			requireTakeKeyPackageAuthRequest(t, f.auth.takeRequests[0])
			require.Equal(t, takeKeyPackageFullEvents(), f.events)
		})
	}
}

func TestTakeKeyPackageForRoom_RejectsInvalidAuthResponsesWithoutRetry(t *testing.T) {
	now := time.Now()
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(time.Hour)
	wire := []byte("synthetic-opaque-key-package-wire")
	digest := sha256.Sum256(wire)
	reference := bytes.Repeat([]byte{0x33}, 32)
	validResponse := func() *authv1.TakeKeyPackageForRoomResponse {
		return &authv1.TakeKeyPackageForRoomResponse{
			RoomId:       takeKeyRoomID,
			UserId:       takeKeyPeerID,
			DeviceId:     takeKeyDeviceID,
			Reference:    append([]byte(nil), reference...),
			Wire:         append([]byte(nil), wire...),
			WireDigest:   append([]byte(nil), digest[:]...),
			TrustVersion: takeKeyTrustVersion,
			NotBefore:    timestamppb.New(notBefore),
			NotAfter:     timestamppb.New(notAfter),
		}
	}
	for _, tc := range []struct {
		name     string
		response func() *authv1.TakeKeyPackageForRoomResponse
	}{
		{
			name: "nil response",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				return nil
			},
		},
		{
			name: "wrong room id",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.RoomId = takeKeyOtherID
				return resp
			},
		},
		{
			name: "wrong user id",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.UserId = takeKeyOtherID
				return resp
			},
		},
		{
			name: "wrong device id",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.DeviceId = takeKeyOtherDeviceID
				return resp
			},
		},
		{
			name: "wrong trust version",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.TrustVersion = takeKeyTrustVersion + 1
				return resp
			},
		},
		{
			name: "empty reference",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.Reference = nil
				return resp
			},
		},
		{
			name: "short reference",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.Reference = append([]byte(nil), reference[:len(reference)-1]...)
				return resp
			},
		},
		{
			name: "long reference",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.Reference = append(append([]byte(nil), reference...), 0x33)
				return resp
			},
		},
		{
			name: "zero reference",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.Reference = make([]byte, 32)
				return resp
			},
		},
		{
			name: "empty wire",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.Wire = nil
				return resp
			},
		},
		{
			name: "oversized wire",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.Wire = make([]byte, 16385)
				return resp
			},
		},
		{
			name: "short digest",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.WireDigest = append([]byte(nil), digest[:31]...)
				return resp
			},
		},
		{
			name: "wrong digest",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				wrong := digest
				wrong[0] ^= 0xff
				resp.WireDigest = wrong[:]
				return resp
			},
		},
		{
			name: "nil not before",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotBefore = nil
				return resp
			},
		},
		{
			name: "nil not after",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotAfter = nil
				return resp
			},
		},
		{
			name: "invalid not before timestamp",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotBefore = &timestamppb.Timestamp{Seconds: now.Unix(), Nanos: 1_000_000_000}
				return resp
			},
		},
		{
			name: "nonpositive not before timestamp",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotBefore = &timestamppb.Timestamp{Seconds: 0}
				return resp
			},
		},
		{
			name: "future not before",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotBefore = timestamppb.New(now.Add(time.Hour))
				return resp
			},
		},
		{
			name: "past not after",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotAfter = timestamppb.New(now.Add(-time.Hour))
				return resp
			},
		},
		{
			name: "invalid not after timestamp",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotAfter = &timestamppb.Timestamp{Seconds: now.Unix(), Nanos: -1}
				return resp
			},
		},
		{
			name: "nonpositive not after timestamp",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotAfter = &timestamppb.Timestamp{Seconds: 0}
				return resp
			},
		},
		{
			name: "lifetime over 28 days",
			response: func() *authv1.TakeKeyPackageForRoomResponse {
				resp := validResponse()
				resp.NotBefore = timestamppb.New(now.Add(-time.Hour))
				resp.NotAfter = timestamppb.New(now.Add(28*24*time.Hour + time.Hour))
				return resp
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTakeKeyPackageFixture(t)
			f.auth.takeKeyPackage = func(
				context.Context,
				*authv1.TakeKeyPackageForRoomRequest,
			) (*authv1.TakeKeyPackageForRoomResponse, error) {
				return tc.response(), nil
			}
			resp, err := f.handler.TakeKeyPackageForRoom(takeKeyPackageAuthorizedContext(t), takeKeyPackageRequest())
			require.Nil(t, resp)
			require.Equal(t, codes.Internal, status.Code(err))
			require.Equal(t, "invalid key package response", status.Convert(err).Message())
			require.Len(t, f.auth.validateTokenRequests, 1)
			require.Len(t, f.rooms.getRoomCalls, 1)
			require.Len(t, f.rooms.authorizeCalls, 1)
			require.Len(t, f.rooms.reserveCalls, 1)
			require.Len(t, f.auth.takeRequests, 1)
			requireTakeKeyPackageAuthRequest(t, f.auth.takeRequests[0])
			require.Equal(t, takeKeyPackageFullEvents(), f.events)
		})
	}
}
