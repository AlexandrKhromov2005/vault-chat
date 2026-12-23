package handler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

type keyPackageTakeHandlerService struct {
	*mocks.MockAuthService
	take func(
		ctx context.Context,
		accessToken, roomID, peerUserID, peerDeviceID string,
		peerTrustVersion uint64,
	) (*domain.KeyPackage, error)
}

func (s *keyPackageTakeHandlerService) TakeKeyPackageForRoom(
	ctx context.Context,
	accessToken, roomID, peerUserID, peerDeviceID string,
	peerTrustVersion uint64,
) (*domain.KeyPackage, error) {
	if s.take == nil {
		return nil, errors.New("unexpected take call")
	}
	return s.take(ctx, accessToken, roomID, peerUserID, peerDeviceID, peerTrustVersion)
}

func newKeyPackageTakeHandler(
	t *testing.T,
	take func(
		ctx context.Context,
		accessToken, roomID, peerUserID, peerDeviceID string,
		peerTrustVersion uint64,
	) (*domain.KeyPackage, error),
) *handler.AuthGRPCHandler {
	t.Helper()
	return handler.NewAuthGRPCHandler(&keyPackageTakeHandlerService{
		MockAuthService: mocks.NewMockAuthService(t),
		take:            take,
	})
}

func takeKeyPackageHandlerRequest() (*authv1.TakeKeyPackageForRoomRequest, []byte, time.Time, time.Time) {
	wire := []byte("opaque-consumed-key-package-wire")
	notBefore := time.Date(2030, 1, 1, 0, 0, 0, 123456000, time.UTC)
	notAfter := notBefore.Add(48 * time.Hour)
	return &authv1.TakeKeyPackageForRoomRequest{
		AccessToken:      "never-return-this-access-token",
		RoomId:           "77777777-7777-4777-8777-777777777777",
		PeerUserId:       "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		PeerDeviceId:     "44444444-4444-4444-8444-444444444444",
		PeerTrustVersion: 4,
	}, wire, notBefore, notAfter
}

func serviceIdentityCertificate(t *testing.T, service string) *x509.Certificate {
	t.Helper()
	u, err := url.Parse("spiffe://vault-chat/service/" + service)
	require.NoError(t, err)
	return &x509.Certificate{URIs: []*url.URL{u}}
}

func verifiedServiceContext(t *testing.T, service string) context.Context {
	t.Helper()
	cert := serviceIdentityCertificate(t, service)
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		VerifiedChains:   [][]*x509.Certificate{{cert}},
		PeerCertificates: []*x509.Certificate{cert},
	}}})
}

func TestAuthGRPCHandler_TakeKeyPackageForRoom_ReturnsExactMetadata(t *testing.T) {
	ctx := verifiedServiceContext(t, "chat")
	req, wire, notBefore, notAfter := takeKeyPackageHandlerRequest()
	digest := sha256.Sum256(wire)
	consumedAt := time.Date(2026, 12, 23, 12, 1, 0, 0, time.UTC)
	publishedAt := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	var (
		calls           int
		gotToken        string
		gotRoomID       string
		gotPeerUserID   string
		gotPeerDevice   string
		gotTrustVersion uint64
	)
	h := newKeyPackageTakeHandler(t, func(
		_ context.Context,
		accessToken, roomID, peerUserID, peerDeviceID string,
		peerTrustVersion uint64,
	) (*domain.KeyPackage, error) {
		calls++
		gotToken = accessToken
		gotRoomID = roomID
		gotPeerUserID = peerUserID
		gotPeerDevice = peerDeviceID
		gotTrustVersion = peerTrustVersion
		return &domain.KeyPackage{
			UserID:       peerUserID,
			DeviceID:     peerDeviceID,
			Reference:    append([]byte(nil), bytes.Repeat([]byte{0x33}, validator.KeyPackageReferenceSize)...),
			WireDigest:   append([]byte(nil), digest[:]...),
			Wire:         append([]byte(nil), wire...),
			TrustVersion: peerTrustVersion,
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			PublishedAt:  publishedAt,
			ConsumedAt:   &consumedAt,
		}, nil
	})

	resp, err := h.TakeKeyPackageForRoom(ctx, req)
	require.NoError(t, err)
	require.Equal(t, 1, calls, "service must be called exactly once")
	require.Equal(t, req.GetAccessToken(), gotToken)
	require.Equal(t, req.GetRoomId(), gotRoomID)
	require.Equal(t, req.GetPeerUserId(), gotPeerUserID)
	require.Equal(t, req.GetPeerDeviceId(), gotPeerDevice)
	require.Equal(t, req.GetPeerTrustVersion(), gotTrustVersion)

	require.Equal(t, req.GetRoomId(), resp.GetRoomId())
	require.Equal(t, req.GetPeerUserId(), resp.GetUserId())
	require.Equal(t, req.GetPeerDeviceId(), resp.GetDeviceId())
	require.Equal(t, bytes.Repeat([]byte{0x33}, validator.KeyPackageReferenceSize), resp.GetReference())
	require.Equal(t, wire, resp.GetWire())
	require.Equal(t, digest[:], resp.GetWireDigest())
	require.Equal(t, req.GetPeerTrustVersion(), resp.GetTrustVersion())
	require.Equal(t, notBefore.Unix(), resp.GetNotBefore().GetSeconds())
	require.Equal(t, int32(notBefore.Nanosecond()), resp.GetNotBefore().GetNanos())
	require.Equal(t, notAfter.Unix(), resp.GetNotAfter().GetSeconds())
	require.Equal(t, int32(notAfter.Nanosecond()), resp.GetNotAfter().GetNanos())
}

func TestAuthGRPCHandler_TakeKeyPackageForRoom_RejectsUntrustedCallersBeforeService(t *testing.T) {
	req, _, _, _ := takeKeyPackageHandlerRequest()
	unverifiedChat := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{serviceIdentityCertificate(t, "chat")},
	}}})
	spoofedHeaders := metadata.Pairs(
		"x-service-identity", "chat",
		"x-forwarded-service", "chat",
		"x-spiffe-id", "spiffe://vault-chat/service/chat",
	)

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		code    codes.Code
		message string
	}{
		{"missing certificate", context.Background(), codes.Unauthenticated, "RPC peer certificate required"},
		{"plaintext peer", peer.NewContext(context.Background(), &peer.Peer{}), codes.Unauthenticated, "verified RPC certificate required"},
		{"unverified chat certificate", unverifiedChat, codes.Unauthenticated, "verified RPC certificate required"},
		{"gateway certificate", verifiedServiceContext(t, "gateway"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"media certificate", verifiedServiceContext(t, "media"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"calls certificate", verifiedServiceContext(t, "calls"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"auth certificate", verifiedServiceContext(t, "auth"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"preview certificate", verifiedServiceContext(t, "preview"), codes.PermissionDenied, "RPC not permitted for this service"},
		{"spoofed headers without certificate", metadata.NewIncomingContext(context.Background(), spoofedHeaders), codes.Unauthenticated, "RPC peer certificate required"},
		{"spoofed headers with gateway certificate", metadata.NewIncomingContext(verifiedServiceContext(t, "gateway"), spoofedHeaders), codes.PermissionDenied, "RPC not permitted for this service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := newKeyPackageTakeHandler(t, func(
				context.Context, string, string, string, string, uint64,
			) (*domain.KeyPackage, error) {
				called = true
				return &domain.KeyPackage{}, nil
			})
			resp, err := h.TakeKeyPackageForRoom(tc.ctx, req)
			require.Nil(t, resp)
			require.Equal(t, tc.code, status.Code(err))
			require.Equal(t, tc.message, status.Convert(err).Message())
			require.False(t, called)
		})
	}
}
