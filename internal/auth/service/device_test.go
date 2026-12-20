package service_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const (
	deviceUserID      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	deviceOtherUserID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	deviceSessionID   = "11111111-1111-4111-8111-111111111111"
	deviceOtherSID    = "55555555-5555-4555-8555-555555555555"
	deviceLoginID     = "22222222-2222-4222-8222-222222222222"
	deviceOtherLogin  = "66666666-6666-4666-8666-666666666666"
	deviceID          = "33333333-3333-4333-8333-333333333333"
	deviceOtherID     = "44444444-4444-4444-8444-444444444444"
)

type fakeDeviceRepository struct {
	createErr    error
	completeErr  error
	getErr       error
	revokeErr    error
	publishErr   error
	trustErr     error
	expiresAt    time.Time
	device       *domain.Device
	trust        *domain.DeviceTrust
	created      []domain.DeviceChallenge
	completed    []domain.DeviceEnrollment
	gotUser      string
	gotDevice    string
	revokedUser  string
	revokedDev   string
	published    []domain.DeviceTrust
	gotTrustUser string
}

func (f *fakeDeviceRepository) CreateDeviceChallenge(_ context.Context, c *domain.DeviceChallenge) (time.Time, error) {
	f.created = append(f.created, *c)
	if f.createErr != nil {
		return time.Time{}, f.createErr
	}
	return f.expiresAt, nil
}

func (f *fakeDeviceRepository) CompleteDeviceEnrollment(_ context.Context, e *domain.DeviceEnrollment) (*domain.Device, error) {
	f.completed = append(f.completed, *e)
	if f.completeErr != nil {
		return nil, f.completeErr
	}
	if f.device != nil {
		return f.device, nil
	}
	return &domain.Device{
		UserID: e.UserID, DeviceID: e.DeviceID, Algorithm: validator.DeviceAlgorithmEd25519,
		PublicKey: append([]byte(nil), e.PublicKey...), EnrolledSessionID: e.SessionID, EnrolledAt: time.Unix(1, 0).UTC(),
	}, nil
}

func (f *fakeDeviceRepository) GetDevice(_ context.Context, userID, deviceID string) (*domain.Device, error) {
	f.gotUser, f.gotDevice = userID, deviceID
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.device != nil {
		return f.device, nil
	}
	return &domain.Device{
		UserID: userID, DeviceID: deviceID, Algorithm: validator.DeviceAlgorithmEd25519,
		PublicKey: bytes.Repeat([]byte{3}, validator.DevicePublicKeySize), EnrolledAt: time.Unix(1, 0).UTC(),
	}, nil
}

func (f *fakeDeviceRepository) RevokeDevice(_ context.Context, userID, deviceID string) error {
	f.revokedUser, f.revokedDev = userID, deviceID
	return f.revokeErr
}

func (f *fakeDeviceRepository) PublishDeviceTrust(_ context.Context, state *domain.DeviceTrust) (*domain.DeviceTrust, error) {
	f.published = append(f.published, *state)
	if f.publishErr != nil {
		return nil, f.publishErr
	}
	if f.trust != nil {
		return f.trust, nil
	}
	return &domain.DeviceTrust{
		UserID: state.UserID, Version: state.Version, ListWire: append([]byte(nil), state.ListWire...),
		LinkWire: append([]byte(nil), state.LinkWire...), UpdatedAt: time.Unix(1, 0).UTC(),
	}, nil
}

func (f *fakeDeviceRepository) GetDeviceTrust(_ context.Context, userID string) (*domain.DeviceTrust, error) {
	f.gotTrustUser = userID
	if f.trustErr != nil {
		return nil, f.trustErr
	}
	if f.trust != nil {
		return f.trust, nil
	}
	return &domain.DeviceTrust{
		UserID: userID, Version: 1, ListWire: []byte("opaque-list"), UpdatedAt: time.Unix(1, 0).UTC(),
	}, nil
}

type deviceServiceFixture struct {
	devices  *fakeDeviceRepository
	sessions *mocks.MockSessionRepository
	tokens   *mocks.MockTokenManager
	svc      *service.Service
}

func newDeviceService(t *testing.T, devices *fakeDeviceRepository) deviceServiceFixture {
	t.Helper()
	sessions := mocks.NewMockSessionRepository(t)
	tokens := mocks.NewMockTokenManager(t)
	var options []service.Option
	if devices != nil {
		options = append(options, service.WithDevices(devices))
	}
	svc, err := service.NewService(
		mocks.NewMockUserRepository(t), sessions,
		service.NewArgon2idHasher(fastParams), tokens, slog.Default(), options...,
	)
	require.NoError(t, err)
	return deviceServiceFixture{devices: devices, sessions: sessions, tokens: tokens, svc: svc}
}

func (fx deviceServiceFixture) expectAccess(token, sessionID, login string) {
	fx.expectAccessN(token, sessionID, login, 1)
}

func (fx deviceServiceFixture) expectAccessN(token, sessionID, login string, times int) {
	fx.tokens.EXPECT().Validate(token).Return(&jwt.Claims{
		UserID: deviceUserID, SessionID: sessionID, TokenType: jwt.AccessToken,
	}, nil).Times(times)
	fx.sessions.EXPECT().ActiveFamily(mock.Anything, deviceUserID, sessionID).Return(login, nil).Times(times)
}

func testDeviceKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
}

func devicePublicKey(key ed25519.PrivateKey) []byte {
	return append([]byte(nil), key.Public().(ed25519.PublicKey)...)
}

func signedDeviceProof(t *testing.T, key ed25519.PrivateKey, audience, userID, deviceID string, challenge []byte) []byte {
	t.Helper()
	statement, err := validator.CanonicalDeviceEnrollmentStatement(audience, userID, deviceID, challenge, devicePublicKey(key))
	require.NoError(t, err)
	return ed25519.Sign(key, statement)
}

func TestBeginDeviceEnrollment(t *testing.T) {
	ctx := context.Background()
	key := testDeviceKey()
	publicKey := devicePublicKey(key)
	expiresAt := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	t.Run("issues a random challenge and stores only its hash", func(t *testing.T) {
		devices := &fakeDeviceRepository{expiresAt: expiresAt}
		fx := newDeviceService(t, devices)
		fx.expectAccessN("access", deviceSessionID, deviceLoginID, 2)

		first, err := fx.svc.BeginDeviceEnrollment(ctx, "access", deviceID, publicKey)
		require.NoError(t, err)
		second, err := fx.svc.BeginDeviceEnrollment(ctx, "access", deviceID, publicKey)
		require.NoError(t, err)

		require.Len(t, first.Challenge, validator.DeviceChallengeSize)
		require.NotEqual(t, first.Challenge, second.Challenge)
		require.Equal(t, expiresAt, first.ExpiresAt)
		require.Equal(t, validator.DeviceEnrollmentAudience, first.Audience)
		require.Len(t, devices.created, 2)
		for i, want := range []*service.DeviceEnrollmentChallenge{first, second} {
			stored := devices.created[i]
			require.Equal(t, deviceUserID, stored.UserID)
			require.Equal(t, deviceLoginID, stored.SessionID)
			require.Equal(t, deviceID, stored.DeviceID)
			require.Equal(t, publicKey, stored.PublicKey)
			require.Equal(t, validator.DeviceEnrollmentAudience, stored.Audience)
			require.Len(t, stored.ChallengeHash, 32)
			digest := sha256.Sum256(want.Challenge)
			require.Equal(t, digest[:], stored.ChallengeHash)
			require.False(t, bytes.Contains(stored.ChallengeHash, want.Challenge))
		}
	})

	t.Run("checks the access token before the input", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.tokens.EXPECT().Validate("bad").Return(nil, errors.New("signature invalid"))
		_, err := fx.svc.BeginDeviceEnrollment(ctx, "bad", "not-a-device", nil)
		require.ErrorIs(t, err, service.ErrInvalidToken)

		fx.tokens.EXPECT().Validate("refresh").Return(&jwt.Claims{
			UserID: deviceUserID, ID: deviceSessionID, TokenType: jwt.RefreshToken,
		}, nil)
		_, err = fx.svc.BeginDeviceEnrollment(ctx, "refresh", deviceID, publicKey)
		require.ErrorIs(t, err, service.ErrInvalidToken)

		_, err = fx.svc.BeginDeviceEnrollment(ctx, "", deviceID, publicKey)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		_, err = fx.svc.BeginDeviceEnrollment(ctx, string(bytes.Repeat([]byte{'a'}, validator.MaxDeviceAccessTokenLength+1)), deviceID, publicKey)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		require.Empty(t, devices.created)
	})

	t.Run("rejects inactive sessions and malformed token subjects", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.tokens.EXPECT().Validate("revoked").Return(&jwt.Claims{
			UserID: deviceUserID, SessionID: deviceSessionID, TokenType: jwt.AccessToken,
		}, nil)
		fx.sessions.EXPECT().ActiveFamily(mock.Anything, deviceUserID, deviceSessionID).Return("", nil)
		_, err := fx.svc.BeginDeviceEnrollment(ctx, "revoked", deviceID, publicKey)
		require.ErrorIs(t, err, service.ErrInvalidToken)

		fx.tokens.EXPECT().Validate("subject").Return(&jwt.Claims{
			UserID: "not-a-uuid", SessionID: deviceSessionID, TokenType: jwt.AccessToken,
		}, nil)
		fx.sessions.EXPECT().ActiveFamily(mock.Anything, "not-a-uuid", deviceSessionID).Return(deviceLoginID, nil)
		_, err = fx.svc.BeginDeviceEnrollment(ctx, "subject", deviceID, publicKey)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		require.Empty(t, devices.created)
	})

	t.Run("rejects malformed and oversized inputs", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccessN("access", deviceSessionID, deviceLoginID, 6)
		for _, tc := range []struct {
			deviceID string
			key      []byte
		}{
			{"", publicKey},
			{"not-a-uuid", publicKey},
			{"00000000-0000-0000-0000-000000000000", publicKey},
			{deviceID, nil},
			{deviceID, publicKey[:31]},
			{deviceID, append(append([]byte(nil), publicKey...), 0)},
		} {
			_, err := fx.svc.BeginDeviceEnrollment(ctx, "access", tc.deviceID, tc.key)
			require.Error(t, err)
		}
		require.Empty(t, devices.created)
	})

	t.Run("maps session revocation and dependency failures", func(t *testing.T) {
		devices := &fakeDeviceRepository{createErr: repository.ErrSessionRevoked}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err := fx.svc.BeginDeviceEnrollment(ctx, "access", deviceID, publicKey)
		require.ErrorIs(t, err, service.ErrInvalidToken)

		down := errors.New("connection refused")
		devices.createErr = down
		fx.expectAccess("access2", deviceSessionID, deviceLoginID)
		_, err = fx.svc.BeginDeviceEnrollment(ctx, "access2", deviceID, publicKey)
		require.ErrorIs(t, err, down)
	})
}

func TestBeginDeviceEnrollment_Unavailable(t *testing.T) {
	fx := newDeviceService(t, nil)
	fx.expectAccess("access", deviceSessionID, deviceLoginID)
	_, err := fx.svc.BeginDeviceEnrollment(context.Background(), "access", deviceID, devicePublicKey(testDeviceKey()))
	require.ErrorIs(t, err, service.ErrDeviceUnavailable)
}

func TestCompleteDeviceEnrollment(t *testing.T) {
	ctx := context.Background()
	key := testDeviceKey()
	publicKey := devicePublicKey(key)
	challenge := bytes.Repeat([]byte{0x66}, validator.DeviceChallengeSize)
	signature := signedDeviceProof(t, key, validator.DeviceEnrollmentAudience, deviceUserID, deviceID, challenge)

	t.Run("verifies the bound statement and forwards the challenge hash", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)

		device, err := fx.svc.CompleteDeviceEnrollment(ctx, "access", deviceID, publicKey, challenge, signature)
		require.NoError(t, err)
		require.Equal(t, deviceID, device.DeviceID)
		require.Equal(t, deviceUserID, device.UserID)
		require.Len(t, devices.completed, 1)
		got := devices.completed[0]
		require.Equal(t, deviceUserID, got.UserID)
		require.Equal(t, deviceLoginID, got.SessionID)
		require.Equal(t, deviceID, got.DeviceID)
		require.Equal(t, publicKey, got.PublicKey)
		require.Equal(t, validator.DeviceEnrollmentAudience, got.Audience)
		digest := sha256.Sum256(challenge)
		require.Equal(t, digest[:], got.ChallengeHash)
	})

	t.Run("rejects signatures bound to another user", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		otherSig := signedDeviceProof(t, key, validator.DeviceEnrollmentAudience, deviceOtherUserID, deviceID, challenge)
		_, err := fx.svc.CompleteDeviceEnrollment(ctx, "access", deviceID, publicKey, challenge, otherSig)
		require.ErrorIs(t, err, service.ErrDeviceEnrollmentInvalid)
		require.Empty(t, devices.completed)
	})

	t.Run("rejects signatures bound to another audience device or challenge", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccessN("access", deviceSessionID, deviceLoginID, 3)
		badAudience := signedDeviceProof(t, key, "other-audience", deviceUserID, deviceID, challenge)
		badDevice := signedDeviceProof(t, key, validator.DeviceEnrollmentAudience, deviceUserID, deviceOtherID, challenge)
		badChallenge := signedDeviceProof(t, key, validator.DeviceEnrollmentAudience, deviceUserID, deviceID, bytes.Repeat([]byte{0x99}, validator.DeviceChallengeSize))
		for _, sig := range [][]byte{badAudience, badDevice, badChallenge} {
			_, err := fx.svc.CompleteDeviceEnrollment(ctx, "access", deviceID, publicKey, challenge, sig)
			require.ErrorIs(t, err, service.ErrDeviceEnrollmentInvalid)
		}
		require.Empty(t, devices.completed)
	})

	t.Run("passes the authenticated login to enforce session binding", func(t *testing.T) {
		devices := &fakeDeviceRepository{completeErr: repository.ErrDeviceChallengeInvalid}
		fx := newDeviceService(t, devices)
		fx.expectAccess("other-session", deviceOtherSID, deviceOtherLogin)
		_, err := fx.svc.CompleteDeviceEnrollment(ctx, "other-session", deviceID, publicKey, challenge, signature)
		require.ErrorIs(t, err, service.ErrDeviceEnrollmentInvalid)
		require.Len(t, devices.completed, 1)
		require.Equal(t, deviceOtherLogin, devices.completed[0].SessionID)
	})

	t.Run("rejects malformed and oversized inputs", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccessN("access", deviceSessionID, deviceLoginID, 7)
		validSig := signature
		cases := []struct {
			deviceID                        string
			publicKey, challenge, signature []byte
		}{
			{"not-a-device", publicKey, challenge, validSig},
			{deviceID, nil, challenge, validSig},
			{deviceID, publicKey[:31], challenge, validSig},
			{deviceID, publicKey, challenge[:31], validSig},
			{deviceID, publicKey, challenge, nil},
			{deviceID, publicKey, challenge, validSig[:63]},
			{deviceID, publicKey, challenge, append(append([]byte(nil), validSig...), 0)},
		}
		for _, tc := range cases {
			_, err := fx.svc.CompleteDeviceEnrollment(ctx, "access", tc.deviceID, tc.publicKey, tc.challenge, tc.signature)
			require.Error(t, err)
			require.NotErrorIs(t, err, service.ErrDeviceEnrollmentInvalid)
		}
		require.Empty(t, devices.completed)
	})

	t.Run("rejects unauthenticated requests before input validation", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		_, err := fx.svc.CompleteDeviceEnrollment(ctx, "", "not-a-device", nil, nil, nil)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		_, err = fx.svc.CompleteDeviceEnrollment(ctx, string(bytes.Repeat([]byte{'a'}, validator.MaxDeviceAccessTokenLength+1)), deviceID, publicKey, challenge, signature)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		require.Empty(t, devices.completed)
	})

	t.Run("maps conflicts revocation limits and retries", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
			want error
		}{
			{"same request retry", nil, nil},
			{"conflicting key", repository.ErrDeviceKeyConflict, service.ErrDeviceKeyConflict},
			{"revoked", repository.ErrDeviceRevoked, service.ErrDeviceRevoked},
			{"limit", repository.ErrDeviceLimit, service.ErrDeviceLimit},
			{"challenge invalid or replayed", repository.ErrDeviceChallengeInvalid, service.ErrDeviceEnrollmentInvalid},
			{"session revoked", repository.ErrSessionRevoked, service.ErrInvalidToken},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				devices := &fakeDeviceRepository{completeErr: tc.err}
				fx := newDeviceService(t, devices)
				fx.expectAccess("access", deviceSessionID, deviceLoginID)
				device, err := fx.svc.CompleteDeviceEnrollment(ctx, "access", deviceID, publicKey, challenge, signature)
				if tc.want == nil {
					require.NoError(t, err)
					require.NotNil(t, device)
					return
				}
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, device)
			})
		}
	})

	t.Run("wraps dependency failures without turning them into enrollment errors", func(t *testing.T) {
		down := errors.New("connection refused")
		devices := &fakeDeviceRepository{completeErr: down}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err := fx.svc.CompleteDeviceEnrollment(ctx, "access", deviceID, publicKey, challenge, signature)
		require.ErrorIs(t, err, down)
		require.NotErrorIs(t, err, service.ErrDeviceEnrollmentInvalid)
		require.NotErrorIs(t, err, service.ErrDeviceKeyConflict)
	})
}

func TestCompleteDeviceEnrollment_Unavailable(t *testing.T) {
	key := testDeviceKey()
	challenge := bytes.Repeat([]byte{0x77}, validator.DeviceChallengeSize)
	signature := signedDeviceProof(t, key, validator.DeviceEnrollmentAudience, deviceUserID, deviceID, challenge)
	fx := newDeviceService(t, nil)
	fx.expectAccess("access", deviceSessionID, deviceLoginID)
	_, err := fx.svc.CompleteDeviceEnrollment(context.Background(), "access", deviceID, devicePublicKey(key), challenge, signature)
	require.ErrorIs(t, err, service.ErrDeviceUnavailable)
}

func TestGetDevice(t *testing.T) {
	ctx := context.Background()
	t.Run("returns only the caller's canonical device", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		device, err := fx.svc.GetDevice(ctx, "access", "33333333-3333-4333-8333-333333333333")
		require.NoError(t, err)
		require.Equal(t, deviceUserID, device.UserID)
		require.Equal(t, deviceID, device.DeviceID)
		require.Equal(t, deviceUserID, devices.gotUser)
		require.Equal(t, deviceID, devices.gotDevice)
	})

	t.Run("rejects unauthenticated malformed and missing devices", func(t *testing.T) {
		devices := &fakeDeviceRepository{getErr: repository.ErrDeviceNotFound}
		fx := newDeviceService(t, devices)
		_, err := fx.svc.GetDevice(ctx, "", deviceID)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err = fx.svc.GetDevice(ctx, "access", "not-a-device")
		require.ErrorIs(t, err, validator.ErrInvalidDeviceID)
		require.Empty(t, devices.gotDevice)
		fx.expectAccess("access2", deviceSessionID, deviceLoginID)
		_, err = fx.svc.GetDevice(ctx, "access2", deviceID)
		require.ErrorIs(t, err, service.ErrDeviceNotFound)
		require.Equal(t, deviceID, devices.gotDevice)
	})

	t.Run("wraps dependency failures", func(t *testing.T) {
		down := errors.New("connection refused")
		devices := &fakeDeviceRepository{getErr: down}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err := fx.svc.GetDevice(ctx, "access", deviceID)
		require.ErrorIs(t, err, down)
	})
}

func TestGetDevice_Unavailable(t *testing.T) {
	fx := newDeviceService(t, nil)
	fx.expectAccess("access", deviceSessionID, deviceLoginID)
	_, err := fx.svc.GetDevice(context.Background(), "access", deviceID)
	require.ErrorIs(t, err, service.ErrDeviceUnavailable)
}

func TestRevokeDevice(t *testing.T) {
	ctx := context.Background()
	t.Run("revokes only the caller's device", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		require.NoError(t, fx.svc.RevokeDevice(ctx, "access", deviceID))
		require.Equal(t, deviceUserID, devices.revokedUser)
		require.Equal(t, deviceID, devices.revokedDev)
	})

	t.Run("rejects unauthenticated malformed and foreign devices", func(t *testing.T) {
		devices := &fakeDeviceRepository{revokeErr: repository.ErrDeviceNotFound}
		fx := newDeviceService(t, devices)
		require.ErrorIs(t, fx.svc.RevokeDevice(ctx, "", deviceID), service.ErrInvalidToken)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		require.ErrorIs(t, fx.svc.RevokeDevice(ctx, "access", "not-a-device"), validator.ErrInvalidDeviceID)
		fx.expectAccess("access2", deviceSessionID, deviceLoginID)
		require.ErrorIs(t, fx.svc.RevokeDevice(ctx, "access2", deviceID), service.ErrDeviceNotFound)
	})

	t.Run("wraps dependency failures", func(t *testing.T) {
		down := errors.New("connection refused")
		devices := &fakeDeviceRepository{revokeErr: down}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		require.ErrorIs(t, fx.svc.RevokeDevice(ctx, "access", deviceID), down)
	})
}

func TestRevokeDevice_Unavailable(t *testing.T) {
	fx := newDeviceService(t, nil)
	fx.expectAccess("access", deviceSessionID, deviceLoginID)
	require.ErrorIs(t, fx.svc.RevokeDevice(context.Background(), "access", deviceID), service.ErrDeviceUnavailable)
}

func TestPublishDeviceTrust(t *testing.T) {
	ctx := context.Background()
	t.Run("binds publication to the token owner", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		state, err := fx.svc.PublishDeviceTrust(ctx, "access", 1, []byte("opaque-list"), nil)
		require.NoError(t, err)
		require.Equal(t, deviceUserID, state.UserID)
		require.Len(t, devices.published, 1)
		require.Equal(t, deviceUserID, devices.published[0].UserID)
		require.Equal(t, []byte("opaque-list"), devices.published[0].ListWire)
	})

	t.Run("rejects invalid input before storage", func(t *testing.T) {
		for name, input := range map[string]struct {
			version uint64
			list    []byte
			link    []byte
		}{
			"zero version":   {version: 0, list: []byte("list")},
			"empty list":     {version: 1},
			"oversized list": {version: 1, list: make([]byte, validator.MaxDeviceTrustWireBytes+1)},
			"bootstrap link": {version: 1, list: []byte("list"), link: []byte("link")},
		} {
			t.Run(name, func(t *testing.T) {
				devices := &fakeDeviceRepository{}
				fx := newDeviceService(t, devices)
				fx.expectAccess("access", deviceSessionID, deviceLoginID)
				_, err := fx.svc.PublishDeviceTrust(ctx, "access", input.version, input.list, input.link)
				require.ErrorIs(t, err, validator.ErrInvalidDeviceTrust)
				require.Empty(t, devices.published)
			})
		}
	})

	t.Run("maps conflicts and preserves outages", func(t *testing.T) {
		devices := &fakeDeviceRepository{publishErr: repository.ErrDeviceTrustConflict}
		fx := newDeviceService(t, devices)
		_, err := fx.svc.PublishDeviceTrust(ctx, "", 1, []byte("list"), nil)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err = fx.svc.PublishDeviceTrust(ctx, "access", 1, []byte("list"), nil)
		require.ErrorIs(t, err, service.ErrDeviceTrustConflict)

		down := errors.New("connection refused")
		devices = &fakeDeviceRepository{publishErr: down}
		fx = newDeviceService(t, devices)
		fx.expectAccess("access2", deviceSessionID, deviceLoginID)
		_, err = fx.svc.PublishDeviceTrust(ctx, "access2", 1, []byte("list"), nil)
		require.ErrorIs(t, err, down)
		require.NotErrorIs(t, err, service.ErrDeviceTrustConflict)
	})
}

func TestPublishDeviceTrust_Unavailable(t *testing.T) {
	fx := newDeviceService(t, nil)
	fx.expectAccess("access", deviceSessionID, deviceLoginID)
	_, err := fx.svc.PublishDeviceTrust(context.Background(), "access", 1, []byte("list"), nil)
	require.ErrorIs(t, err, service.ErrDeviceUnavailable)
}

func TestGetDeviceTrust(t *testing.T) {
	ctx := context.Background()
	t.Run("allows an authenticated caller to read another user", func(t *testing.T) {
		devices := &fakeDeviceRepository{}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		state, err := fx.svc.GetDeviceTrust(ctx, "access", deviceOtherUserID)
		require.NoError(t, err)
		require.Equal(t, deviceOtherUserID, state.UserID)
		require.Equal(t, deviceOtherUserID, devices.gotTrustUser)
	})

	t.Run("rejects unauthenticated malformed and missing states", func(t *testing.T) {
		devices := &fakeDeviceRepository{trustErr: repository.ErrDeviceTrustNotFound}
		fx := newDeviceService(t, devices)
		_, err := fx.svc.GetDeviceTrust(ctx, "", deviceOtherUserID)
		require.ErrorIs(t, err, service.ErrInvalidToken)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err = fx.svc.GetDeviceTrust(ctx, "access", "not-a-user")
		require.ErrorIs(t, err, validator.ErrInvalidUserID)
		require.Empty(t, devices.gotTrustUser)
		fx.expectAccess("access2", deviceSessionID, deviceLoginID)
		_, err = fx.svc.GetDeviceTrust(ctx, "access2", deviceOtherUserID)
		require.ErrorIs(t, err, service.ErrDeviceTrustNotFound)
	})

	t.Run("wraps dependency failures", func(t *testing.T) {
		down := errors.New("connection refused")
		devices := &fakeDeviceRepository{trustErr: down}
		fx := newDeviceService(t, devices)
		fx.expectAccess("access", deviceSessionID, deviceLoginID)
		_, err := fx.svc.GetDeviceTrust(ctx, "access", deviceOtherUserID)
		require.ErrorIs(t, err, down)
		require.NotErrorIs(t, err, service.ErrDeviceTrustNotFound)
	})
}

func TestGetDeviceTrust_Unavailable(t *testing.T) {
	fx := newDeviceService(t, nil)
	fx.expectAccess("access", deviceSessionID, deviceLoginID)
	_, err := fx.svc.GetDeviceTrust(context.Background(), "access", deviceOtherUserID)
	require.ErrorIs(t, err, service.ErrDeviceUnavailable)
}
