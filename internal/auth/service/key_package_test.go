package service_test

import (
	"bytes"
	"context"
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

var keyPackagePublishedAt = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type keyPackageTakeCall struct {
	userID, deviceID string
	trustVersion     uint64
}

type fakeKeyPackageRepository struct {
	calls     []domain.KeyPackage
	takeCalls []keyPackageTakeCall
	publish   func(context.Context, *domain.KeyPackage) (*domain.KeyPackage, error)
	take      func(context.Context, string, string, uint64) (*domain.KeyPackage, error)
}

func (f *fakeKeyPackageRepository) PublishKeyPackage(ctx context.Context, keyPackage *domain.KeyPackage) (*domain.KeyPackage, error) {
	if keyPackage != nil {
		call := *keyPackage
		call.Reference = append([]byte(nil), keyPackage.Reference...)
		call.Wire = append([]byte(nil), keyPackage.Wire...)
		f.calls = append(f.calls, call)
	}
	if f.publish != nil {
		return f.publish(ctx, keyPackage)
	}
	if keyPackage == nil {
		return nil, errors.New("nil key package")
	}
	digest := sha256.Sum256(keyPackage.Wire)
	return &domain.KeyPackage{
		UserID:       keyPackage.UserID,
		DeviceID:     keyPackage.DeviceID,
		Reference:    append([]byte(nil), keyPackage.Reference...),
		WireDigest:   digest[:],
		Wire:         append([]byte(nil), keyPackage.Wire...),
		TrustVersion: keyPackage.TrustVersion,
		NotBefore:    keyPackage.NotBefore,
		NotAfter:     keyPackage.NotAfter,
		PublishedAt:  keyPackagePublishedAt,
	}, nil
}

func (f *fakeKeyPackageRepository) TakeKeyPackage(
	ctx context.Context,
	userID, deviceID string,
	trustVersion uint64,
) (*domain.KeyPackage, error) {
	f.takeCalls = append(f.takeCalls, keyPackageTakeCall{userID: userID, deviceID: deviceID, trustVersion: trustVersion})
	if f.take != nil {
		return f.take(ctx, userID, deviceID, trustVersion)
	}
	return nil, errors.New("unexpected key package take call")
}

type keyPackageServiceFixture struct {
	keyPackages *fakeKeyPackageRepository
	sessions    *mocks.MockSessionRepository
	tokens      *mocks.MockTokenManager
	svc         *service.Service
}

func newKeyPackageService(t *testing.T, keyPackages *fakeKeyPackageRepository) keyPackageServiceFixture {
	t.Helper()
	sessions := mocks.NewMockSessionRepository(t)
	tokens := mocks.NewMockTokenManager(t)
	var options []service.Option
	if keyPackages != nil {
		options = append(options, service.WithKeyPackages(keyPackages))
	}
	svc, err := service.NewService(
		mocks.NewMockUserRepository(t), sessions,
		service.NewArgon2idHasher(fastParams), tokens, slog.Default(), options...,
	)
	require.NoError(t, err)
	return keyPackageServiceFixture{
		keyPackages: keyPackages, sessions: sessions, tokens: tokens, svc: svc,
	}
}

func (fx keyPackageServiceFixture) expectAccessN(times int) {
	fx.tokens.EXPECT().Validate("access").Return(&jwt.Claims{
		UserID: deviceUserID, SessionID: deviceSessionID, TokenType: jwt.AccessToken,
	}, nil).Times(times)
	fx.sessions.EXPECT().ActiveFamily(mock.Anything, deviceUserID, deviceSessionID).Return(deviceLoginID, nil).Times(times)
}

func keyPackageInput() (string, []byte, []byte, uint64, time.Time, time.Time) {
	reference := bytes.Repeat([]byte{0x11}, validator.KeyPackageReferenceSize)
	wire := []byte("opaque-mls-key-package-wire")
	notBefore := time.Date(2030, 1, 1, 0, 0, 0, 123456789, time.UTC)
	notAfter := notBefore.Add(48 * time.Hour)
	return deviceID, reference, wire, 2, notBefore, notAfter
}

func TestService_PublishKeyPackage(t *testing.T) {
	ctx := context.Background()

	t.Run("binds publication to the token owner and strips wire", func(t *testing.T) {
		repo := &fakeKeyPackageRepository{}
		fx := newKeyPackageService(t, repo)
		fx.expectAccessN(1)
		deviceID, reference, wire, version, notBefore, notAfter := keyPackageInput()

		published, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, wire, version, notBefore, notAfter)
		require.NoError(t, err)
		require.NotNil(t, published)
		require.Len(t, repo.calls, 1)

		call := repo.calls[0]
		require.Equal(t, deviceUserID, call.UserID)
		require.Equal(t, deviceID, call.DeviceID)
		require.Equal(t, reference, call.Reference)
		require.Equal(t, wire, call.Wire)
		require.Equal(t, version, call.TrustVersion)
		require.Equal(t, notBefore.UTC().Truncate(time.Microsecond), call.NotBefore)
		require.Equal(t, notAfter.UTC().Truncate(time.Microsecond), call.NotAfter)

		digest := sha256.Sum256(wire)
		require.Equal(t, deviceUserID, published.UserID)
		require.Equal(t, deviceID, published.DeviceID)
		require.Equal(t, reference, published.Reference)
		require.Equal(t, digest[:], published.WireDigest)
		require.Equal(t, version, published.TrustVersion)
		require.Equal(t, keyPackagePublishedAt, published.PublishedAt)
		require.Empty(t, published.Wire, "service must not propagate opaque wire")
	})

	t.Run("rejects unauthenticated and invalid inputs before storage", func(t *testing.T) {
		t.Run("invalid token", func(t *testing.T) {
			repo := &fakeKeyPackageRepository{}
			fx := newKeyPackageService(t, repo)
			fx.tokens.EXPECT().Validate("bad").Return(nil, errors.New("signature invalid"))
			_, err := fx.svc.PublishKeyPackage(ctx, "bad", "not-a-device", nil, nil, 0, time.Time{}, time.Time{})
			require.ErrorIs(t, err, service.ErrInvalidToken)
			require.Empty(t, repo.calls)
		})

		for name, tc := range map[string]struct {
			mutate func(*string, *[]byte, *[]byte, *uint64, *time.Time, *time.Time)
		}{
			"non-canonical device id": {
				mutate: func(device *string, _ *[]byte, _ *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
					*device = "00000000-0000-4000-8000-0000000000AA"
				},
			},
			"malformed device id": {
				mutate: func(device *string, _ *[]byte, _ *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
					*device = "not-a-device"
				},
			},
			"zero reference": {mutate: func(_ *string, ref *[]byte, _ *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
				*ref = make([]byte, validator.KeyPackageReferenceSize)
			}},
			"short reference": {
				mutate: func(_ *string, ref *[]byte, _ *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
					*ref = (*ref)[:validator.KeyPackageReferenceSize-1]
				},
			},
			"oversized reference": {
				mutate: func(_ *string, ref *[]byte, _ *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
					*ref = append(*ref, 0)
				},
			},
			"empty wire": {
				mutate: func(_ *string, _ *[]byte, wire *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
					*wire = nil
				},
			},
			"oversized wire": {
				mutate: func(_ *string, _ *[]byte, wire *[]byte, _ *uint64, _ *time.Time, _ *time.Time) {
					*wire = make([]byte, validator.MaxKeyPackageWireBytes+1)
				},
			},
			"zero trust version": {
				mutate: func(_ *string, _ *[]byte, _ *[]byte, version *uint64, _ *time.Time, _ *time.Time) {
					*version = 0
				},
			},
			"oversized trust version": {
				mutate: func(_ *string, _ *[]byte, _ *[]byte, version *uint64, _ *time.Time, _ *time.Time) {
					*version = ^uint64(0)
				},
			},
			"zero not_before": {
				mutate: func(_ *string, _ *[]byte, _ *[]byte, _ *uint64, notBefore *time.Time, _ *time.Time) {
					*notBefore = time.Time{}
				},
			},
			"reversed lifetime": {
				mutate: func(_ *string, _ *[]byte, _ *[]byte, _ *uint64, notBefore, notAfter *time.Time) {
					*notBefore = notAfter.Add(time.Second)
				},
			},
			"lifetime too long": {
				mutate: func(_ *string, _ *[]byte, _ *[]byte, _ *uint64, _, notAfter *time.Time) {
					*notAfter = notAfter.Add(validator.MaxKeyPackageLifetime)
				},
			},
		} {
			t.Run(name, func(t *testing.T) {
				repo := &fakeKeyPackageRepository{}
				fx := newKeyPackageService(t, repo)
				fx.expectAccessN(1)
				deviceID, reference, wire, version, notBefore, notAfter := keyPackageInput()
				tc.mutate(&deviceID, &reference, &wire, &version, &notBefore, &notAfter)
				_, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, wire, version, notBefore, notAfter)
				require.ErrorIs(t, err, validator.ErrInvalidKeyPackage)
				require.Empty(t, repo.calls)
			})
		}
	})

	t.Run("maps repository errors and preserves dependency failures", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
			want error
		}{
			{"stale trust version", repository.ErrKeyPackageStale, service.ErrKeyPackageStale},
			{"conflict", repository.ErrKeyPackageConflict, service.ErrKeyPackageConflict},
			{"publication budget", repository.ErrKeyPackagePublicationBudget, service.ErrKeyPackageBudget},
			{"eligible package limit", repository.ErrKeyPackageLimit, service.ErrKeyPackageLimit},
			{"foreign or missing device", repository.ErrDeviceNotFound, service.ErrDeviceNotFound},
			{"revoked device", repository.ErrDeviceRevoked, service.ErrDeviceRevoked},
			{"missing device trust", repository.ErrDeviceTrustNotFound, service.ErrDeviceTrustNotFound},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := &fakeKeyPackageRepository{publish: func(context.Context, *domain.KeyPackage) (*domain.KeyPackage, error) {
					return nil, tc.err
				}}
				fx := newKeyPackageService(t, repo)
				fx.expectAccessN(1)
				deviceID, reference, wire, version, notBefore, notAfter := keyPackageInput()
				published, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, wire, version, notBefore, notAfter)
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, published)
				require.Len(t, repo.calls, 1)
				require.Equal(t, deviceUserID, repo.calls[0].UserID)
			})
		}

		down := errors.New("connection refused")
		repo := &fakeKeyPackageRepository{publish: func(context.Context, *domain.KeyPackage) (*domain.KeyPackage, error) {
			return nil, down
		}}
		fx := newKeyPackageService(t, repo)
		fx.expectAccessN(1)
		deviceID, reference, wire, version, notBefore, notAfter := keyPackageInput()
		_, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, wire, version, notBefore, notAfter)
		require.ErrorIs(t, err, down)
		require.NotErrorIs(t, err, service.ErrKeyPackageConflict)
		require.NotErrorIs(t, err, service.ErrKeyPackageStale)
	})

	t.Run("idempotent retry returns same metadata and conflict is rejected", func(t *testing.T) {
		var stored *domain.KeyPackage
		repo := &fakeKeyPackageRepository{publish: func(_ context.Context, keyPackage *domain.KeyPackage) (*domain.KeyPackage, error) {
			if stored == nil {
				digest := sha256.Sum256(keyPackage.Wire)
				stored = &domain.KeyPackage{
					UserID:       keyPackage.UserID,
					DeviceID:     keyPackage.DeviceID,
					Reference:    append([]byte(nil), keyPackage.Reference...),
					WireDigest:   digest[:],
					Wire:         append([]byte(nil), keyPackage.Wire...),
					TrustVersion: keyPackage.TrustVersion,
					NotBefore:    keyPackage.NotBefore,
					NotAfter:     keyPackage.NotAfter,
					PublishedAt:  keyPackagePublishedAt,
				}
			} else if !bytes.Equal(stored.Reference, keyPackage.Reference) ||
				!bytes.Equal(stored.Wire, keyPackage.Wire) ||
				stored.TrustVersion != keyPackage.TrustVersion ||
				!stored.NotBefore.Equal(keyPackage.NotBefore) ||
				!stored.NotAfter.Equal(keyPackage.NotAfter) {
				return nil, repository.ErrKeyPackageConflict
			}
			result := *stored
			result.Reference = append([]byte(nil), stored.Reference...)
			result.WireDigest = append([]byte(nil), stored.WireDigest...)
			result.Wire = append([]byte(nil), stored.Wire...)
			return &result, nil
		}}
		fx := newKeyPackageService(t, repo)
		fx.expectAccessN(3)
		deviceID, reference, wire, version, notBefore, notAfter := keyPackageInput()

		first, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, wire, version, notBefore, notAfter)
		require.NoError(t, err)
		second, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, wire, version, notBefore, notAfter)
		require.NoError(t, err)
		require.Equal(t, first, second)
		require.Empty(t, first.Wire)
		require.Empty(t, second.Wire)

		conflictWire := append([]byte(nil), wire...)
		conflictWire[0] ^= 0xff
		third, err := fx.svc.PublishKeyPackage(ctx, "access", deviceID, reference, conflictWire, version, notBefore, notAfter)
		require.ErrorIs(t, err, service.ErrKeyPackageConflict)
		require.Nil(t, third)
		require.Len(t, repo.calls, 3)
	})
}

func TestService_PublishKeyPackage_Unavailable(t *testing.T) {
	fx := newKeyPackageService(t, nil)
	fx.expectAccessN(1)
	deviceID, reference, wire, version, notBefore, notAfter := keyPackageInput()
	published, err := fx.svc.PublishKeyPackage(context.Background(), "access", deviceID, reference, wire, version, notBefore, notAfter)
	require.ErrorIs(t, err, service.ErrKeyPackageUnavailable)
	require.Nil(t, published)
}
