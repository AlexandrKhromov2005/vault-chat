package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const (
	keyPackageTakeRoomID       = "77777777-7777-4777-8777-777777777777"
	keyPackageTakeTrustVersion = uint64(4)
)

func keyPackageTakeInput() (reference, wire []byte, notBefore, notAfter time.Time) {
	reference = bytes.Repeat([]byte{0x44}, validator.KeyPackageReferenceSize)
	wire = []byte("opaque-consumed-mls-key-package-wire")
	notBefore = time.Date(2030, 1, 1, 0, 0, 0, 123456000, time.UTC)
	notAfter = notBefore.Add(48 * time.Hour)
	return reference, wire, notBefore, notAfter
}

func validTakenKeyPackage(
	reference, wire []byte,
	userID, deviceID string,
	trustVersion uint64,
	notBefore, notAfter time.Time,
) *domain.KeyPackage {
	digest := sha256.Sum256(wire)
	consumedAt := time.Date(2026, 12, 23, 12, 1, 0, 0, time.UTC)
	return &domain.KeyPackage{
		UserID:       userID,
		DeviceID:     deviceID,
		Reference:    append([]byte(nil), reference...),
		WireDigest:   append([]byte(nil), digest[:]...),
		Wire:         append([]byte(nil), wire...),
		TrustVersion: trustVersion,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		PublishedAt:  keyPackagePublishedAt,
		ConsumedAt:   &consumedAt,
	}
}

func TestService_TakeKeyPackageForRoom(t *testing.T) {
	ctx := context.Background()

	t.Run("returns exact consumed metadata for the canonical peer", func(t *testing.T) {
		reference, wire, notBefore, notAfter := keyPackageTakeInput()
		expected := validTakenKeyPackage(
			reference, wire, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion, notBefore, notAfter,
		)
		repo := &fakeKeyPackageRepository{take: func(
			_ context.Context,
			userID, deviceID string,
			trustVersion uint64,
		) (*domain.KeyPackage, error) {
			require.Equal(t, deviceOtherUserID, userID)
			require.Equal(t, deviceOtherID, deviceID)
			require.Equal(t, keyPackageTakeTrustVersion, trustVersion)
			return expected, nil
		}}
		fx := newKeyPackageService(t, repo)
		fx.expectAccessN(1)

		taken, err := fx.svc.TakeKeyPackageForRoom(
			ctx, "access", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
		)
		require.NoError(t, err)
		require.NotNil(t, taken)
		require.Equal(t, expected.UserID, taken.UserID)
		require.Equal(t, expected.DeviceID, taken.DeviceID)
		require.Equal(t, reference, taken.Reference)
		require.Equal(t, wire, taken.Wire)
		require.Equal(t, expected.WireDigest, taken.WireDigest)
		require.Equal(t, keyPackageTakeTrustVersion, taken.TrustVersion)
		require.True(t, taken.NotBefore.Equal(notBefore))
		require.True(t, taken.NotAfter.Equal(notAfter))
		require.Equal(t, expected.PublishedAt, taken.PublishedAt)
		require.NotNil(t, taken.ConsumedAt)
		require.Equal(t, *expected.ConsumedAt, *taken.ConsumedAt)
		require.Len(t, repo.takeCalls, 1)
		require.Equal(t, keyPackageTakeCall{
			userID:       deviceOtherUserID,
			deviceID:     deviceOtherID,
			trustVersion: keyPackageTakeTrustVersion,
		}, repo.takeCalls[0])
	})

	t.Run("rejects invalid actors and inputs before repository", func(t *testing.T) {
		t.Run("invalid token", func(t *testing.T) {
			repo := &fakeKeyPackageRepository{}
			fx := newKeyPackageService(t, repo)
			fx.tokens.EXPECT().Validate("bad").Return(nil, errors.New("signature invalid"))
			_, err := fx.svc.TakeKeyPackageForRoom(
				ctx, "bad", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
			)
			require.ErrorIs(t, err, service.ErrInvalidToken)
			_, err = fx.svc.TakeKeyPackageForRoom(
				ctx, "", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
			)
			require.ErrorIs(t, err, service.ErrInvalidToken)
			require.Empty(t, repo.takeCalls)
		})

		t.Run("malformed actor subject", func(t *testing.T) {
			repo := &fakeKeyPackageRepository{}
			fx := newKeyPackageService(t, repo)
			fx.tokens.EXPECT().Validate("subject").Return(&jwt.Claims{
				UserID: "not-a-uuid", SessionID: deviceSessionID, TokenType: jwt.AccessToken,
			}, nil)
			fx.sessions.EXPECT().ActiveFamily(ctx, "not-a-uuid", deviceSessionID).Return(deviceLoginID, nil)
			_, err := fx.svc.TakeKeyPackageForRoom(
				ctx, "subject", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
			)
			require.ErrorIs(t, err, service.ErrInvalidToken)
			require.Empty(t, repo.takeCalls)
		})

		for _, tc := range []struct {
			name                         string
			roomID, peerUserID, deviceID string
			trustVersion                 uint64
		}{
			{"actor as peer", keyPackageTakeRoomID, deviceUserID, deviceOtherID, keyPackageTakeTrustVersion},
			{"malformed room", "bad", deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion},
			{"non-canonical room", strings.ToUpper("a7777777-7777-4777-8777-777777777777"), deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion},
			{"malformed peer user", keyPackageTakeRoomID, "bad", deviceOtherID, keyPackageTakeTrustVersion},
			{"non-canonical peer user", keyPackageTakeRoomID, strings.ToUpper(deviceOtherUserID), deviceOtherID, keyPackageTakeTrustVersion},
			{"malformed peer device", keyPackageTakeRoomID, deviceOtherUserID, "bad", keyPackageTakeTrustVersion},
			{"non-canonical peer device", keyPackageTakeRoomID, deviceOtherUserID, strings.ToUpper("a4444444-4444-4444-8444-444444444444"), keyPackageTakeTrustVersion},
			{"zero trust version", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, 0},
			{"oversized trust version", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, ^uint64(0)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := &fakeKeyPackageRepository{}
				fx := newKeyPackageService(t, repo)
				fx.expectAccessN(1)
				_, err := fx.svc.TakeKeyPackageForRoom(
					ctx, "access", tc.roomID, tc.peerUserID, tc.deviceID, tc.trustVersion,
				)
				require.ErrorIs(t, err, validator.ErrInvalidKeyPackage)
				require.Empty(t, repo.takeCalls)
			})
		}
	})

	t.Run("rejects invalid repository results without retrying", func(t *testing.T) {
		reference, wire, notBefore, notAfter := keyPackageTakeInput()
		valid := func() *domain.KeyPackage {
			return validTakenKeyPackage(
				reference, wire, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion, notBefore, notAfter,
			)
		}

		for _, tc := range []struct {
			name   string
			mutate func(*domain.KeyPackage)
		}{
			{"foreign user", func(p *domain.KeyPackage) { p.UserID = deviceUserID }},
			{"wrong device", func(p *domain.KeyPackage) { p.DeviceID = deviceID }},
			{"wrong trust version", func(p *domain.KeyPackage) { p.TrustVersion++ }},
			{"missing consumed timestamp", func(p *domain.KeyPackage) { p.ConsumedAt = nil }},
			{"zero reference", func(p *domain.KeyPackage) {
				p.Reference = make([]byte, validator.KeyPackageReferenceSize)
			}},
			{"short reference", func(p *domain.KeyPackage) {
				p.Reference = p.Reference[:validator.KeyPackageReferenceSize-1]
			}},
			{"short digest", func(p *domain.KeyPackage) {
				p.WireDigest = p.WireDigest[:sha256.Size-1]
			}},
			{"mismatched digest", func(p *domain.KeyPackage) {
				p.WireDigest = append([]byte(nil), p.WireDigest...)
				p.WireDigest[0] ^= 0xff
			}},
			{"empty wire", func(p *domain.KeyPackage) { p.Wire = nil }},
			{"oversized wire", func(p *domain.KeyPackage) {
				p.Wire = make([]byte, validator.MaxKeyPackageWireBytes+1)
			}},
			{"reversed lifetime", func(p *domain.KeyPackage) { p.NotBefore = p.NotAfter }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := &fakeKeyPackageRepository{take: func(
					context.Context, string, string, uint64,
				) (*domain.KeyPackage, error) {
					p := valid()
					tc.mutate(p)
					return p, nil
				}}
				fx := newKeyPackageService(t, repo)
				fx.expectAccessN(1)
				taken, err := fx.svc.TakeKeyPackageForRoom(
					ctx, "access", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
				)
				require.Nil(t, taken)
				require.Error(t, err)
				require.Len(t, repo.takeCalls, 1, "must not retry after invalid repository result")
			})
		}

		t.Run("nil package", func(t *testing.T) {
			repo := &fakeKeyPackageRepository{take: func(
				context.Context, string, string, uint64,
			) (*domain.KeyPackage, error) {
				return nil, nil
			}}
			fx := newKeyPackageService(t, repo)
			fx.expectAccessN(1)
			taken, err := fx.svc.TakeKeyPackageForRoom(
				ctx, "access", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
			)
			require.Nil(t, taken)
			require.Error(t, err)
			require.Len(t, repo.takeCalls, 1)
		})
	})

	t.Run("maps missing or stale targets without retrying", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"not found", repository.ErrKeyPackageNotFound},
			{"device not found", repository.ErrDeviceNotFound},
			{"revoked device", repository.ErrDeviceRevoked},
			{"missing device trust", repository.ErrDeviceTrustNotFound},
			{"stale trust version", repository.ErrKeyPackageStale},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := &fakeKeyPackageRepository{take: func(
					context.Context, string, string, uint64,
				) (*domain.KeyPackage, error) {
					return nil, tc.err
				}}
				fx := newKeyPackageService(t, repo)
				fx.expectAccessN(1)
				taken, err := fx.svc.TakeKeyPackageForRoom(
					ctx, "access", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
				)
				require.Nil(t, taken)
				require.ErrorIs(t, err, service.ErrKeyPackageNotFound)
				require.Len(t, repo.takeCalls, 1)
			})
		}
	})

	t.Run("wraps unexpected repository failure without retrying", func(t *testing.T) {
		down := errors.New("connection refused")
		repo := &fakeKeyPackageRepository{take: func(
			context.Context, string, string, uint64,
		) (*domain.KeyPackage, error) {
			return nil, down
		}}
		fx := newKeyPackageService(t, repo)
		fx.expectAccessN(1)
		taken, err := fx.svc.TakeKeyPackageForRoom(
			ctx, "access", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
		)
		require.Nil(t, taken)
		require.ErrorIs(t, err, down)
		require.NotErrorIs(t, err, service.ErrKeyPackageNotFound)
		require.Len(t, repo.takeCalls, 1)
	})

	t.Run("requires take-capable repository", func(t *testing.T) {
		fx := newKeyPackageService(t, nil)
		fx.expectAccessN(1)
		taken, err := fx.svc.TakeKeyPackageForRoom(
			ctx, "access", keyPackageTakeRoomID, deviceOtherUserID, deviceOtherID, keyPackageTakeTrustVersion,
		)
		require.Nil(t, taken)
		require.ErrorIs(t, err, service.ErrKeyPackageTakeUnavailable)
	})
}
