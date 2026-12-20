package handler

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
)

func deviceResponse(device *domain.Device) *authv1.Device {
	if device == nil {
		return nil
	}
	resp := &authv1.Device{
		DeviceId:   device.DeviceID,
		PublicKey:  append([]byte(nil), device.PublicKey...),
		Algorithm:  device.Algorithm,
		EnrolledAt: timestamppb.New(device.EnrolledAt),
	}
	if device.RevokedAt != nil {
		resp.RevokedAt = timestamppb.New(*device.RevokedAt)
	}
	return resp
}

// BeginDeviceEnrollment issues a single-use enrollment challenge without
// revealing any key material.
func (h *AuthGRPCHandler) BeginDeviceEnrollment(
	ctx context.Context,
	req *authv1.BeginDeviceEnrollmentRequest,
) (*authv1.BeginDeviceEnrollmentResponse, error) {
	challenge, err := h.svc.BeginDeviceEnrollment(ctx, req.GetAccessToken(), req.GetDeviceId(), req.GetPublicKey())
	if err != nil {
		return nil, toStatus(err)
	}
	if challenge == nil || len(challenge.Challenge) == 0 {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.BeginDeviceEnrollmentResponse{
		Challenge: append([]byte(nil), challenge.Challenge...),
		ExpiresAt: timestamppb.New(challenge.ExpiresAt),
		Audience:  challenge.Audience,
	}, nil
}

// CompleteDeviceEnrollment verifies the enrolled device proof and returns the
// durable device record.
func (h *AuthGRPCHandler) CompleteDeviceEnrollment(
	ctx context.Context,
	req *authv1.CompleteDeviceEnrollmentRequest,
) (*authv1.CompleteDeviceEnrollmentResponse, error) {
	device, err := h.svc.CompleteDeviceEnrollment(ctx, req.GetAccessToken(), req.GetDeviceId(),
		req.GetPublicKey(), req.GetChallenge(), req.GetSignature())
	if err != nil {
		return nil, toStatus(err)
	}
	resp := deviceResponse(device)
	if resp == nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.CompleteDeviceEnrollmentResponse{Device: resp}, nil
}

// GetDevice returns one device record owned by the caller.
func (h *AuthGRPCHandler) GetDevice(ctx context.Context, req *authv1.GetDeviceRequest) (*authv1.GetDeviceResponse, error) {
	device, err := h.svc.GetDevice(ctx, req.GetAccessToken(), req.GetDeviceId())
	if err != nil {
		return nil, toStatus(err)
	}
	resp := deviceResponse(device)
	if resp == nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.GetDeviceResponse{Device: resp}, nil
}

// RevokeDevice permanently revokes one device record owned by the caller.
func (h *AuthGRPCHandler) RevokeDevice(ctx context.Context, req *authv1.RevokeDeviceRequest) (*authv1.RevokeDeviceResponse, error) {
	if err := h.svc.RevokeDevice(ctx, req.GetAccessToken(), req.GetDeviceId()); err != nil {
		return nil, toStatus(err)
	}
	return &authv1.RevokeDeviceResponse{}, nil
}

func deviceTrustResponse(state *domain.DeviceTrust) *authv1.DeviceTrust {
	if state == nil {
		return nil
	}
	return &authv1.DeviceTrust{
		UserId: state.UserID, Version: state.Version,
		ListWire: append([]byte(nil), state.ListWire...), LinkWire: append([]byte(nil), state.LinkWire...),
		UpdatedAt: timestamppb.New(state.UpdatedAt),
	}
}

// PublishDeviceTrust stores opaque wire for the authenticated owner.
func (h *AuthGRPCHandler) PublishDeviceTrust(
	ctx context.Context,
	req *authv1.PublishDeviceTrustRequest,
) (*authv1.PublishDeviceTrustResponse, error) {
	state, err := h.svc.PublishDeviceTrust(ctx, req.GetAccessToken(), req.GetVersion(), req.GetListWire(), req.GetLinkWire())
	if err != nil {
		return nil, toStatus(err)
	}
	resp := deviceTrustResponse(state)
	if resp == nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.PublishDeviceTrustResponse{Trust: resp}, nil
}

// GetDeviceTrust returns opaque state to an authenticated caller.
func (h *AuthGRPCHandler) GetDeviceTrust(
	ctx context.Context,
	req *authv1.GetDeviceTrustRequest,
) (*authv1.GetDeviceTrustResponse, error) {
	state, err := h.svc.GetDeviceTrust(ctx, req.GetAccessToken(), req.GetUserId())
	if err != nil {
		return nil, toStatus(err)
	}
	resp := deviceTrustResponse(state)
	if resp == nil {
		return nil, status.Error(codes.Internal, "internal error")
	}
	return &authv1.GetDeviceTrustResponse{Trust: resp}, nil
}
