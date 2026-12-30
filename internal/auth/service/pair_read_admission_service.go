package service

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

type pairReadAdmissionRepository interface {
	ReadPairDelivery(context.Context, repository.PairAdmissionScope, [32]byte, [64]byte) (pairdelivery.ReadResponse, error)
}

func (a *PairDeliveryAdmission) Read(ctx context.Context, req pairdelivery.ReadRequest) (pairdelivery.ReadResponse, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "chat"); e != nil {
		return pairdelivery.ReadResponse{}, e
	}
	if req.Intent.Operation != pairdelivery.Read || req.Intent.Role != pairdelivery.Recipient || pairdelivery.ValidateChallengeIntent(req.Intent) != nil || req.Nonce == ([32]byte{}) || req.Signature == ([64]byte{}) {
		return pairdelivery.ReadResponse{}, ErrPairDeliveryAdmissionInvalid
	}
	scope, e := a.scope(ctx, req.AccessToken, req.Room, req.Intent)
	if e != nil {
		return pairdelivery.ReadResponse{}, e
	}
	store, ok := a.store.(pairReadAdmissionRepository)
	if !ok {
		return pairdelivery.ReadResponse{}, ErrPairDeliveryAdmissionUnavailable
	}
	out, e := store.ReadPairDelivery(ctx, scope, req.Nonce, req.Signature)
	if e != nil {
		return pairdelivery.ReadResponse{}, pairDeliveryAdapterError(e)
	}
	i := scope.Intent
	if pairdelivery.ValidateReadResponse(out, req.Intent, i.Room, i.OwnerUser, i.RecipientUser) != nil {
		return pairdelivery.ReadResponse{}, ErrPairDeliveryAdmissionUnavailable
	}
	m, e := validator.BuildPairManifest(validator.PairManifestScope{Binding: i.Binding, Room: i.Room, Group: i.Group, OwnerUser: i.OwnerUser, OwnerDevice: i.OwnerDevice, RecipientUser: i.RecipientUser, RecipientDevice: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust, Epoch: out.Epoch, Reference: i.Reference, WireDigest: out.KPWireDigest}, out.Artifacts.Commit, out.Artifacts.Welcome, out.Artifacts.Tree)
	if e != nil {
		return pairdelivery.ReadResponse{}, ErrPairDeliveryAdmissionUnavailable
	}
	digest, e := validator.PairManifestDigest(m)
	if e != nil || digest != i.Manifest {
		return pairdelivery.ReadResponse{}, ErrPairDeliveryAdmissionUnavailable
	}
	return out, nil
}
