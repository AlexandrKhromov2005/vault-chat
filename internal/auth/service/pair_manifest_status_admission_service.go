package service

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

type pairOwnerManifestRepository interface {
	ObserveOwnerManifest(context.Context, repository.PairAdmissionScope, [32]byte, [64]byte) (pairdelivery.ManifestObservation, error)
}

// ObserveOwnerManifest is the unmounted typed Auth adapter. Chat must
// independently derive current direct-room participants for every invocation;
// Auth still verifies original bearer, active family and registered proof.
func (a *PairDeliveryAdmission) ObserveOwnerManifest(ctx context.Context, req pairdelivery.OwnerManifestStatusRequest) (pairdelivery.ManifestObservation, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "chat"); err != nil {
		return pairdelivery.ManifestObservation{}, err
	}
	if req.Intent.Operation != pairdelivery.ManifestStatus || req.Intent.Role != pairdelivery.Owner ||
		pairdelivery.ValidateChallengeIntent(req.Intent) != nil || req.Nonce == ([32]byte{}) || req.Signature == ([64]byte{}) {
		return pairdelivery.ManifestObservation{}, ErrPairDeliveryAdmissionInvalid
	}
	scope, err := a.scope(ctx, req.AccessToken, req.Room, req.Intent)
	if err != nil {
		return pairdelivery.ManifestObservation{}, err
	}
	store, ok := a.store.(pairOwnerManifestRepository)
	if !ok {
		return pairdelivery.ManifestObservation{}, ErrPairDeliveryAdmissionUnavailable
	}
	out, err := store.ObserveOwnerManifest(ctx, scope, req.Nonce, req.Signature)
	if err != nil {
		return pairdelivery.ManifestObservation{}, pairDeliveryAdapterError(err)
	}
	i := scope.Intent
	if pairdelivery.ValidateManifestObservation(out, req.Intent, i.Room, i.OwnerUser, i.RecipientUser) != nil {
		return pairdelivery.ManifestObservation{}, ErrPairDeliveryAdmissionUnavailable
	}
	return out, nil
}
