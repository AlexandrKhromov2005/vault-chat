package service

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

type pairPublishAdmissionRepository interface {
	PublishPairDelivery(context.Context, repository.PairAdmissionScope, [32]byte, [64]byte, pairdelivery.PublishArtifacts) (pairdelivery.PublishReceipt, error)
}

// Publish verifies pinned Chat, original JWT, canonical owner role and current
// device proof. Receipt is immutable persisted opaque metadata, not epoch
// admission, client native-state acceptance or delivery ACK.
func (a *PairDeliveryAdmission) Publish(ctx context.Context, req pairdelivery.PublishRequest) (pairdelivery.PublishReceipt, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "chat"); e != nil {
		return pairdelivery.PublishReceipt{}, e
	}
	if req.Intent.Operation != pairdelivery.Publish || req.Intent.Role != pairdelivery.Owner || pairdelivery.ValidateChallengeIntent(req.Intent) != nil || pairdelivery.ValidatePublishArtifacts(req.Artifacts) != nil || req.Nonce == ([32]byte{}) || req.Signature == ([64]byte{}) {
		return pairdelivery.PublishReceipt{}, ErrPairDeliveryAdmissionInvalid
	}
	scope, e := a.scope(ctx, req.AccessToken, req.Room, req.Intent)
	if e != nil {
		return pairdelivery.PublishReceipt{}, e
	}
	store, ok := a.store.(pairPublishAdmissionRepository)
	if !ok {
		return pairdelivery.PublishReceipt{}, ErrPairDeliveryAdmissionUnavailable
	}
	out, e := store.PublishPairDelivery(ctx, scope, req.Nonce, req.Signature, req.Artifacts)
	if e != nil {
		return pairdelivery.PublishReceipt{}, pairDeliveryAdapterError(e)
	}
	if pairdelivery.ValidatePublishReceipt(out, req.Intent) != nil {
		return pairdelivery.PublishReceipt{}, ErrPairDeliveryAdmissionUnavailable
	}
	return out, nil
}
