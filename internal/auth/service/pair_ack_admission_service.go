package service

import (
	"context"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

type pairAckAdmissionRepository interface {
	AckPairDelivery(context.Context, repository.PairAdmissionScope, [32]byte, [64]byte, [64]byte) (pairdelivery.AckReceipt, error)
}

func (a *PairDeliveryAdmission) Ack(ctx context.Context, req pairdelivery.AckRequest) (pairdelivery.AckReceipt, error) {
	if e := rpctls.RequireVerifiedCaller(ctx, "chat"); e != nil {
		return pairdelivery.AckReceipt{}, e
	}
	if req.Intent.Operation != pairdelivery.Ack || req.Intent.Role != pairdelivery.Recipient || pairdelivery.ValidateChallengeIntent(req.Intent) != nil || req.Nonce == ([32]byte{}) || req.Signature == ([64]byte{}) || req.RecipientSignature == ([64]byte{}) {
		return pairdelivery.AckReceipt{}, ErrPairDeliveryAdmissionInvalid
	}
	s, e := a.scope(ctx, req.AccessToken, req.Room, req.Intent)
	if e != nil {
		return pairdelivery.AckReceipt{}, e
	}
	store, ok := a.store.(pairAckAdmissionRepository)
	if !ok {
		return pairdelivery.AckReceipt{}, ErrPairDeliveryAdmissionUnavailable
	}
	r, e := store.AckPairDelivery(ctx, s, req.Nonce, req.Signature, req.RecipientSignature)
	if e != nil {
		return pairdelivery.AckReceipt{}, pairDeliveryAdapterError(e)
	}
	d, e := validator.PairDeliveryAckDigestForIntent(s.Intent)
	if e != nil || pairdelivery.ValidateAckReceipt(r, req.Intent, req.RecipientSignature, s.Intent.Room, s.Intent.OwnerUser, s.Intent.RecipientUser) != nil || r.AckDigest != d {
		return pairdelivery.AckReceipt{}, ErrPairDeliveryAdmissionUnavailable
	}
	return r, nil
}
