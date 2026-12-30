package repository

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

var errPairReadStorage = errors.New("repository: pair delivery read unavailable")

// ReadPairDelivery reveals exact retained owner-signed opaque material only
// to the current registered recipient after a fresh proof transaction. The
// caller cannot choose discovery, another role, another tuple or purged bytes.
func (r *SessionRepository) ReadPairDelivery(ctx context.Context, s PairAdmissionScope, n [32]byte, sig [64]byte) (pairdelivery.ReadResponse, error) {
	if s.Intent.Operation != validator.PairProofRead || s.Intent.Role != validator.PairProofRecipient {
		return pairdelivery.ReadResponse{}, ErrPairAdmissionInvalid
	}
	out, e := r.readBoundPairManifest(ctx, s.private(), n, sig[:])
	if e != nil {
		return pairdelivery.ReadResponse{}, pairAdmissionError(e)
	}
	return out, nil
}
func (r *SessionRepository) readBoundPairManifest(ctx context.Context, s pairProofScope, n [32]byte, sig []byte) (pairdelivery.ReadResponse, error) {
	if s.intent.Operation != validator.PairProofRead || s.intent.Role != validator.PairProofRecipient || validator.ValidateDeviceSignature(sig) != nil {
		return pairdelivery.ReadResponse{}, errPairProofInvalid
	}
	outer := bytes.Clone(sig)
	var out pairdelivery.ReadResponse
	e := r.withPairProofAction(ctx, s, n, outer, func(tx pgx.Tx, i validator.PairProofIntent) error {
		stored, e := loadPairAckManifest(ctx, tx, i)
		if e != nil {
			return e
		}
		if stored.phase != "published" || len(stored.commit) == 0 || len(stored.welcome) == 0 || len(stored.tree) == 0 {
			return errPairProofInvalid
		}
		var key []byte
		e = tx.QueryRow(ctx, `SELECT public_key FROM devices WHERE user_id=$1::uuid AND device_id=$2::uuid AND revoked_at IS NULL AND algorithm='ed25519' FOR SHARE`, i.OwnerUser.String(), i.OwnerDevice.String()).Scan(&key)
		if errors.Is(e, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if e != nil {
			return errPairReadStorage
		}
		if !validator.VerifyPairManifestSignature(stored.manifest, key, stored.ownerSignature) {
			return errPairProofInvalid
		}
		// Already locked exact ledger, user/session/device/trust. Recheck DB clock
		// and original recipient session family liveness at actual disclosure;
		// no bytes leave this transaction unless the nonce commits with the READ.
		var published, expires time.Time
		e = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) SELECT d.published_at,d.expires_at FROM mls_pair_deliveries d,stamp
WHERE d.binding_id=$1 AND d.manifest_digest=$2 AND d.phase='published' AND d.artifacts_purged_at IS NULL AND d.expires_at>stamp.t AND d.published_at<=stamp.t
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$3::uuid AND original.user_id=d.recipient_user_id AND current.user_id=d.recipient_user_id AND original.family_id=$4::uuid AND `+activeSession("$5")+`)`, i.Binding[:], i.Manifest[:], s.session.String(), i.Family.String(), r.legacyDeadline).Scan(&published, &expires)
		if errors.Is(e, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if e != nil || !published.Equal(stored.publishedAt) || !expires.Equal(stored.expiresAt) {
			return errPairReadStorage
		}
		scope := stored.manifest.Scope
		ci := pairdelivery.ChallengeIntent{Operation: pairdelivery.Read, Role: pairdelivery.Recipient, Fields: pairdelivery.TakeFields{GroupID: i.Group, OwnerDeviceID: i.OwnerDevice, RecipientDeviceID: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust}, Binding: i.Binding, Reference: i.Reference, Manifest: i.Manifest}
		out = pairdelivery.ReadResponse{RoomID: i.Room, OwnerUserID: i.OwnerUser, RecipientUserID: i.RecipientUser, Intent: ci, KPWireDigest: scope.WireDigest, Epoch: scope.Epoch, Artifacts: pairdelivery.PublishArtifacts{Commit: bytes.Clone(stored.commit), Welcome: bytes.Clone(stored.welcome), Tree: bytes.Clone(stored.tree), OwnerSignature: [64]byte(stored.ownerSignature)}, PublishedAt: published, ExpiresAt: expires}
		if pairdelivery.ValidateReadResponse(out, ci, i.Room, i.OwnerUser, i.RecipientUser) != nil {
			return errPairReadStorage
		}
		return nil
	})
	if e != nil {
		return pairdelivery.ReadResponse{}, e
	}
	return out, nil
}
