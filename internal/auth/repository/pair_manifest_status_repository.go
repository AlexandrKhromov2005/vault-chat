package repository

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

type pairManifestPhase string

const (
	pairManifestPublished    pairManifestPhase = "published"
	pairManifestAcknowledged pairManifestPhase = "acknowledged"
)

var errPairManifestStatusStorage = errors.New("repository: pair manifest status unavailable")

// pairManifestObservation is an exact ledger observation at the Auth DB clock.
// ExpiresAt is the original delivery deadline, NOT a permission TTL. This
// private result is never a grant, current peer-consent proof, or MLS admission.
type pairManifestObservation struct {
	binding, manifest                  [32]byte
	epoch                              uint64
	phase                              pairManifestPhase
	publishedAt, observedAt, expiresAt time.Time
	ack                                *pairAckReceipt
}

// observePairManifest consumes a freshly signed, exact one-use actor proof
// in the same Auth transaction as the authenticated ledger observation. The
// caller's active session family and credential generation, both registered
// devices/current trust and delivery deadline are checked by withPairProofAction.
// This is a repository-only primitive: no route or detached privilege.
func (r *SessionRepository) observePairManifest(ctx context.Context, s pairProofScope, nonce [32]byte, signature []byte) (pairManifestObservation, error) {
	if s.intent.Operation != validator.PairProofManifestStatus ||
		(s.intent.Role != validator.PairProofOwner && s.intent.Role != validator.PairProofRecipient) {
		return pairManifestObservation{}, errPairProofInvalid
	}
	var out pairManifestObservation
	err := r.withPairProofAction(ctx, s, nonce, signature, func(tx pgx.Tx, i validator.PairProofIntent) error {
		stored, err := loadPairAckManifest(ctx, tx, i)
		if err != nil {
			return err
		}
		defer clear(stored.commit)
		defer clear(stored.welcome)
		defer clear(stored.tree)
		// Both exact device keys and trust rows are already current and locked
		// by currentPairProof. Reverify the historical signatures from storage.
		var ownerKey, recipientKey []byte
		err = tx.QueryRow(ctx, `SELECT o.public_key,p.public_key FROM devices o,devices p
WHERE o.user_id=$1::uuid AND o.device_id=$2::uuid AND o.revoked_at IS NULL AND o.algorithm='ed25519'
AND p.user_id=$3::uuid AND p.device_id=$4::uuid AND p.revoked_at IS NULL AND p.algorithm='ed25519' FOR SHARE OF o,p`,
			i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String()).Scan(&ownerKey, &recipientKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return errPairManifestStatusStorage
		}
		if !validator.VerifyPairManifestSignature(stored.manifest, ownerKey, stored.ownerSignature) {
			return errPairProofInvalid
		}

		phase := pairManifestPhase(stored.phase)
		var ack *pairAckReceipt
		switch phase {
		case pairManifestPublished:
			// loadPairAckManifest already denies partial/stray ACK fields.
		case pairManifestAcknowledged:
			digest, e := validator.PairDeliveryAckDigest(stored.manifest)
			if e != nil || !bytes.Equal(stored.ackDigest, digest[:]) ||
				!validator.VerifyPairDeliveryAckSignature(stored.manifest, recipientKey, stored.recipientSignature) ||
				stored.acknowledgedAt == nil || stored.acknowledgedAt.Before(stored.publishedAt) {
				return errPairProofInvalid
			}
			ack = &pairAckReceipt{i.Binding, i.Manifest, digest, [64]byte(stored.recipientSignature), *stored.acknowledgedAt, stored.expiresAt}
		default:
			return errPairProofInvalid
		}
		// Final clock and actor session check, under the same locks. A
		// status may race with later changes, and says nothing about the
		// peer's current session or consent. No data leaves before commit.
		var observed time.Time
		err = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) SELECT stamp.t
FROM mls_pair_deliveries d,stamp WHERE d.binding_id=$1 AND d.manifest_digest=$2 AND d.phase=$3
AND d.expires_at>stamp.t AND d.published_at<=stamp.t AND (d.acknowledged_at IS NULL OR d.acknowledged_at<=stamp.t)
AND EXISTS(SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$4::uuid AND original.user_id=$5::uuid AND current.user_id=$5::uuid AND original.family_id=$6::uuid AND `+activeSession("$7")+`)`,
			i.Binding[:], i.Manifest[:], stored.phase, s.session.String(), s.user.String(), i.Family.String(), r.legacyDeadline).Scan(&observed)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return errPairManifestStatusStorage
		}
		if observed.Before(stored.publishedAt) || !observed.Before(stored.expiresAt) ||
			(ack != nil && observed.Before(ack.acknowledgedAt)) {
			return errPairProofInvalid
		}
		out = pairManifestObservation{binding: i.Binding, manifest: i.Manifest, epoch: stored.manifest.Scope.Epoch,
			phase: phase, publishedAt: stored.publishedAt, observedAt: observed, expiresAt: stored.expiresAt, ack: ack}
		return nil
	})
	if err != nil {
		return pairManifestObservation{}, err
	}
	return out, nil
}
