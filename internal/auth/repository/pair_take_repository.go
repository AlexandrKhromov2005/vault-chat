package repository

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

const (
	activePairDeliveryDeviceLimit = 8
	activePairDeliveryUserLimit   = 64
)

var errPairDeliveryLimit = errors.New("repository: active pair delivery limit")
var errPairTakeStorage = errors.New("repository: pair take storage unavailable")

// pairTakeResult is private; the original wire is available exactly once, only
// after commit. A future response must be an allowlisted projection, not a
// generic serialization of an internal repository object.
type pairTakeResult struct {
	binding            [32]byte
	keyPackage         *domain.KeyPackage
	boundAt, expiresAt time.Time
}

// checkPairTakeBudget runs under BOTH existing session/user advisory locks.
// An account's active deliveries count in both roles; an expired timestamp is
// NOT a terminal transition, and an acknowledged delivery is still active.
// Both user counts are bounded before counting. Existing side indexes support
// the lookup; an active-only index/retention policy is needed before rollout.
func checkPairTakeBudget(ctx context.Context, tx pgx.Tx, i validator.PairProofIntent) error {
	for _, side := range []struct{ user, device string }{
		{i.OwnerUser.String(), i.OwnerDevice.String()},
		{i.RecipientUser.String(), i.RecipientDevice.String()},
	} {
		var userCount, deviceCount int
		err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE (owner_user_id=$1::uuid AND owner_device_id=$2::uuid) OR (recipient_user_id=$1::uuid AND recipient_device_id=$2::uuid)) FROM (
SELECT owner_user_id,owner_device_id,recipient_user_id,recipient_device_id FROM mls_pair_deliveries
WHERE phase<>'expired' AND (owner_user_id=$1::uuid OR recipient_user_id=$1::uuid) LIMIT $3
) active`, side.user, side.device, activePairDeliveryUserLimit).Scan(&userCount, &deviceCount)
		if err != nil {
			return errPairTakeStorage
		}
		if userCount >= activePairDeliveryUserLimit || deviceCount >= activePairDeliveryDeviceLimit {
			return errPairDeliveryLimit
		}
	}
	return nil
}

// takeBoundPairKeyPackage is the first concrete PRIVATE proof-bound action.
// The future service must derive actor/session and the immutable direct room's
// exact participants from authenticated Chat authorization, use trusted
// deployment config and apply the existing Chat requester take reservation.
// Auth has no Chat DB and this function is neither a room membership check nor
// a handler. No runtime grant/route is provided here.
//
// The caller signs TAKE with no preselected ref. Under both actual user locks,
// withPairProofAction checks active family, registered device keys/current trust,
// scope, global group/room admission and consumes the exact nonce. This action
// selects one eligible peer KP and clears its wire with the immutable binding
// marker, then inserts the exact ledger tuple in the SAME transaction. The
// deferred FK and global unique group/active room constraints fence concurrent
// disjoint-user attempts without cross-DB claims. DB-clock expiry is capped by
// 24h and by the KP's remaining 24h safety reserve.
//
// Successful retries intentionally fail closed, never return the wire again.
// An aborted transaction restores nonce+KP; a valid same-proof retry before
// expiry can start again only if no conflicting binding committed. An uncertain
// committed response cannot reconstruct the wire; a future scoped status API
// may return metadata only. Never automatically invoke legacy TakeKeyPackage.
func (r *SessionRepository) takeBoundPairKeyPackage(ctx context.Context, s pairProofScope, nonce [32]byte, signature []byte) (pairTakeResult, error) {
	if s.intent.Operation != validator.PairProofTake || s.intent.Role != validator.PairProofOwner {
		return pairTakeResult{}, errPairProofInvalid
	}
	var out pairTakeResult
	err := r.withPairProofAction(ctx, s, nonce, signature, func(tx pgx.Tx, i validator.PairProofIntent) error {
		if err := checkPairTakeBudget(ctx, tx, i); err != nil {
			return err
		}
		peer, device := i.RecipientUser.String(), i.RecipientDevice.String()
		// Legacy inventory may contain a zero reference; this profile cannot bind
		// it. Select only ordinary pending wire with a positive delivery window.
		row, err := scanKeyPackage(tx.QueryRow(ctx, `SELECT `+keyPackageColumns+` FROM mls_key_packages
WHERE user_id=$1::uuid AND device_id=$2::uuid AND trust_version=$3
AND consumed_at IS NULL AND retired_at IS NULL AND pair_delivery_binding_id IS NULL AND wire IS NOT NULL
AND reference<>decode(repeat('00',32),'hex') AND not_before<=clock_timestamp() AND not_after>clock_timestamp()+interval '24 hours'
ORDER BY not_after,published_at,reference FOR UPDATE LIMIT 1`, peer, device, int64(i.RecipientTrust)))
		if errors.Is(err, ErrKeyPackageNotFound) {
			return ErrKeyPackageNotFound
		}
		if err != nil {
			return errPairTakeStorage
		}
		digest := sha256.Sum256(row.Wire)
		if !bytes.Equal(row.WireDigest, digest[:]) || validator.ValidateKeyPackage(row.UserID, row.DeviceID, row.Reference, row.Wire, row.TrustVersion, row.NotBefore, row.NotAfter) != nil || row.UserID != peer || row.DeviceID != device || row.TrustVersion != i.RecipientTrust {
			return errPairTakeStorage
		}
		var binding [32]byte
		if _, err = rand.Read(binding[:]); err != nil || binding == ([32]byte{}) {
			return errPairTakeStorage
		}
		var boundAt, expiresAt time.Time
		// Recheck the exact selected ref+digest and eligibility at irreversible
		// consumption. Recheck session-family liveness at this DB action too;
		// locks already exclude concurrent device/trust/session revocation.
		err = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) UPDATE mls_key_packages kp
SET consumed_at=stamp.t,wire=NULL,pair_delivery_binding_id=$5 FROM stamp
WHERE kp.user_id=$1::uuid AND kp.device_id=$2::uuid AND kp.reference=$3 AND kp.wire_digest=$4 AND sha256(kp.wire)=$4
AND kp.trust_version=$6 AND kp.consumed_at IS NULL AND kp.retired_at IS NULL AND kp.pair_delivery_binding_id IS NULL
AND kp.not_before<=stamp.t AND kp.not_after>stamp.t+interval '24 hours'
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$7::uuid AND original.user_id=$8::uuid AND current.user_id=$8::uuid AND original.family_id=$9::uuid AND `+activeSession("$10")+`)
RETURNING kp.consumed_at,least(kp.consumed_at+interval '24 hours',kp.not_after-interval '24 hours')`, peer, device, row.Reference, digest[:], binding[:], int64(i.RecipientTrust), s.session.String(), i.OwnerUser.String(), i.Family.String(), r.legacyDeadline).Scan(&boundAt, &expiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrKeyPackageNotFound
		}
		if err != nil {
			return errPairTakeStorage
		}
		if !expiresAt.After(boundAt) {
			return errPairProofInvalid
		}
		// No wire or signing material enters the ledger; only the selected peer
		// package reference and independently recomputed exact wire digest.
		_, err = tx.Exec(ctx, `INSERT INTO mls_pair_deliveries(binding_id,room_id,group_id,owner_user_id,owner_device_id,recipient_user_id,recipient_device_id,owner_trust_version,recipient_trust_version,kp_reference,kp_wire_digest,bound_at,expires_at,phase)
VALUES($1,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::uuid,$8,$9,$10,$11,$12,$13,'bound')`, binding[:], i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), peer, device, int64(i.OwnerTrust), int64(i.RecipientTrust), row.Reference, digest[:], boundAt, expiresAt)
		if err != nil {
			var pgerr *pgconn.PgError
			if errors.As(err, &pgerr) && pgerr.Code == "23505" {
				return errPairProofInvalid
			}
			return errPairTakeStorage
		}
		row.Wire = bytes.Clone(row.Wire)
		row.ConsumedAt = &boundAt
		out = pairTakeResult{binding, row, boundAt, expiresAt}
		return nil
	})
	if err != nil {
		if out.keyPackage != nil {
			clear(out.keyPackage.Wire)
		}
		// A commit/DB error can carry sensitive row diagnostics. Return only known
		// masked domain errors or a generic storage error; no partial result/wire.
		for _, known := range []error{errPairProofInvalid, errPairDeliveryLimit, ErrKeyPackageNotFound, errPairTakeStorage} {
			if errors.Is(err, known) {
				return pairTakeResult{}, known
			}
		}
		return pairTakeResult{}, errPairTakeStorage
	}
	if out.keyPackage == nil {
		return pairTakeResult{}, errPairTakeStorage
	}
	return out, nil
}
