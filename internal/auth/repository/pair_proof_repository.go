package repository

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

var errPairProofInvalid = errors.New("repository: invalid pair device proof")
var errPairProofLimit = errors.New("repository: pair proof challenge limit")

// pairProofScope is internal to the unactivated repository. Deployment must
// come from trusted stable server config; user/session from authenticated
// request. Auth cannot establish Chat room membership here; callers MUST
// obtain it from the verified direct-only Chat authorization path.
// No public route or permission to write the ledger is installed by this slice.
type pairProofScope struct {
	deployment    uuid.UUID
	user, session uuid.UUID
	intent        validator.PairProofIntent
}

type pairProofChallenge struct {
	intent    validator.PairProofIntent
	nonce     [32]byte
	expiresAt time.Time
}

// pairProofTx uses actual numeric lock ordering, not UUID ordering (which
// could invert the order of the existing hashed session lock keys).
func (r *SessionRepository) pairProofTx(ctx context.Context, i validator.PairProofIntent, action func(pgx.Tx) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var first, second int64
	if err = tx.QueryRow(ctx, `SELECT least(a,b),greatest(a,b) FROM (SELECT hashtextextended('auth.sessions:' || ($1::uuid)::text,0) a,hashtextextended('auth.sessions:' || ($2::uuid)::text,0) b) k`, i.OwnerUser.String(), i.RecipientUser.String()).Scan(&first, &second); err != nil {
		return err
	}
	for _, k := range []int64{first, second} {
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, k); err != nil {
			return err
		}
		if first == second {
			break
		}
	}
	if err = action(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// currentPairProof resolves the active family, authenticates the role against
// the server-derived user, and checks/locks the exact active registered device
// and current version for BOTH participants. Family/deployment are populated
// during issue and must match the signed values during use.
func (r *SessionRepository) currentPairProof(ctx context.Context, tx pgx.Tx, s pairProofScope, issue bool) (validator.PairProofIntent, []byte, error) {
	i := s.intent
	if s.deployment == uuid.Nil || s.user == uuid.Nil || s.session == uuid.Nil {
		return i, nil, errPairProofInvalid
	}
	family, err := r.activeFamily(ctx, tx, s.user.String(), s.session.String())
	if err != nil {
		return i, nil, err
	}
	f, err := uuid.Parse(family)
	if err != nil || f == uuid.Nil {
		return i, nil, errPairProofInvalid
	}
	if issue {
		i.Deployment = s.deployment
		i.Family = f
	} else if i.Deployment != s.deployment || i.Family != f {
		return i, nil, errPairProofInvalid
	}
	actor, device, err := i.Actor()
	if err != nil || actor != s.user {
		return i, nil, errPairProofInvalid
	}
	var actorKey []byte
	for _, p := range []struct {
		u, d uuid.UUID
		v    uint64
	}{{i.OwnerUser, i.OwnerDevice, i.OwnerTrust}, {i.RecipientUser, i.RecipientDevice, i.RecipientTrust}} {
		var key []byte
		err = tx.QueryRow(ctx, `SELECT d.public_key FROM devices d JOIN device_trust_states t ON t.user_id=d.user_id JOIN users u ON u.id=d.user_id
WHERE d.user_id=$1::uuid AND d.device_id=$2::uuid AND d.revoked_at IS NULL AND d.algorithm='ed25519' AND t.version=$3 FOR SHARE OF d,t,u`, p.u.String(), p.d.String(), int64(p.v)).Scan(&key)
		if errors.Is(err, pgx.ErrNoRows) {
			return i, nil, errPairProofInvalid
		}
		if err != nil {
			return i, nil, err
		}
		if validator.ValidateDevicePublicKey(key) != nil {
			return i, nil, errPairProofInvalid
		}
		if p.u == actor && p.d == device {
			actorKey = key
		}
	}
	if len(actorKey) == 0 {
		return i, nil, errPairProofInvalid
	}
	return i, actorKey, nil
}

// pairProofDeadline checks authoritative immutable delivery identity/stage.
// TAKE knows no selected ref yet; no preexisting active room or reused group
// is eligible. The private TAKE action still enforces atomic binding/limits.
func pairProofDeadline(ctx context.Context, tx pgx.Tx, i validator.PairProofIntent) (*time.Time, error) {
	if i.Operation == validator.PairProofTake {
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mls_pair_deliveries WHERE (room_id=$1::uuid AND phase<>'expired') OR group_id=$2::uuid)`, i.Room.String(), i.Group.String()).Scan(&exists)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, errPairProofInvalid
		}
		return nil, nil
	}
	var phase string
	var manifest []byte
	var expiry time.Time
	err := tx.QueryRow(ctx, `SELECT phase,manifest_digest,expires_at FROM mls_pair_deliveries
WHERE binding_id=$1 AND room_id=$2::uuid AND group_id=$3::uuid AND owner_user_id=$4::uuid AND owner_device_id=$5::uuid AND recipient_user_id=$6::uuid AND recipient_device_id=$7::uuid AND owner_trust_version=$8 AND recipient_trust_version=$9 AND kp_reference=$10 AND expires_at>clock_timestamp() FOR UPDATE`, i.Binding[:], i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String(), int64(i.OwnerTrust), int64(i.RecipientTrust), i.Reference[:]).Scan(&phase, &manifest, &expiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errPairProofInvalid
	}
	if err != nil {
		return nil, err
	}
	exact := bytes.Equal(manifest, i.Manifest[:])
	valid := false
	switch i.Operation {
	case validator.PairProofPublish:
		valid = phase == "bound" && manifest == nil || phase == "published" && exact || phase == "acknowledged" && exact
	case validator.PairProofRead:
		valid = phase == "published" && exact
	case validator.PairProofAck, validator.PairProofManifestStatus:
		valid = (phase == "published" || phase == "acknowledged") && exact
	case validator.PairProofBoundStatus:
		valid = phase == "bound" && manifest == nil
	}
	if !valid {
		return nil, errPairProofInvalid
	}
	return &expiry, nil
}

// issuePairProof is private until a verified Chat caller and deployment config
// are wired. Raw nonce is returned only after commit; stored digest is scoped
// by the exact signed intent. Budget rows are retained through the full window.
func (r *SessionRepository) issuePairProof(ctx context.Context, s pairProofScope) (pairProofChallenge, error) {
	var out pairProofChallenge
	err := r.pairProofTx(ctx, s.intent, func(tx pgx.Tx) error {
		i, _, err := r.currentPairProof(ctx, tx, s, true)
		if err != nil {
			return err
		}
		expiry, err := pairProofDeadline(ctx, tx, i)
		if err != nil {
			return err
		}
		actor, device, _ := i.Actor()
		digest, err := validator.PairProofIntentDigest(i)
		if err != nil {
			return err
		}
		// Trim only older than the budget window, never free a current budget slot.
		if _, err = tx.Exec(ctx, `DELETE FROM mls_pair_proof_challenges WHERE actor_user_id=$1::uuid AND issued_at<=clock_timestamp()-interval '10 minutes'`, actor.String()); err != nil {
			return err
		}
		var perUser, perDevice, outstanding int
		if err = tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE actor_device_id=$2::uuid),count(*) FILTER(WHERE actor_device_id=$2::uuid AND used_at IS NULL AND expires_at>clock_timestamp()) FROM mls_pair_proof_challenges WHERE actor_user_id=$1::uuid AND issued_at>clock_timestamp()-interval '10 minutes'`, actor.String(), device.String()).Scan(&perUser, &perDevice, &outstanding); err != nil {
			return err
		}
		if perUser >= 20 || perDevice >= 8 || outstanding >= 2 {
			return errPairProofLimit
		}
		var nonce [32]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return err
		}
		if nonce == ([32]byte{}) {
			return errPairProofInvalid
		}
		hash := sha256.Sum256(nonce[:])
		var expires time.Time
		err = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) INSERT INTO mls_pair_proof_challenges(challenge_hash,actor_user_id,actor_device_id,family_id,deployment_id,intent_digest,operation,role,issued_at,expires_at)
SELECT $1,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6,$7,$8,t,least(t+interval '60 seconds',coalesce($9::timestamptz,t+interval '60 seconds')) FROM stamp WHERE $9::timestamptz IS NULL OR $9::timestamptz>t RETURNING expires_at`, hash[:], actor.String(), device.String(), i.Family.String(), i.Deployment.String(), digest[:], int16(i.Operation), int16(i.Role), expiry).Scan(&expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return err
		}
		out = pairProofChallenge{i, nonce, expires}
		return nil
	})
	if err != nil {
		return pairProofChallenge{}, fmt.Errorf("issue pair proof: %w", err)
	}
	return out, nil
}

// withPairProofAction is deliberately unexported. It never returns a verified
// token or boolean. The operation must run on this transaction and release no
// data until this method commits. The private TAKE action is the first caller;
// no PUBLISH/ACK action or route is wired. Each action must implement its own checks;
// a nil callback is rejected. Rollback never consumes the challenge alone.
func (r *SessionRepository) withPairProofAction(ctx context.Context, s pairProofScope, nonce [32]byte, signature []byte, action func(pgx.Tx, validator.PairProofIntent) error) error {
	if action == nil || nonce == ([32]byte{}) {
		return errPairProofInvalid
	}
	return r.pairProofTx(ctx, s.intent, func(tx pgx.Tx) error {
		i, key, err := r.currentPairProof(ctx, tx, s, false)
		if err != nil {
			return err
		}
		deadline, err := pairProofDeadline(ctx, tx, i)
		if err != nil {
			return err
		}
		if !validator.VerifyPairProofSignature(i, nonce, key, signature) {
			return errPairProofInvalid
		}
		digest, err := validator.PairProofIntentDigest(i)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(nonce[:])
		actor, device, _ := i.Actor()
		var used time.Time
		err = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) UPDATE mls_pair_proof_challenges c SET used_at=stamp.t FROM stamp
WHERE c.challenge_hash=$1 AND c.actor_user_id=$2::uuid AND c.actor_device_id=$3::uuid AND c.family_id=$4::uuid AND c.deployment_id=$5::uuid AND c.intent_digest=$6 AND c.operation=$7 AND c.role=$8 AND c.used_at IS NULL AND c.expires_at>stamp.t AND ($9::timestamptz IS NULL OR $9::timestamptz>stamp.t)
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$10::uuid AND original.user_id=c.actor_user_id AND current.user_id=c.actor_user_id AND original.family_id=c.family_id AND `+activeSession("$11")+`) RETURNING used_at`, hash[:], actor.String(), device.String(), i.Family.String(), i.Deployment.String(), digest[:], int16(i.Operation), int16(i.Role), deadline, s.session.String(), r.legacyDeadline).Scan(&used)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return err
		}
		return action(tx, i)
	})
}
