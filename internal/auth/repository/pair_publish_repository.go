package repository

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

var errPairPublishStorage = errors.New("repository: pair publish storage unavailable")

type pairPublishArtifacts struct{ commit, welcome, tree, ownerSignature []byte }

// pairPublishReceipt describes persisted opaque owner artifacts only. It never
// asserts MLS validity, native state installation or recipient ACK acceptance.
type pairPublishReceipt struct {
	binding, manifest      [32]byte
	publishedAt, expiresAt time.Time
}

// publishBoundPairManifest is private and unactivated. The service must later
// derive direct-only immutable room membership from authenticated Chat and
// trusted deployment/session identity. Client owner durable native state and
// outbound artifact persistence remain separate prerequisites. Auth can only
// verify registered device signatures and exact opaque storage, not MLS.
func (r *SessionRepository) publishBoundPairManifest(ctx context.Context, s pairProofScope, nonce [32]byte, signature []byte, input pairPublishArtifacts) (pairPublishReceipt, error) {
	if s.intent.Operation != validator.PairProofPublish || s.intent.Role != validator.PairProofOwner || validator.ValidatePairManifestArtifactLengths(input.commit, input.welcome, input.tree) != nil || validator.ValidateDeviceSignature(input.ownerSignature) != nil || validator.ValidateDeviceSignature(signature) != nil {
		return pairPublishReceipt{}, errPairProofInvalid
	}
	// Snapshot bounded wire and both signatures before entering the transaction.
	// Hash, verify and persist the very same byte copies, never caller metadata.
	a := pairPublishArtifacts{bytes.Clone(input.commit), bytes.Clone(input.welcome), bytes.Clone(input.tree), bytes.Clone(input.ownerSignature)}
	outer := bytes.Clone(signature)
	var out pairPublishReceipt
	err := r.withPairProofAction(ctx, s, nonce, outer, func(tx pgx.Tx, i validator.PairProofIntent) error {
		var phase string
		var wireDigest []byte
		var expiry time.Time
		// Read only the exact authoritative immutable binding. The outer helper
		// already holds this row and both user/device/trust locks; repeat exact scope
		// in this action so no alternate binding can be selected.
		err := tx.QueryRow(ctx, `SELECT phase,kp_wire_digest,expires_at FROM mls_pair_deliveries
WHERE binding_id=$1 AND room_id=$2::uuid AND group_id=$3::uuid AND owner_user_id=$4::uuid AND owner_device_id=$5::uuid AND recipient_user_id=$6::uuid AND recipient_device_id=$7::uuid AND owner_trust_version=$8 AND recipient_trust_version=$9 AND kp_reference=$10 AND expires_at>clock_timestamp() FOR UPDATE`, i.Binding[:], i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String(), int64(i.OwnerTrust), int64(i.RecipientTrust), i.Reference[:]).Scan(&phase, &wireDigest, &expiry)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil || len(wireDigest) != 32 {
			return errPairPublishStorage
		}
		var kpDigest [32]byte
		copy(kpDigest[:], wireDigest)
		m, err := validator.BuildPairManifest(validator.PairManifestScope{Binding: i.Binding, Room: i.Room, Group: i.Group, OwnerUser: i.OwnerUser, OwnerDevice: i.OwnerDevice, RecipientUser: i.RecipientUser, RecipientDevice: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust, Epoch: 1, Reference: i.Reference, WireDigest: kpDigest}, a.commit, a.welcome, a.tree)
		if err != nil {
			return errPairProofInvalid
		}
		digest, err := validator.PairManifestDigest(m)
		if err != nil || digest != i.Manifest {
			return errPairProofInvalid
		}
		var registered []byte
		err = tx.QueryRow(ctx, `SELECT public_key FROM devices WHERE user_id=$1::uuid AND device_id=$2::uuid AND revoked_at IS NULL AND algorithm='ed25519' FOR SHARE`, i.OwnerUser.String(), i.OwnerDevice.String()).Scan(&registered)
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return errPairPublishStorage
		}
		if !validator.VerifyPairManifestSignature(m, registered, a.ownerSignature) {
			return errPairProofInvalid
		}
		// Both final SQL paths recheck actor family liveness at actual publication
		// or receipt readback. The existing advisory and row locks prevent
		// concurrent device/trust/session revocation until commit.
		var publishedAt time.Time
		switch phase {
		case "bound":
			// One initial publication, no partial artifact writes and no overwrite.
			err = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) UPDATE mls_pair_deliveries d
SET phase='published',manifest_digest=$2,epoch=1,owner_signature=$3,published_at=stamp.t,
commit_length=$4,commit_digest=$5,commit_wire=$6,welcome_length=$7,welcome_digest=$8,welcome_wire=$9,tree_length=$10,tree_digest=$11,tree_wire=$12 FROM stamp
WHERE d.binding_id=$1 AND d.phase='bound' AND d.manifest_digest IS NULL AND d.expires_at>stamp.t AND d.kp_wire_digest=$13
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$14::uuid AND original.user_id=d.owner_user_id AND current.user_id=d.owner_user_id AND original.family_id=$15::uuid AND `+activeSession("$16")+`) RETURNING d.published_at`, i.Binding[:], digest[:], a.ownerSignature, int32(m.Commit.Size), m.Commit.Digest[:], a.commit, int32(m.Welcome.Size), m.Welcome.Digest[:], a.welcome, int32(m.Tree.Size), m.Tree.Digest[:], a.tree, kpDigest[:], s.session.String(), i.Family.String(), r.legacyDeadline).Scan(&publishedAt)
		case "published", "acknowledged":
			// Fresh outer proof, exact stable signed manifest only. Raw wire equality
			// while retained; after legal terminal purge compare digest/length/signature
			// and never rehydrate bytes. This returns original publication timestamp,
			// not ACK state or new acceptance, and updates no ledger fields.
			err = tx.QueryRow(ctx, `SELECT published_at FROM mls_pair_deliveries d WHERE d.binding_id=$1 AND d.phase IN ('published','acknowledged') AND d.expires_at>clock_timestamp()
AND d.manifest_digest=$2 AND d.epoch=1 AND d.owner_signature=$3
AND d.commit_length=$4 AND d.commit_digest=$5 AND d.welcome_length=$7 AND d.welcome_digest=$8 AND d.tree_length=$10 AND d.tree_digest=$11 AND d.kp_wire_digest=$13
AND ((d.artifacts_purged_at IS NULL AND d.commit_wire=$6 AND d.welcome_wire=$9 AND d.tree_wire=$12) OR (d.phase='acknowledged' AND d.artifacts_purged_at IS NOT NULL AND d.commit_wire IS NULL AND d.welcome_wire IS NULL AND d.tree_wire IS NULL))
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$14::uuid AND original.user_id=d.owner_user_id AND current.user_id=d.owner_user_id AND original.family_id=$15::uuid AND `+activeSession("$16")+`)`, i.Binding[:], digest[:], a.ownerSignature, int32(m.Commit.Size), m.Commit.Digest[:], a.commit, int32(m.Welcome.Size), m.Welcome.Digest[:], a.welcome, int32(m.Tree.Size), m.Tree.Digest[:], a.tree, kpDigest[:], s.session.String(), i.Family.String(), r.legacyDeadline).Scan(&publishedAt)
		default:
			return errPairProofInvalid
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return errPairPublishStorage
		}
		out = pairPublishReceipt{i.Binding, digest, publishedAt, expiry}
		return nil
	})
	if err != nil {
		if errors.Is(err, errPairProofInvalid) {
			return pairPublishReceipt{}, errPairProofInvalid
		}
		return pairPublishReceipt{}, errPairPublishStorage
	}
	if out.publishedAt.IsZero() {
		return pairPublishReceipt{}, errPairPublishStorage
	}
	return out, nil
}
