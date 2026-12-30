package repository

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
)

var errPairAckStorage = errors.New("repository: pair delivery acknowledgement storage unavailable")

// pairAckReceipt is a private server delivery receipt for a verified registered
// recipient signature committed against the exact published owner manifest.
// This does NOT assert MLS correctness, actual durable client state, Update
// Commit acceptance, epoch admission or unlocked application traffic.
type pairAckReceipt struct {
	binding, manifest, ackDigest [32]byte
	recipientSignature           [64]byte
	acknowledgedAt, expiresAt    time.Time
}

type pairAckStored struct {
	commit, welcome, tree                         []byte
	manifest                                      validator.PairManifest
	phase                                         string
	ownerSignature, ackDigest, recipientSignature []byte
	publishedAt, expiresAt                        time.Time
	acknowledgedAt                                *time.Time
}

func pairAckDigestField(raw []byte) ([32]byte, bool) {
	var out [32]byte
	if len(raw) != len(out) {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// loadPairAckManifest reconstructs authoritative signed manifest metadata
// from the already locked exact ledger. Recompute retained artifact bytes;
// only a legally acknowledged+purged row may use the immutable digests without
// raw wire. Never trust a client digest or a bare signature-shaped DB row.
func loadPairAckManifest(ctx context.Context, tx pgx.Tx, i validator.PairProofIntent) (pairAckStored, error) {
	var out pairAckStored
	var kpDigest, manifestDigest, commitDigest, welcomeDigest, treeDigest, commit, welcome, tree []byte
	var epoch, commitSize, welcomeSize, treeSize int64
	var purgedAt *time.Time
	err := tx.QueryRow(ctx, `SELECT phase,kp_wire_digest,manifest_digest,epoch,owner_signature,published_at,expires_at,commit_length,commit_digest,commit_wire,welcome_length,welcome_digest,welcome_wire,tree_length,tree_digest,tree_wire,ack_digest,recipient_signature,acknowledged_at,artifacts_purged_at FROM mls_pair_deliveries
WHERE binding_id=$1 AND room_id=$2::uuid AND group_id=$3::uuid AND owner_user_id=$4::uuid AND owner_device_id=$5::uuid AND recipient_user_id=$6::uuid AND recipient_device_id=$7::uuid AND owner_trust_version=$8 AND recipient_trust_version=$9 AND kp_reference=$10 AND manifest_digest=$11 AND phase IN ('published','acknowledged') AND expires_at>clock_timestamp() FOR UPDATE`, i.Binding[:], i.Room.String(), i.Group.String(), i.OwnerUser.String(), i.OwnerDevice.String(), i.RecipientUser.String(), i.RecipientDevice.String(), int64(i.OwnerTrust), int64(i.RecipientTrust), i.Reference[:], i.Manifest[:]).Scan(&out.phase, &kpDigest, &manifestDigest, &epoch, &out.ownerSignature, &out.publishedAt, &out.expiresAt, &commitSize, &commitDigest, &commit, &welcomeSize, &welcomeDigest, &welcome, &treeSize, &treeDigest, &tree, &out.ackDigest, &out.recipientSignature, &out.acknowledgedAt, &purgedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return pairAckStored{}, errPairProofInvalid
	}
	if err != nil {
		return pairAckStored{}, errPairAckStorage
	}
	kp, ok := pairAckDigestField(kpDigest)
	cd, cok := pairAckDigestField(commitDigest)
	wd, wok := pairAckDigestField(welcomeDigest)
	td, tok := pairAckDigestField(treeDigest)
	if !ok || !cok || !wok || !tok || epoch != 1 || commitSize < 1 || commitSize > validator.MaxPairCommitBytes || welcomeSize < 1 || welcomeSize > validator.MaxPairWelcomeBytes || treeSize < 1 || treeSize > validator.MaxPairTreeBytes || out.publishedAt.IsZero() {
		return pairAckStored{}, errPairAckStorage
	}
	scope := validator.PairManifestScope{Binding: i.Binding, Room: i.Room, Group: i.Group, OwnerUser: i.OwnerUser, OwnerDevice: i.OwnerDevice, RecipientUser: i.RecipientUser, RecipientDevice: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust, Epoch: 1, Reference: i.Reference, WireDigest: kp}
	out.manifest = validator.PairManifest{Scope: scope, Commit: validator.PairManifestArtifact{Size: uint32(commitSize), Digest: cd}, Welcome: validator.PairManifestArtifact{Size: uint32(welcomeSize), Digest: wd}, Tree: validator.PairManifestArtifact{Size: uint32(treeSize), Digest: td}}
	digest, err := validator.PairManifestDigest(out.manifest)
	if err != nil || digest != i.Manifest || !bytes.Equal(manifestDigest, digest[:]) {
		return pairAckStored{}, errPairProofInvalid
	}
	if purgedAt == nil {
		actual, err := validator.BuildPairManifest(scope, commit, welcome, tree)
		if err != nil || actual != out.manifest {
			return pairAckStored{}, errPairProofInvalid
		}
		out.commit, out.welcome, out.tree = commit, welcome, tree
	} else if out.phase != "acknowledged" || commit != nil || welcome != nil || tree != nil {
		return pairAckStored{}, errPairAckStorage
	}
	switch out.phase {
	case "published":
		if out.ackDigest != nil || out.recipientSignature != nil || out.acknowledgedAt != nil {
			return pairAckStored{}, errPairAckStorage
		}
	case "acknowledged":
		if len(out.ackDigest) != 32 || len(out.recipientSignature) != 64 || out.acknowledgedAt == nil {
			return pairAckStored{}, errPairAckStorage
		}
	default:
		return pairAckStored{}, errPairProofInvalid
	}
	return out, nil
}

// acknowledgePairDelivery is private and unactivated. A future authenticated
// Chat direct-only membership path and honest client durable sealed journal
// installation+manifest authentication must precede signing this ACK. Auth
// cannot inspect recipient private state or prove the client's honesty. This
// only accepts an exact registered recipient Ed25519 signature, after also
// re-verifying the exact registered owner signature over the persisted
// manifest. No route/grant, local unlock or authoritatively admitted MLS epoch.
func (r *SessionRepository) acknowledgePairDelivery(ctx context.Context, s pairProofScope, nonce [32]byte, signature, recipientSignature []byte) (pairAckReceipt, error) {
	if s.intent.Operation != validator.PairProofAck || s.intent.Role != validator.PairProofRecipient || validator.ValidateDeviceSignature(signature) != nil || validator.ValidateDeviceSignature(recipientSignature) != nil {
		return pairAckReceipt{}, errPairProofInvalid
	}
	outer, inner := bytes.Clone(signature), bytes.Clone(recipientSignature)
	var out pairAckReceipt
	err := r.withPairProofAction(ctx, s, nonce, outer, func(tx pgx.Tx, i validator.PairProofIntent) error {
		stored, err := loadPairAckManifest(ctx, tx, i)
		if err != nil {
			return err
		}
		// Both registered device/trust rows are already current and locked in
		// withPairProofAction. Read actual immutable keys, not caller-supplied keys.
		for _, side := range []struct {
			user, device string
			owner        bool
		}{{i.OwnerUser.String(), i.OwnerDevice.String(), true}, {i.RecipientUser.String(), i.RecipientDevice.String(), false}} {
			var key []byte
			err = tx.QueryRow(ctx, `SELECT public_key FROM devices WHERE user_id=$1::uuid AND device_id=$2::uuid AND revoked_at IS NULL AND algorithm='ed25519' FOR SHARE`, side.user, side.device).Scan(&key)
			if errors.Is(err, pgx.ErrNoRows) {
				return errPairProofInvalid
			}
			if err != nil {
				return errPairAckStorage
			}
			if side.owner {
				if !validator.VerifyPairManifestSignature(stored.manifest, key, stored.ownerSignature) {
					return errPairProofInvalid
				}
			} else if !validator.VerifyPairDeliveryAckSignature(stored.manifest, key, inner) {
				return errPairProofInvalid
			}
		}
		digest, err := validator.PairDeliveryAckDigest(stored.manifest)
		if err != nil {
			return errPairProofInvalid
		}
		var acknowledgedAt time.Time
		switch stored.phase {
		case "published":
			// One initial durable delivery receipt; exact phase, manifest and clock.
			// Recipient family liveness is rechecked at the actual DB state change.
			err = tx.QueryRow(ctx, `WITH stamp AS MATERIALIZED(SELECT clock_timestamp() t) UPDATE mls_pair_deliveries d
SET phase='acknowledged',ack_digest=$3,recipient_signature=$4,acknowledged_at=stamp.t FROM stamp
WHERE d.binding_id=$1 AND d.manifest_digest=$2 AND d.phase='published' AND d.artifacts_purged_at IS NULL AND d.expires_at>stamp.t AND d.published_at<=stamp.t
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$5::uuid AND original.user_id=d.recipient_user_id AND current.user_id=d.recipient_user_id AND original.family_id=$6::uuid AND `+activeSession("$7")+`) RETURNING d.acknowledged_at`, i.Binding[:], i.Manifest[:], digest[:], inner, s.session.String(), i.Family.String(), r.legacyDeadline).Scan(&acknowledgedAt)
		case "acknowledged":
			// Retry is a fresh outer proof over the same stable recipient signature
			// and exact owner manifest; no phase/receipt/artifact mutation or revival.
			if !bytes.Equal(stored.ackDigest, digest[:]) || !bytes.Equal(stored.recipientSignature, inner) {
				return errPairProofInvalid
			}
			err = tx.QueryRow(ctx, `SELECT acknowledged_at FROM mls_pair_deliveries d WHERE d.binding_id=$1 AND d.manifest_digest=$2 AND d.ack_digest=$3 AND d.recipient_signature=$4 AND d.phase='acknowledged' AND d.expires_at>clock_timestamp() AND d.acknowledged_at<=clock_timestamp()
AND EXISTS (SELECT 1 FROM sessions original JOIN sessions current ON current.family_id=original.family_id JOIN users u ON u.id=current.user_id
WHERE original.id=$5::uuid AND original.user_id=d.recipient_user_id AND current.user_id=d.recipient_user_id AND original.family_id=$6::uuid AND `+activeSession("$7")+`)`, i.Binding[:], i.Manifest[:], digest[:], inner, s.session.String(), i.Family.String(), r.legacyDeadline).Scan(&acknowledgedAt)
		default:
			return errPairProofInvalid
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return errPairProofInvalid
		}
		if err != nil {
			return errPairAckStorage
		}
		var stableSig [64]byte
		copy(stableSig[:], inner)
		out = pairAckReceipt{i.Binding, i.Manifest, digest, stableSig, acknowledgedAt, stored.expiresAt}
		return nil
	})
	if err != nil {
		if errors.Is(err, errPairProofInvalid) {
			return pairAckReceipt{}, errPairProofInvalid
		}
		return pairAckReceipt{}, errPairAckStorage
	}
	if out.acknowledgedAt.IsZero() {
		return pairAckReceipt{}, errPairAckStorage
	}
	return out, nil
}
