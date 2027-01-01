//go:build linux

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
	chatservice "github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
)

// Only the trusted local parent supplies root and run UUID. This opt-in
// integration test requires the Android companion process and disposable PG.
// No stdout credential values/pins, arbitrary commands, production endpoint,
// or claim of native durable MLS/ACK acceptance.
type nativeCrossProcessReady struct {
	Version      int    `json:"version"`
	Run          string `json:"run"`
	ProposalSHA  string `json:"proposal_sha256"`
	ProvisionSHA string `json:"provision_sha256"`
	ControlSHA   string `json:"control_sha256"`
}
type nativeCrossProcessDone struct {
	Version         int    `json:"version"`
	Run             string `json:"run"`
	ProvisionSHA    string `json:"provision_sha256"`
	RecipientRef    string `json:"recipient_ref"`
	RecipientDigest string `json:"recipient_digest"`
	NotBefore       string `json:"not_before"`
	NotAfter        string `json:"not_after"`
}

type nativeCrossProcessTakeReady struct {
	Version        int    `json:"version"`
	Run            string `json:"run"`
	PublicationSHA string `json:"publication_sha256"`
}
type nativeCrossProcessTakeDone struct {
	Version        int    `json:"version"`
	Run            string `json:"run"`
	ProvisionSHA   string `json:"provision_sha256"`
	PublicationSHA string `json:"publication_sha256"`
	Binding        string `json:"binding"`
	ArtifactSHA    string `json:"artifact_sha256"`
	ManifestSHA    string `json:"manifest_sha256"`
	Epoch          int    `json:"epoch"`
}

// Local owner pending integrity witness only, not a server receipt or an
// independently verified native snapshot. No artifact/claimed admission.
type nativeCrossProcessOwnerPendingDone struct {
	Version        int    `json:"version"`
	Run            string `json:"run"`
	PublicationSHA string `json:"publication_sha256"`
	Binding        string `json:"binding"`
	ManifestSHA    string `json:"manifest_sha256"`
	SealedSHA      string `json:"sealed_sha256"`
	BoundAt        string `json:"bound_at_micros"`
	ExpiresAt      string `json:"expires_at_micros"`
	Epoch          int    `json:"epoch"`
	Generation     int    `json:"generation"`
}

// Local witness for the separate persisted-PUBLISH-only fixture. Bound to
// both exact bounded checkpoints; Go independently verifies the server row.
type nativeCrossProcessOwnerPersistedPublishDone struct {
	Version    int    `json:"version"`
	Run        string `json:"run"`
	PendingSHA string `json:"pending_sha256"`
	PublishSHA string `json:"publish_sha256"`
	SealedSHA  string `json:"sealed_sha256"`
}

// Local recipient pending integrity witness only, no local ACK identity or
// independently verified native snapshot. Linked exact persisted owner stage.
type nativeCrossProcessPersistedRecipientPendingDone struct {
	Version        int    `json:"version"`
	Run            string `json:"run"`
	PendingSHA     string `json:"pending_sha256"`
	PublishSHA     string `json:"publish_sha256"`
	OwnerSealedSHA string `json:"owner_sealed_sha256"`
	RecipientDbSHA string `json:"recipient_db_sha256"`
	Epoch          int    `json:"epoch"`
	Generation     int    `json:"generation"`
}

type nativeCrossProcessPublishDone struct {
	Version        int    `json:"version"`
	Run            string `json:"run"`
	Binding        string `json:"binding"`
	ManifestSHA    string `json:"manifest_sha256"`
	OwnerSignature string `json:"owner_signature"`
	PublishedAt    string `json:"published_at_micros"`
	ExpiresAt      string `json:"expires_at_micros"`
}

type nativeCrossProcessAckDone struct {
	Version            int    `json:"version"`
	Run                string `json:"run"`
	AckDigest          string `json:"ack_digest"`
	RecipientSignature string `json:"recipient_signature"`
	AcknowledgedAt     string `json:"acknowledged_at_micros"`
	ExpiresAt          string `json:"expires_at_micros"`
	OwnerSealedSHA     string `json:"owner_sealed_sha256,omitempty"`
}

// Only three exact bounded public MLS artifact wires, in their fixed order.
// This is a private synthetic fixture framing, not a production protocol.
func nativeOwnerArtifactParts(raw []byte) ([3][]byte, error) {
	var parts [3][]byte
	if len(raw) > nativeOwnerArtifactsLimit {
		return parts, errNativeRendezvous
	}
	for i, limit := range [...]uint32{64 * 1024, 64 * 1024, 128 * 1024} {
		if len(raw) < 4 {
			return [3][]byte{}, errNativeRendezvous
		}
		n := binary.BigEndian.Uint32(raw[:4])
		raw = raw[4:]
		if n == 0 || n > limit || uint64(n) > uint64(len(raw)) {
			return [3][]byte{}, errNativeRendezvous
		}
		parts[i] = raw[:int(n)]
		raw = raw[int(n):]
	}
	if len(raw) != 0 {
		return [3][]byte{}, errNativeRendezvous
	}
	return parts, nil
}

func TestNativeOwnerArtifactProjectionRejectsMalformedBounds(t *testing.T) {
	var raw []byte
	for _, n := range []int{64 * 1024, 64 * 1024, 128 * 1024} {
		raw = binary.BigEndian.AppendUint32(raw, uint32(n))
		raw = append(raw, make([]byte, n)...)
	}
	parts, err := nativeOwnerArtifactParts(raw)
	require.NoError(t, err)
	require.Equal(t, []int{64 * 1024, 64 * 1024, 128 * 1024}, []int{len(parts[0]), len(parts[1]), len(parts[2])})
	tooLarge := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(tooLarge[:4], 64*1024+1)
	empty := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(empty[:4], 0)
	for _, bad := range [][]byte{nil, raw[:3], raw[:len(raw)-1], append(append([]byte(nil), raw...), 1), tooLarge, empty} {
		_, err := nativeOwnerArtifactParts(bad)
		require.ErrorIs(t, err, errNativeRendezvous)
	}
}

func nativeFixtureSHA(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }

func waitNativeCrossProcessStage(ctx context.Context, t *testing.T, r *nativeRendezvous, name string, read func(string) ([]byte, error)) []byte {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		var st unix.Stat_t
		err := unix.Fstatat(r.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			raw, e := read(name)
			require.NoError(t, e)
			return raw
		}
		require.True(t, errors.Is(err, unix.ENOENT), "fixture stage unavailable")
		select {
		case <-ctx.Done():
			t.Fatal("fixture stage deadline exceeded")
		case <-ticker.C:
		}
	}
}

func requireNativeFixtureDB(t *testing.T, name, database string) {
	t.Helper()
	u, err := url.Parse(os.Getenv(name))
	require.True(t, err == nil && u != nil, "invalid fixture database URL")
	port, e := strconv.Atoi(u.Port())
	require.True(t, e == nil && port > 0 && port <= 65535 && strconv.Itoa(port) == u.Port(), "invalid fixture database port")
	require.True(t, u.Scheme == "postgresql" && u.Hostname() == "127.0.0.1" && u.User != nil && u.User.Username() == "postgres" && u.Path == "/"+database && u.RawQuery == "sslmode=disable" && u.Fragment == "", "nonfixture database URL denied")
	_, password := u.User.Password()
	require.False(t, password, "fixture database must not contain credentials")
}

func TestPairNativeCrossProcessProvisionAndRefresh(t *testing.T) {
	if os.Getenv("VAULT_NATIVE_PAIR_RENDEZVOUS_REQUIRED") != "1" {
		t.Skip("explicit cross-process synthetic fixture required")
	}
	pendingMode := os.Getenv("VAULT_NATIVE_PAIR_OWNER_PENDING_ONLY")
	publishMode := os.Getenv("VAULT_NATIVE_PAIR_OWNER_PERSISTED_PUBLISH_ONLY")
	readMode := os.Getenv("VAULT_NATIVE_PAIR_PERSISTED_RECIPIENT_READ_ONLY")
	ackMode := os.Getenv("VAULT_NATIVE_PAIR_PERSISTED_RECIPIENT_ACK_ONLY")
	modeCount := 0
	for _, mode := range []string{pendingMode, publishMode, readMode, ackMode} {
		require.True(t, mode == "" || mode == "1", "invalid native pair fixture mode")
		if mode == "1" {
			modeCount++
		}
	}
	require.LessOrEqual(t, modeCount, 1, "native pair fixture modes must be exclusive")
	// Certified runner must supply these actual dedicated fixture DB URLs; do
	// not silently skip when explicitly enabled. No connection is attempted to
	// an implicit/default DB. The parent runner pins the private loopback PG.
	requireNativeFixtureDB(t, "VAULT_CHAT_TEST_DATABASE_URL", "auth_test")
	requireNativeFixtureDB(t, "VAULT_CHAT_TEST_CHAT_DATABASE_URL", "chat_test")
	run, err := uuid.Parse(os.Getenv("VAULT_NATIVE_PAIR_RUN"))
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, run)
	require.Equal(t, run.String(), os.Getenv("VAULT_NATIVE_PAIR_RUN"))
	r, err := openNativeRendezvous(os.Getenv("VAULT_NATIVE_PAIR_ROOT"))
	require.NoError(t, err)
	defer r.close()
	// Wait for the native JVM proposal before creating the 30s backend fixture.
	proposalCtx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	proposalRaw := waitNativeCrossProcessStage(proposalCtx, t, r, nativeProposalFile, r.readPublic)
	_, owner, recipient, err := decodePairNativeProposal(proposalRaw, run)
	require.NoError(t, err)
	f := newPairPrivateFixtureWithPublicKeys(t, owner, recipient)
	cfg := keyPackageRPCConfigs(t)
	dial := func(caller, target, addr string) *grpc.ClientConn {
		t.Helper()
		c, e := cfg[caller].Dial(addr, target)
		require.NoError(t, e)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	authNormal := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterAuthServiceServer(s, authhandler.NewAuthGRPCHandler(f.auth.svc)) })
	authPair := pairAcceptanceListener(t, cfg["auth"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryAuthServiceServer(s, authhandler.NewPairDeliveryAcceptanceRPC(f.admission))
	})
	chat := chathandler.NewGRPCHandler(f.chat, nil, authv1.NewAuthServiceClient(dial("chat", "auth", authNormal)), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	chatPair := pairAcceptanceListener(t, cfg["chat"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryChatServiceServer(s, chathandler.NewPairDeliveryAcceptanceRPC(chat, pb.NewPairDeliveryAuthServiceClient(dial("chat", "auth", authPair))))
	})
	bridge := newPairNativeHTTPSBridge(t, cfg["gateway"], authNormal, chatPair, f.deployment)
	beforeOwner, err := f.auth.svc.ValidateToken(f.auth.ctx, f.access)
	require.NoError(t, err)
	beforeRecipient, err := f.auth.svc.ValidateToken(f.auth.ctx, f.peerAccess)
	require.NoError(t, err)
	provision := makePairNativePublicProvision(t, run, proposalRaw, f, bridge)
	control := makePairNativePrivateControl(t, run, proposalRaw, provision, f, bridge)
	defer clear(control)
	ready, err := json.Marshal(nativeCrossProcessReady{Version: 1, Run: run.String(), ProposalSHA: nativeFixtureSHA(proposalRaw), ProvisionSHA: nativeFixtureSHA(provision), ControlSHA: nativeFixtureSHA(control)})
	require.NoError(t, err)
	require.NoError(t, r.writePublic(nativeProvisionFile, provision))
	require.NoError(t, r.writePrivate(control))
	clear(control)
	require.NoError(t, r.writeSignal(nativeReadyFile, ready))
	// The Android process must use actual HTTPS refresh on both synthetic
	// families and issue/publish a real native recipient KeyPackage. Do not
	// permit the owner TAKE until independent PG readback confirms publication.
	doneCtx, doneCancel := context.WithTimeout(f.auth.ctx, 20*time.Second)
	defer doneCancel()
	doneRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativePublishedFile, r.readSignal)
	var done nativeCrossProcessDone
	require.True(t, json.Unmarshal(doneRaw, &done) == nil, "invalid fixture completion")
	expectedDone, err := json.Marshal(done)
	require.NoError(t, err)
	require.True(t, bytes.Equal(doneRaw, expectedDone) && done.Version == 2 && done.Run == run.String() && done.ProvisionSHA == nativeFixtureSHA(provision), "fixture completion mismatch")
	ref, refErr := hex.DecodeString(done.RecipientRef)
	digest, digestErr := hex.DecodeString(done.RecipientDigest)
	require.True(t, refErr == nil && len(ref) == 32 && !bytes.Equal(ref, make([]byte, 32)) && hex.EncodeToString(ref) == done.RecipientRef, "invalid native reference")
	require.True(t, digestErr == nil && len(digest) == 32 && hex.EncodeToString(digest) == done.RecipientDigest, "invalid native wire digest")
	notBefore, beforeErr := strconv.ParseInt(done.NotBefore, 10, 64)
	notAfter, afterErr := strconv.ParseInt(done.NotAfter, 10, 64)
	require.True(t, beforeErr == nil && afterErr == nil && notBefore > 0 && notAfter > notBefore && strconv.FormatInt(notBefore, 10) == done.NotBefore && strconv.FormatInt(notAfter, 10) == done.NotAfter, "invalid native lifetime")
	// Auth deliberately treats MLS wire as opaque. The native manager validates
	// the signature/credential/reference; this query independently confirms the
	// exact real publication, not that Auth verifies MLS signatures.
	var matching, inventory int
	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER (WHERE reference=$3 AND wire_digest=$4 AND sha256(wire)=$4 AND trust_version=$5 AND extract(epoch FROM not_before)::bigint=$6 AND extract(epoch FROM not_after)::bigint=$7 AND consumed_at IS NULL AND retired_at IS NULL), count(*) FROM mls_key_packages WHERE user_id=$1::uuid AND device_id=$2::uuid`, f.peerUser, f.fields.RecipientDeviceID.String(), ref, digest, int64(f.fields.RecipientTrust), notBefore, notAfter).Scan(&matching, &inventory)
	require.NoError(t, err)
	require.True(t, matching == 1 && inventory == 1, "exact native publication missing")
	// Grant only a nonsecret fixture-stage acknowledgement to start the real
	// native owner proof. The actual TAKE authority is Chat/Auth, not this file.
	publicationSHA := nativeFixtureSHA(doneRaw)
	takeReady, err := json.Marshal(nativeCrossProcessTakeReady{Version: 1, Run: run.String(), PublicationSHA: publicationSHA})
	require.NoError(t, err)
	require.NoError(t, r.writeSignal(nativeTakeReadyFile, takeReady))
	if pendingMode == "1" || publishMode == "1" || readMode == "1" || ackMode == "1" {
		// Independent real server witness of the bound consumed native
		// package and one exact proof. Android asserts owner persistence
		// using native authenticated readback; Go sees only bounded digests.
		stage := nativeDoneFile
		if publishMode == "1" || readMode == "1" || ackMode == "1" {
			stage = nativeOwnerPendingFile
		}
		raw := waitNativeCrossProcessStage(doneCtx, t, r, stage, r.readSignal)
		var pending nativeCrossProcessOwnerPendingDone
		require.True(t, json.Unmarshal(raw, &pending) == nil, "invalid owner pending witness")
		canonical, err := json.Marshal(pending)
		require.NoError(t, err)
		require.True(t, bytes.Equal(raw, canonical) && pending.Version == 6 && pending.Run == run.String() &&
			done.ProvisionSHA == nativeFixtureSHA(provision) && pending.PublicationSHA == publicationSHA &&
			pending.Epoch == 1 && pending.Generation == 1, "owner pending witness mismatch")
		parseDigest := func(value string) []byte {
			t.Helper()
			decoded, decodeErr := hex.DecodeString(value)
			require.True(t, decodeErr == nil && len(decoded) == 32 && !bytes.Equal(decoded, make([]byte, 32)) &&
				hex.EncodeToString(decoded) == value, "invalid owner pending digest")
			return decoded
		}
		binding := parseDigest(pending.Binding)
		manifestClaim := parseDigest(pending.ManifestSHA)
		_ = parseDigest(pending.SealedSHA)
		boundAt, boundErr := strconv.ParseInt(pending.BoundAt, 10, 64)
		expires, expiresErr := strconv.ParseInt(pending.ExpiresAt, 10, 64)
		require.True(t, boundErr == nil && expiresErr == nil && boundAt > 0 && expires > boundAt &&
			expires-boundAt <= 86_400_000_000 && strconv.FormatInt(boundAt, 10) == pending.BoundAt &&
			strconv.FormatInt(expires, 10) == pending.ExpiresAt, "invalid native bound times")
		err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_key_packages kp JOIN mls_pair_deliveries d ON d.binding_id=kp.pair_delivery_binding_id WHERE kp.user_id=$1::uuid AND kp.device_id=$2::uuid AND kp.reference=$3 AND kp.wire_digest=$4 AND kp.trust_version=$5 AND extract(epoch FROM kp.not_before)::bigint=$6 AND extract(epoch FROM kp.not_after)::bigint=$7 AND kp.wire IS NULL AND kp.consumed_at=d.bound_at AND kp.retired_at IS NULL AND d.binding_id=$8 AND d.room_id=$9::uuid AND d.group_id=$10::uuid AND d.owner_user_id=$11::uuid AND d.owner_device_id=$12::uuid AND d.recipient_user_id=kp.user_id AND d.recipient_device_id=kp.device_id AND d.owner_trust_version=$13 AND d.recipient_trust_version=kp.trust_version AND d.kp_reference=kp.reference AND d.kp_wire_digest=kp.wire_digest AND d.phase='bound' AND d.bound_at=$14 AND d.expires_at=$15 AND d.expires_at>clock_timestamp() AND d.manifest_digest IS NULL AND d.epoch IS NULL AND d.owner_signature IS NULL AND d.published_at IS NULL AND d.commit_wire IS NULL AND d.welcome_wire IS NULL AND d.tree_wire IS NULL AND d.ack_digest IS NULL`,
			f.peerUser, f.fields.RecipientDeviceID.String(), ref, digest, int64(f.fields.RecipientTrust), notBefore, notAfter, binding, f.roomID, f.fields.GroupID.String(), f.actor, f.fields.OwnerDeviceID.String(), int64(f.fields.OwnerTrust), time.UnixMicro(boundAt), time.UnixMicro(expires)).Scan(&matching)
		require.NoError(t, err)
		require.Equal(t, 1, matching, "exact bound native TAKE missing or published")
		intent := validator.PairProofIntent{Operation: validator.PairProofTake, Role: validator.PairProofOwner,
			Deployment: f.deployment, Family: uuid.MustParse(beforeOwner.LoginID), Room: uuid.MustParse(f.roomID),
			Group: f.fields.GroupID, OwnerUser: uuid.MustParse(f.actor), OwnerDevice: f.fields.OwnerDeviceID,
			RecipientUser: uuid.MustParse(f.peerUser), RecipientDevice: f.fields.RecipientDeviceID,
			OwnerTrust: f.fields.OwnerTrust, RecipientTrust: f.fields.RecipientTrust}
		intentDigest, err := validator.PairProofIntentDigest(intent)
		require.NoError(t, err)
		var totalProofs int
		err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER(WHERE operation=1 AND role=1 AND actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND intent_digest=$4 AND used_at IS NOT NULL),count(*) FROM mls_pair_proof_challenges WHERE deployment_id=$5::uuid`,
			f.actor, f.fields.OwnerDeviceID.String(), beforeOwner.LoginID, intentDigest[:], f.deployment.String()).Scan(&matching, &totalProofs)
		require.NoError(t, err)
		require.True(t, matching == 1 && totalProofs == 1, "exact single native TAKE, no additional proof")
		err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE room_id=$1::uuid`, f.roomID).Scan(&inventory)
		require.NoError(t, err)
		require.Equal(t, 1, inventory, "unexpected additional binding")
		for _, session := range []struct{ user, sid, family string }{{f.actor, beforeOwner.SessionID, beforeOwner.LoginID}, {f.peerUser, beforeRecipient.SessionID, beforeRecipient.LoginID}} {
			var count int
			err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM sessions original JOIN sessions current ON current.id=original.replaced_by WHERE original.id=$1::uuid AND original.user_id=$2::uuid AND original.family_id=$3::uuid AND original.revoked_at IS NOT NULL AND current.user_id=original.user_id AND current.family_id=original.family_id AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp()`, session.sid, session.user, session.family).Scan(&count)
			require.NoError(t, err)
			require.Equal(t, 1, count, "expected actual same-family rotation")
		}
		var st unix.Stat_t
		for _, name := range []string{nativeControlFile, nativeOwnerArtifactsFile, nativePublishReadyFile, nativePublishDoneFile, nativeReadReadyFile, nativeAckReadyFile, nativeAckDoneFile} {
			require.True(t, errors.Is(unix.Fstatat(r.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT), "unexpected fixture artifact or later stage")
		}
		require.NoError(t, unix.Fstatat(r.fd, nativeControlClaim, &st, unix.AT_SYMLINK_NOFOLLOW))
		if pendingMode == "1" {
			require.True(t, errors.Is(unix.Fstatat(r.fd, nativeOwnerPendingFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT))
			return
		}

		// Separate fresh persisted-owner publication modes. This checkpoint carries
		// no artifact bytes; it is not an authorization grant. The owner
		// fetches a real fresh challenge and submits its single one-shot body
		// after independently authenticated existing-only native readback.
		require.True(t, errors.Is(unix.Fstatat(r.fd, nativeDoneFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT))
		pendingSHA := nativeFixtureSHA(raw)
		publishReady, err := json.Marshal(nativeCrossProcessTakeReady{Version: 1, Run: run.String(), PublicationSHA: pendingSHA})
		require.NoError(t, err)
		require.NoError(t, r.writeSignal(nativePublishReadyFile, publishReady))
		publishedRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativePublishDoneFile, r.readSignal)
		var published nativeCrossProcessPublishDone
		require.True(t, json.Unmarshal(publishedRaw, &published) == nil, "invalid persisted publication witness")
		canonicalPublished, err := json.Marshal(published)
		require.NoError(t, err)
		require.True(t, bytes.Equal(canonicalPublished, publishedRaw) && published.Version == 1 && published.Run == run.String() &&
			published.Binding == pending.Binding && published.ManifestSHA == pending.ManifestSHA, "persisted publication witness mismatch")
		pubAt, pubErr := strconv.ParseInt(published.PublishedAt, 10, 64)
		pubExpires, expiryErr := strconv.ParseInt(published.ExpiresAt, 10, 64)
		require.True(t, pubErr == nil && expiryErr == nil && pubAt >= boundAt && pubAt < expires && pubExpires == expires &&
			strconv.FormatInt(pubAt, 10) == published.PublishedAt && strconv.FormatInt(pubExpires, 10) == published.ExpiresAt, "persisted publication times mismatch")
		sig, err := hex.DecodeString(published.OwnerSignature)
		require.True(t, err == nil && len(sig) == ed25519.SignatureSize && hex.EncodeToString(sig) == published.OwnerSignature, "invalid persisted owner signature")

		// Only the mandatory synthetic Auth PG contains these opaque
		// published bytes; no owner wire/keys are exported by Android into
		// rendezvous files. Recompute the canonical manifest from the exact
		// real ledger row and verify the actual registered owner signature.
		var commit, welcome, tree []byte
		err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT commit_wire,welcome_wire,tree_wire
FROM mls_pair_deliveries WHERE binding_id=$1 AND room_id=$2::uuid AND group_id=$3::uuid AND phase='published' AND manifest_digest=$4 AND ack_digest IS NULL`,
			binding, f.roomID, f.fields.GroupID.String(), manifestClaim).Scan(&commit, &welcome, &tree)
		require.NoError(t, err)
		defer clear(commit)
		defer clear(welcome)
		defer clear(tree)
		require.True(t, len(commit) > 0 && len(commit) <= 128*1024 && len(welcome) > 0 && len(welcome) <= 64*1024 && len(tree) > 0 && len(tree) <= 128*1024, "persisted artifact bounds")
		manifest, err := validator.BuildPairManifest(validator.PairManifestScope{Binding: [32]byte(binding), Room: uuid.MustParse(f.roomID),
			Group: f.fields.GroupID, OwnerUser: uuid.MustParse(f.actor), OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: uuid.MustParse(f.peerUser),
			RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: f.fields.OwnerTrust, RecipientTrust: f.fields.RecipientTrust,
			Epoch: 1, Reference: [32]byte(ref), WireDigest: [32]byte(digest)}, commit, welcome, tree)
		require.NoError(t, err)
		manifestDigest, err := validator.PairManifestDigest(manifest)
		require.NoError(t, err)
		require.True(t, bytes.Equal(manifestDigest[:], manifestClaim), "stored artifacts differ from authenticated owner manifest")
		statement, err := validator.CanonicalPairManifestStatement(manifest)
		require.NoError(t, err)
		require.True(t, ed25519.Verify(owner, statement, sig), "persisted native owner signature invalid")
		verifyPublishedLedger := func() {
			t.Helper()
			err := f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_key_packages kp JOIN mls_pair_deliveries d ON d.binding_id=kp.pair_delivery_binding_id
WHERE kp.user_id=$1::uuid AND kp.device_id=$2::uuid AND kp.reference=$3 AND kp.wire_digest=$4 AND kp.trust_version=$5
AND extract(epoch FROM kp.not_before)::bigint=$6 AND extract(epoch FROM kp.not_after)::bigint=$7 AND kp.wire IS NULL AND kp.consumed_at=d.bound_at AND kp.retired_at IS NULL
AND d.binding_id=$8 AND d.room_id=$9::uuid AND d.group_id=$10::uuid AND d.owner_user_id=$11::uuid AND d.owner_device_id=$12::uuid
AND d.recipient_user_id=kp.user_id AND d.recipient_device_id=kp.device_id AND d.owner_trust_version=$13 AND d.recipient_trust_version=kp.trust_version
AND d.kp_reference=kp.reference AND d.kp_wire_digest=kp.wire_digest AND d.phase='published' AND d.manifest_digest=$14 AND d.epoch=1
AND d.commit_wire=$15 AND d.welcome_wire=$16 AND d.tree_wire=$17 AND d.owner_signature=$18 AND d.bound_at=$19 AND d.published_at=$20 AND d.expires_at=$21
AND d.commit_digest=sha256(d.commit_wire) AND d.welcome_digest=sha256(d.welcome_wire) AND d.tree_digest=sha256(d.tree_wire)
AND d.commit_length=octet_length(d.commit_wire) AND d.welcome_length=octet_length(d.welcome_wire) AND d.tree_length=octet_length(d.tree_wire)
AND d.ack_digest IS NULL AND d.recipient_signature IS NULL AND d.acknowledged_at IS NULL AND d.artifacts_purged_at IS NULL`,
				f.peerUser, f.fields.RecipientDeviceID.String(), ref, digest, int64(f.fields.RecipientTrust), notBefore, notAfter,
				binding, f.roomID, f.fields.GroupID.String(), f.actor, f.fields.OwnerDeviceID.String(), int64(f.fields.OwnerTrust), manifestDigest[:],
				commit, welcome, tree, sig, time.UnixMicro(boundAt), time.UnixMicro(pubAt), time.UnixMicro(expires)).Scan(&matching)
			require.NoError(t, err)
			require.Equal(t, 1, matching, "exact persisted owner PUBLISH ledger missing")
		}
		verifyPublishedLedger()

		pubIntent := intent
		pubIntent.Operation = validator.PairProofPublish
		pubIntent.Binding, pubIntent.Reference, pubIntent.Manifest = [32]byte(binding), [32]byte(ref), manifestDigest
		pubDigest, err := validator.PairProofIntentDigest(pubIntent)
		require.NoError(t, err)
		verifyOwnerProofs := func(expectedTotal int) {
			t.Helper()
			var takeCount, pubCount int
			err := f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER(WHERE operation=1 AND role=1 AND actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND intent_digest=$4 AND used_at IS NOT NULL),
count(*) FILTER(WHERE operation=2 AND role=1 AND actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND intent_digest=$5 AND used_at IS NOT NULL),count(*) FROM mls_pair_proof_challenges WHERE deployment_id=$6::uuid`,
				f.actor, f.fields.OwnerDeviceID.String(), beforeOwner.LoginID, intentDigest[:], pubDigest[:], f.deployment.String()).Scan(&takeCount, &pubCount, &totalProofs)
			require.NoError(t, err)
			require.True(t, takeCount == 1 && pubCount == 1 && totalProofs == expectedTotal, "one exact TAKE and PUBLISH, no unexpected proof")
			err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE room_id=$1::uuid`, f.roomID).Scan(&inventory)
			require.NoError(t, err)
			require.Equal(t, 1, inventory, "unexpected additional binding")
		}
		if readMode == "1" || ackMode == "1" {
			// Independently re-derive the exact current membership and both
			// current registered devices/trust before/after the synthetic READ.
			// These observations are not a detached authorization permit.
			verifyCurrentRecipientScope := func(purpose chatservice.PairRoomPurpose) {
				t.Helper()
				room, e := f.chat.AuthorizePairRoom(f.auth.ctx, f.peerUser, f.roomID, purpose, chatservice.PairRoomRecipient)
				require.NoError(t, e)
				require.Equal(t, chatservice.PairRoomAuthorization{RoomID: f.roomID, ActorUserID: f.peerUser, PeerUserID: f.actor,
					OwnerUserID: f.actor, RecipientUserID: f.peerUser, Purpose: purpose, Role: chatservice.PairRoomRecipient}, room)
				var active int
				e = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM devices d JOIN device_trust_states t ON t.user_id=d.user_id
WHERE d.revoked_at IS NULL AND d.algorithm='ed25519' AND ((d.user_id=$1::uuid AND d.device_id=$2::uuid AND d.public_key=$3 AND t.version=$4)
OR (d.user_id=$5::uuid AND d.device_id=$6::uuid AND d.public_key=$7 AND t.version=$8))`,
					f.actor, f.fields.OwnerDeviceID.String(), []byte(owner), int64(f.fields.OwnerTrust),
					f.peerUser, f.fields.RecipientDeviceID.String(), []byte(recipient), int64(f.fields.RecipientTrust)).Scan(&active)
				require.NoError(t, e)
				require.Equal(t, 2, active, "exact current registered devices and trust missing")
			}
			verifyOwnerProofs(2)
			verifyCurrentRecipientScope(chatservice.PairRoomRead)
			require.True(t, errors.Is(unix.Fstatat(r.fd, nativeDoneFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT))
			readReady, e := json.Marshal(nativeCrossProcessTakeReady{Version: 1, Run: run.String(), PublicationSHA: nativeFixtureSHA(publishedRaw)})
			require.NoError(t, e)
			require.NoError(t, r.writeSignal(nativeReadReadyFile, readReady))

			// The recipient's actual native v3 pending join/reopen and claim
			// are asserted by the required JVM companion. No local ACK ID or
			// sealed state is exported here. Independently confirm the still
			// published ledger and exactly one consumed current READ proof.
			finalRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativeDoneFile, r.readSignal)
			var final nativeCrossProcessPersistedRecipientPendingDone
			require.True(t, json.Unmarshal(finalRaw, &final) == nil, "invalid persisted recipient final witness")
			canonicalFinal, e := json.Marshal(final)
			require.NoError(t, e)
			require.True(t, bytes.Equal(canonicalFinal, finalRaw) && final.Version == 8 && final.Run == run.String() &&
				final.PendingSHA == pendingSHA && final.PublishSHA == nativeFixtureSHA(publishedRaw) && final.OwnerSealedSHA == pending.SealedSHA &&
				final.Epoch == 1 && final.Generation == 1, "persisted recipient final witness mismatch")
			_ = parseDigest(final.RecipientDbSHA)
			verifyPublishedLedger()
			verifyCurrentRecipientScope(chatservice.PairRoomRead)
			verifyOwnerProofs(3)
			readIntent := pubIntent
			readIntent.Operation, readIntent.Role, readIntent.Family = validator.PairProofRead, validator.PairProofRecipient, uuid.MustParse(beforeRecipient.LoginID)
			readDigest, e := validator.PairProofIntentDigest(readIntent)
			require.NoError(t, e)
			var readCount, ackCount int
			e = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER(WHERE operation=3 AND role=2 AND actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND intent_digest=$4 AND used_at IS NOT NULL),
count(*) FILTER(WHERE operation=4) FROM mls_pair_proof_challenges WHERE deployment_id=$5::uuid`,
				f.peerUser, f.fields.RecipientDeviceID.String(), beforeRecipient.LoginID, readDigest[:], f.deployment.String()).Scan(&readCount, &ackCount)
			require.NoError(t, e)
			require.True(t, readCount == 1 && ackCount == 0, "exact one READ and no ACK")
			if ackMode == "1" {
				verifyCurrentRecipientScope(chatservice.PairRoomAck)
				// Exact independently observed v3/published checkpoint, not
				// an authorization grant. ACK still requires current proof.
				ackReady, e := json.Marshal(nativeCrossProcessTakeReady{Version: 1, Run: run.String(), PublicationSHA: nativeFixtureSHA(finalRaw)})
				require.NoError(t, e)
				require.NoError(t, r.writeSignal(nativeAckReadyFile, ackReady))
				ackRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativeAckDoneFile, r.readSignal)
				var ack nativeCrossProcessAckDone
				require.True(t, json.Unmarshal(ackRaw, &ack) == nil, "invalid persisted recipient ACK witness")
				canonicalAck, e := json.Marshal(ack)
				require.NoError(t, e)
				require.True(t, bytes.Equal(canonicalAck, ackRaw) && ack.Version == 3 && ack.Run == run.String() &&
					ack.OwnerSealedSHA == pending.SealedSHA, "persisted ACK and owner status/readback witness mismatch")
				ackAt, ackErr := strconv.ParseInt(ack.AcknowledgedAt, 10, 64)
				ackExpires, expiryErr := strconv.ParseInt(ack.ExpiresAt, 10, 64)
				require.True(t, ackErr == nil && expiryErr == nil && ackAt >= pubAt && ackAt < expires && ackExpires == expires &&
					strconv.FormatInt(ackAt, 10) == ack.AcknowledgedAt && strconv.FormatInt(ackExpires, 10) == ack.ExpiresAt, "persisted ACK times mismatch")
				ackDigest, e := validator.PairDeliveryAckDigest(manifest)
				require.NoError(t, e)
				require.True(t, hex.EncodeToString(ackDigest[:]) == ack.AckDigest, "persisted ACK digest mismatch")
				recipientSig, e := hex.DecodeString(ack.RecipientSignature)
				require.True(t, e == nil && len(recipientSig) == ed25519.SignatureSize && hex.EncodeToString(recipientSig) == ack.RecipientSignature, "invalid persisted recipient signature")
				ackStatement, e := validator.CanonicalPairDeliveryAckStatement(manifest)
				require.NoError(t, e)
				require.True(t, ed25519.Verify(recipient, ackStatement, recipientSig), "persisted registered recipient signature invalid")
				// Exact original opaque delivery and single committed ACK;
				// local v4 authenticated historical observation is asserted
				// independently by the required JVM, not by server receipt.
				e = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_key_packages kp JOIN mls_pair_deliveries d ON d.binding_id=kp.pair_delivery_binding_id
WHERE kp.user_id=$1::uuid AND kp.device_id=$2::uuid AND kp.reference=$3 AND kp.wire_digest=$4 AND kp.trust_version=$5
AND extract(epoch FROM kp.not_before)::bigint=$6 AND extract(epoch FROM kp.not_after)::bigint=$7 AND kp.wire IS NULL AND kp.consumed_at=d.bound_at AND kp.retired_at IS NULL
AND d.binding_id=$8 AND d.room_id=$9::uuid AND d.group_id=$10::uuid AND d.owner_user_id=$11::uuid AND d.owner_device_id=$12::uuid
AND d.recipient_user_id=kp.user_id AND d.recipient_device_id=kp.device_id AND d.owner_trust_version=$13 AND d.recipient_trust_version=kp.trust_version
AND d.kp_reference=kp.reference AND d.kp_wire_digest=kp.wire_digest AND d.phase='acknowledged' AND d.manifest_digest=$14 AND d.epoch=1
AND d.commit_wire=$15 AND d.welcome_wire=$16 AND d.tree_wire=$17 AND d.owner_signature=$18 AND d.bound_at=$19 AND d.published_at=$20 AND d.expires_at=$21
AND d.commit_digest=sha256(d.commit_wire) AND d.welcome_digest=sha256(d.welcome_wire) AND d.tree_digest=sha256(d.tree_wire)
AND d.commit_length=octet_length(d.commit_wire) AND d.welcome_length=octet_length(d.welcome_wire) AND d.tree_length=octet_length(d.tree_wire)
AND d.ack_digest=$22 AND d.recipient_signature=$23 AND d.acknowledged_at=$24 AND d.artifacts_purged_at IS NULL`,
					f.peerUser, f.fields.RecipientDeviceID.String(), ref, digest, int64(f.fields.RecipientTrust), notBefore, notAfter,
					binding, f.roomID, f.fields.GroupID.String(), f.actor, f.fields.OwnerDeviceID.String(), int64(f.fields.OwnerTrust), manifestDigest[:],
					commit, welcome, tree, sig, time.UnixMicro(boundAt), time.UnixMicro(pubAt), time.UnixMicro(expires),
					ackDigest[:], recipientSig, time.UnixMicro(ackAt)).Scan(&matching)
				require.NoError(t, e)
				require.Equal(t, 1, matching, "exact persisted ACK ledger missing")
				verifyCurrentRecipientScope(chatservice.PairRoomAck)
				verifyOwnerProofs(5)
				// Independently confirm one exact current owner status proof, issued only after
				// the committed ACK, in addition to the four prior delivery operations.
				// This is an observation of historical delivery, never send entitlement.
				ownerRoom, e := f.chat.AuthorizePairRoom(f.auth.ctx, f.actor, f.roomID, chatservice.PairRoomManifestStatus, chatservice.PairRoomOwner)
				require.NoError(t, e)
				require.Equal(t, chatservice.PairRoomAuthorization{RoomID: f.roomID, ActorUserID: f.actor, PeerUserID: f.peerUser,
					OwnerUserID: f.actor, RecipientUserID: f.peerUser, Purpose: chatservice.PairRoomManifestStatus, Role: chatservice.PairRoomOwner}, ownerRoom)
				statusIntent := pubIntent
				statusIntent.Operation = validator.PairProofManifestStatus
				statusDigest, e := validator.PairProofIntentDigest(statusIntent)
				require.NoError(t, e)
				var statusCount int
				e = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_pair_proof_challenges WHERE deployment_id=$1::uuid
AND operation=$8 AND role=$9 AND actor_user_id=$2::uuid AND actor_device_id=$3::uuid AND family_id=$4::uuid AND intent_digest=$5
AND issued_at >= $6 AND used_at IS NOT NULL AND used_at >= issued_at AND used_at < $7`,
					f.deployment.String(), f.actor, f.fields.OwnerDeviceID.String(), beforeOwner.LoginID, statusDigest[:], time.UnixMicro(ackAt), time.UnixMicro(expires),
					int16(validator.PairProofManifestStatus), int16(validator.PairProofOwner)).Scan(&statusCount)
				require.NoError(t, e)
				require.Equal(t, 1, statusCount, "exact single current owner manifest status proof after ACK")
				readIntent.Operation = validator.PairProofAck
				ackIntent, e := validator.PairProofIntentDigest(readIntent)
				require.NoError(t, e)
				e = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER(WHERE operation=3 AND role=2 AND intent_digest=$4 AND used_at IS NOT NULL),
count(*) FILTER(WHERE operation=4 AND role=2 AND intent_digest=$5 AND used_at IS NOT NULL) FROM mls_pair_proof_challenges WHERE actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND deployment_id=$6::uuid`,
					f.peerUser, f.fields.RecipientDeviceID.String(), beforeRecipient.LoginID, readDigest[:], ackIntent[:], f.deployment.String()).Scan(&readCount, &ackCount)
				require.NoError(t, e)
				require.True(t, readCount == 1 && ackCount == 1, "exact single recipient READ and ACK, no retry")
			}
		} else {
			// Android asserts its owner digest reread and unchanged DB/pending
			// state; the retained recipient verifies its original local KP
			// remains pending before producing this bounded linked witness.
			finalRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativeDoneFile, r.readSignal)
			var final nativeCrossProcessOwnerPersistedPublishDone
			require.True(t, json.Unmarshal(finalRaw, &final) == nil, "invalid persisted owner final witness")
			canonicalFinal, err := json.Marshal(final)
			require.NoError(t, err)
			require.True(t, bytes.Equal(canonicalFinal, finalRaw) && final.Version == 7 && final.Run == run.String() &&
				final.PendingSHA == pendingSHA && final.PublishSHA == nativeFixtureSHA(publishedRaw) && final.SealedSHA == pending.SealedSHA, "persisted owner final witness mismatch")
			verifyOwnerProofs(2)
			require.True(t, errors.Is(unix.Fstatat(r.fd, nativeReadReadyFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT))
		}

		absent := []string{nativeControlFile, nativeOwnerArtifactsFile}
		if ackMode != "1" {
			absent = append(absent, nativeAckReadyFile, nativeAckDoneFile)
		}
		for _, name := range absent {
			require.True(t, errors.Is(unix.Fstatat(r.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT), "unexpected fixture artifact or later stage")
		}
		return
	}
	artifactBefore := waitNativeCrossProcessStage(doneCtx, t, r, nativeOwnerArtifactsFile, r.readPublic)
	defer clear(artifactBefore)
	_, err = nativeOwnerArtifactParts(artifactBefore)
	require.NoError(t, err)
	var bound []byte
	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT binding_id FROM mls_pair_deliveries WHERE room_id=$1::uuid AND group_id=$2::uuid AND phase='bound' AND manifest_digest IS NULL AND ack_digest IS NULL AND kp_reference=$3 AND kp_wire_digest=$4`, f.roomID, f.fields.GroupID.String(), ref, digest).Scan(&bound)
	require.NoError(t, err)
	require.Len(t, bound, 32)
	publishReady, err := json.Marshal(nativeCrossProcessTakeReady{Version: 1, Run: run.String(), PublicationSHA: nativeFixtureSHA(artifactBefore)})
	require.NoError(t, err)
	require.NoError(t, r.writeSignal(nativePublishReadyFile, publishReady))
	finalRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativeDoneFile, r.readSignal)
	var final nativeCrossProcessTakeDone
	require.True(t, json.Unmarshal(finalRaw, &final) == nil, "invalid TAKE completion")
	canonicalFinal, err := json.Marshal(final)
	require.NoError(t, err)
	require.True(t, bytes.Equal(finalRaw, canonicalFinal) && final.Version == 5 && final.Epoch == 1 && final.Run == run.String() && final.ProvisionSHA == nativeFixtureSHA(provision) && final.PublicationSHA == publicationSHA, "TAKE completion mismatch")
	binding, err := hex.DecodeString(final.Binding)
	require.True(t, err == nil && len(binding) == 32 && !bytes.Equal(binding, make([]byte, 32)) && hex.EncodeToString(binding) == final.Binding, "invalid native TAKE binding")
	// Independently hash actual native artifact bytes and reconstruct the
	// existing canonical manifest using exact consumed fixture scope, then verify
	// the actual native signature and exact published ledger; no recipient state.
	artifactRaw, err := r.readPublic(nativeOwnerArtifactsFile)
	require.NoError(t, err)
	defer clear(artifactRaw)
	require.True(t, nativeFixtureSHA(artifactRaw) == final.ArtifactSHA, "native artifact file digest mismatch")
	parts, err := nativeOwnerArtifactParts(artifactRaw)
	require.NoError(t, err)
	manifest, err := validator.BuildPairManifest(validator.PairManifestScope{Binding: [32]byte(binding), Room: uuid.MustParse(f.roomID), Group: f.fields.GroupID, OwnerUser: uuid.MustParse(f.actor), OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: uuid.MustParse(f.peerUser), RecipientDevice: f.fields.RecipientDeviceID, OwnerTrust: f.fields.OwnerTrust, RecipientTrust: f.fields.RecipientTrust, Epoch: 1, Reference: [32]byte(ref), WireDigest: [32]byte(digest)}, parts[0], parts[1], parts[2])
	require.NoError(t, err)
	manifestDigest, err := validator.PairManifestDigest(manifest)
	require.NoError(t, err)
	require.True(t, hex.EncodeToString(manifestDigest[:]) == final.ManifestSHA, "native owner manifest mismatch")
	require.True(t, bytes.Equal(binding, bound) && bytes.Equal(artifactRaw, artifactBefore), "native PUBLISH changed bound inputs")
	publishedRaw, err := r.readSignal(nativePublishDoneFile)
	require.NoError(t, err)
	var published nativeCrossProcessPublishDone
	require.True(t, json.Unmarshal(publishedRaw, &published) == nil, "invalid publication witness")
	canonical, err := json.Marshal(published)
	require.NoError(t, err)
	require.True(t, bytes.Equal(canonical, publishedRaw) && published.Version == 1 && published.Run == run.String() && published.Binding == final.Binding && published.ManifestSHA == final.ManifestSHA, "publication witness mismatch")
	sig, err := hex.DecodeString(published.OwnerSignature)
	require.True(t, err == nil && len(sig) == ed25519.SignatureSize && hex.EncodeToString(sig) == published.OwnerSignature, "invalid native signature")
	statement, err := validator.CanonicalPairManifestStatement(manifest)
	require.NoError(t, err)
	require.True(t, ed25519.Verify(owner, statement, sig), "native stable owner signature invalid")
	pubAt, pErr := strconv.ParseInt(published.PublishedAt, 10, 64)
	expires, eErr := strconv.ParseInt(published.ExpiresAt, 10, 64)
	require.True(t, pErr == nil && eErr == nil && pubAt > 0 && expires > pubAt && strconv.FormatInt(pubAt, 10) == published.PublishedAt && strconv.FormatInt(expires, 10) == published.ExpiresAt, "invalid PUBLISH time")
	// Exact originally consumed package and native PUBLISH bytes, no ACK.
	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_key_packages kp JOIN mls_pair_deliveries d ON d.binding_id=kp.pair_delivery_binding_id WHERE kp.user_id=$1::uuid AND kp.device_id=$2::uuid AND kp.reference=$3 AND kp.wire_digest=$4 AND kp.trust_version=$5 AND extract(epoch FROM kp.not_before)::bigint=$6 AND extract(epoch FROM kp.not_after)::bigint=$7 AND kp.wire IS NULL AND kp.consumed_at IS NOT NULL AND kp.retired_at IS NULL AND d.binding_id=$8 AND d.room_id=$9::uuid AND d.group_id=$10::uuid AND d.owner_user_id=$11::uuid AND d.owner_device_id=$12::uuid AND d.recipient_user_id=kp.user_id AND d.recipient_device_id=kp.device_id AND d.owner_trust_version=$13 AND d.recipient_trust_version=kp.trust_version AND d.kp_reference=kp.reference AND d.kp_wire_digest=kp.wire_digest AND d.phase='published' AND d.manifest_digest=$14 AND d.epoch=1 AND d.commit_wire=$15 AND d.welcome_wire=$16 AND d.tree_wire=$17 AND d.owner_signature=$18 AND d.commit_digest=sha256(d.commit_wire) AND d.welcome_digest=sha256(d.welcome_wire) AND d.tree_digest=sha256(d.tree_wire) AND d.commit_length=octet_length(d.commit_wire) AND d.welcome_length=octet_length(d.welcome_wire) AND d.tree_length=octet_length(d.tree_wire) AND d.published_at=$19 AND d.expires_at=$20 AND d.ack_digest IS NULL`, f.peerUser, f.fields.RecipientDeviceID.String(), ref, digest, int64(f.fields.RecipientTrust), notBefore, notAfter, binding, f.roomID, f.fields.GroupID.String(), f.actor, f.fields.OwnerDeviceID.String(), int64(f.fields.OwnerTrust), manifestDigest[:], parts[0], parts[1], parts[2], sig, time.UnixMicro(pubAt), time.UnixMicro(expires)).Scan(&matching)
	require.NoError(t, err)
	require.Equal(t, 1, matching, "exact native owner PUBLISH ledger missing")
	// Independent Auth PG witness of exactly one real recipient READ proof
	// consumed for the known delivered manifest and same active family. The
	// native pending installation is asserted only by the mandatory companion;
	// no local ACK identity is exported or represented as server acceptance.
	readIntent := validator.PairProofIntent{Operation: validator.PairProofRead, Role: validator.PairProofRecipient, Deployment: f.deployment,
		Family: uuid.MustParse(beforeRecipient.LoginID), Room: uuid.MustParse(f.roomID), Group: f.fields.GroupID, OwnerUser: uuid.MustParse(f.actor),
		OwnerDevice: f.fields.OwnerDeviceID, RecipientUser: uuid.MustParse(f.peerUser), RecipientDevice: f.fields.RecipientDeviceID,
		OwnerTrust: f.fields.OwnerTrust, RecipientTrust: f.fields.RecipientTrust, Binding: [32]byte(binding), Reference: [32]byte(ref), Manifest: manifestDigest}
	readDigest, err := validator.PairProofIntentDigest(readIntent)
	require.NoError(t, err)
	var readCount, ackCount int
	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER(WHERE operation=3 AND role=2 AND intent_digest=$4 AND used_at IS NOT NULL), count(*) FILTER(WHERE operation=4) FROM mls_pair_proof_challenges WHERE actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND deployment_id=$5::uuid`, f.peerUser, f.fields.RecipientDeviceID.String(), beforeRecipient.LoginID, readDigest[:], f.deployment.String()).Scan(&readCount, &ackCount)
	require.NoError(t, err)
	require.True(t, readCount == 1 && ackCount == 0, "exact recipient READ required with no ACK")
	// This is a private test checkpoint, not an authorization grant. The
	// actual Auth/Chat ACK must still verify the current recipient proof.
	ackReady, err := json.Marshal(nativeCrossProcessTakeReady{Version: 1, Run: run.String(), PublicationSHA: nativeFixtureSHA(finalRaw)})
	require.NoError(t, err)
	require.NoError(t, r.writeSignal(nativeAckReadyFile, ackReady))
	ackRaw := waitNativeCrossProcessStage(doneCtx, t, r, nativeAckDoneFile, r.readSignal)
	var ack nativeCrossProcessAckDone
	require.True(t, json.Unmarshal(ackRaw, &ack) == nil, "invalid ACK receipt witness")
	canonicalAck, err := json.Marshal(ack)
	require.NoError(t, err)
	require.True(t, bytes.Equal(canonicalAck, ackRaw) && ack.Version == 1 && ack.Run == run.String() && ack.OwnerSealedSHA == "", "ACK receipt witness mismatch")
	ackAt, ackErr := strconv.ParseInt(ack.AcknowledgedAt, 10, 64)
	ackExpires, expiryErr := strconv.ParseInt(ack.ExpiresAt, 10, 64)
	require.True(t, ackErr == nil && expiryErr == nil && ackAt >= pubAt && ackAt < expires && ackExpires == expires &&
		strconv.FormatInt(ackAt, 10) == ack.AcknowledgedAt && strconv.FormatInt(ackExpires, 10) == ack.ExpiresAt, "exact ACK time mismatch")
	ackDigest, err := validator.PairDeliveryAckDigest(manifest)
	require.NoError(t, err)
	require.True(t, hex.EncodeToString(ackDigest[:]) == ack.AckDigest, "exact ACK digest mismatch")
	recipientSig, err := hex.DecodeString(ack.RecipientSignature)
	require.True(t, err == nil && len(recipientSig) == ed25519.SignatureSize && hex.EncodeToString(recipientSig) == ack.RecipientSignature, "invalid registered recipient signature")
	ackStatement, err := validator.CanonicalPairDeliveryAckStatement(manifest)
	require.NoError(t, err)
	require.True(t, ed25519.Verify(recipient, ackStatement, recipientSig), "native recipient ACK signature invalid")
	// Exact real committed registered-device receipt. This is not a
	// cryptographic proof of local state or permission to admit MLS traffic.
	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE binding_id=$1 AND phase='acknowledged' AND manifest_digest=$2 AND ack_digest=$3 AND recipient_signature=$4 AND acknowledged_at=$5 AND expires_at=$6`, binding, manifestDigest[:], ackDigest[:], recipientSig, time.UnixMicro(ackAt), time.UnixMicro(expires)).Scan(&matching)
	require.NoError(t, err)
	require.Equal(t, 1, matching, "exact committed ACK ledger missing")
	readIntent.Operation = validator.PairProofAck
	ackIntent, err := validator.PairProofIntentDigest(readIntent)
	require.NoError(t, err)
	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FILTER(WHERE operation=4 AND role=2 AND intent_digest=$4 AND used_at IS NOT NULL),count(*) FILTER(WHERE operation=4) FROM mls_pair_proof_challenges WHERE actor_user_id=$1::uuid AND actor_device_id=$2::uuid AND family_id=$3::uuid AND deployment_id=$5::uuid`, f.peerUser, f.fields.RecipientDeviceID.String(), beforeRecipient.LoginID, ackIntent[:], f.deployment.String()).Scan(&matching, &ackCount)
	require.NoError(t, err)
	require.True(t, matching == 3 && ackCount == 3, "three fresh exact recipient ACK proofs and one immutable receipt required")

	err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM mls_pair_deliveries WHERE room_id=$1::uuid`, f.roomID).Scan(&inventory)
	require.NoError(t, err)
	require.Equal(t, 1, inventory, "unexpected additional fixture binding")
	for _, s := range []struct{ user, sid, family string }{{f.actor, beforeOwner.SessionID, beforeOwner.LoginID}, {f.peerUser, beforeRecipient.SessionID, beforeRecipient.LoginID}} {
		var count int
		err = f.auth.pool.QueryRow(f.auth.ctx, `SELECT count(*) FROM sessions original JOIN sessions current ON current.id=original.replaced_by WHERE original.id=$1::uuid AND original.user_id=$2::uuid AND original.family_id=$3::uuid AND original.revoked_at IS NOT NULL AND current.user_id=original.user_id AND current.family_id=original.family_id AND current.revoked_at IS NULL AND current.expires_at>clock_timestamp()`, s.sid, s.user, s.family).Scan(&count)
		require.NoError(t, err)
		require.Equal(t, 1, count, "expected actual same-family rotation")
	}
	var st unix.Stat_t
	require.True(t, errors.Is(unix.Fstatat(r.fd, nativeControlFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT), "private control must be consumed")
	require.NoError(t, unix.Fstatat(r.fd, nativeControlClaim, &st, unix.AT_SYMLINK_NOFOLLOW))
	require.True(t, errors.Is(unix.Fstatat(r.fd, nativeOwnerPendingFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT), "ephemeral full mode must not produce a durable owner witness")
	require.True(t, errors.Is(unix.Fstatat(r.fd, nativeReadReadyFile, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT), "ephemeral full mode must not use persisted READ checkpoint")
}
