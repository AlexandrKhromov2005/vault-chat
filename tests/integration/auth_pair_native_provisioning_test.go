package integration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	authhandler "github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	chathandler "github.com/AlexandrKhromov2005/vault-chat/internal/chat/handler"
)

// Test-only, public fixture handshake. Canonical ASCII JSON, bounded and exact;
// no credentials, seeds, file paths, discovery, or arbitrary network destinations.
// A trusted parent provides a unique run UUID separately before the proposal.
type pairNativePublicProposal struct {
	Version      int    `json:"version"`
	Run          string `json:"run"`
	OwnerKey     string `json:"owner_key"`
	RecipientKey string `json:"recipient_key"`
}

type pairNativePublicProvision struct {
	Version         int    `json:"version"`
	Run             string `json:"run"`
	ProposalSHA256  string `json:"proposal_sha256"`
	Origin          string `json:"origin"`
	CADer           []byte `json:"ca_der"`
	Deployment      string `json:"deployment"`
	Room            string `json:"room"`
	Group           string `json:"group"`
	OwnerUser       string `json:"owner_user"`
	OwnerDevice     string `json:"owner_device"`
	RecipientUser   string `json:"recipient_user"`
	RecipientDevice string `json:"recipient_device"`
	OwnerKey        string `json:"owner_key"`
	RecipientKey    string `json:"recipient_key"`
	OwnerTrust      int    `json:"owner_trust"`
	RecipientTrust  int    `json:"recipient_trust"`
}

var errPairNativeProposal = errors.New("invalid synthetic native public proposal")

func decodePairNativeProposal(raw []byte, run uuid.UUID) (pairNativePublicProposal, ed25519.PublicKey, ed25519.PublicKey, error) {
	var p pairNativePublicProposal
	if run == uuid.Nil || len(raw) == 0 || len(raw) > 512 || json.Unmarshal(raw, &p) != nil || p.Version != 1 || p.Run != run.String() {
		return p, nil, nil, errPairNativeProposal
	}
	// Canonical roundtrip rejects unknown/duplicate keys, aliases, whitespace,
	// alternate escaping, trailing values and noncanonical numbers.
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canonical) {
		return p, nil, nil, errPairNativeProposal
	}
	owner, err := hex.DecodeString(p.OwnerKey)
	if err != nil || hex.EncodeToString(owner) != p.OwnerKey || validator.ValidateDevicePublicKey(owner) != nil {
		return p, nil, nil, errPairNativeProposal
	}
	recipient, err := hex.DecodeString(p.RecipientKey)
	if err != nil || hex.EncodeToString(recipient) != p.RecipientKey || validator.ValidateDevicePublicKey(recipient) != nil || bytes.Equal(owner, recipient) {
		return p, nil, nil, errPairNativeProposal
	}
	return p, ed25519.PublicKey(owner), ed25519.PublicKey(recipient), nil
}

// Only the actual test fixture provides identities, origin and CA. Public
// projection is bound to the exact proposal bytes, not a received challenge.
// Trust version here is fixture-provisioned 1; no production enrollment or
// native accepted state is claimed. Refresh tokens stay separate and private.
func makePairNativePublicProvision(t *testing.T, run uuid.UUID, raw []byte, f pairPrivateFixture, bridge pairNativeHTTPSBridge) []byte {
	t.Helper()
	proposal, owner, recipient, err := decodePairNativeProposal(raw, run)
	require.NoError(t, err)
	require.Empty(t, f.key)
	require.Empty(t, f.peerKey)
	require.Equal(t, f.deployment, bridge.deployment)
	require.NotEqual(t, uuid.Nil, bridge.deployment)
	origin, err := url.Parse(bridge.origin)
	require.NoError(t, err)
	port, err := strconv.Atoi(origin.Port())
	require.NoError(t, err)
	require.True(t, port > 0 && port <= 65535 && strconv.Itoa(port) == origin.Port() && origin.Scheme == "https" && origin.Hostname() == "127.0.0.1" && origin.User == nil && origin.Path == "" && origin.RawQuery == "" && origin.Fragment == "" && origin.String() == bridge.origin)
	require.NotEmpty(t, bridge.caDER)
	require.LessOrEqual(t, len(bridge.caDER), 4096)
	own, err := f.auth.repo.GetDevice(f.auth.ctx, f.actor, f.fields.OwnerDeviceID.String())
	require.NoError(t, err)
	peer, err := f.auth.repo.GetDevice(f.auth.ctx, f.peerUser, f.fields.RecipientDeviceID.String())
	require.NoError(t, err)
	require.Equal(t, []byte(owner), own.PublicKey)
	require.Equal(t, []byte(recipient), peer.PublicKey)
	require.Nil(t, own.RevokedAt)
	require.Nil(t, peer.RevokedAt)
	ownTrust, err := f.auth.repo.GetDeviceTrust(f.auth.ctx, f.actor)
	require.NoError(t, err)
	peerTrust, err := f.auth.repo.GetDeviceTrust(f.auth.ctx, f.peerUser)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ownTrust.Version)
	require.Equal(t, uint64(1), peerTrust.Version)
	digest := sha256.Sum256(raw)
	p := pairNativePublicProvision{Version: 1, Run: run.String(), ProposalSHA256: hex.EncodeToString(digest[:]), Origin: bridge.origin, CADer: bridge.caDER, Deployment: f.deployment.String(), Room: f.roomID, Group: f.fields.GroupID.String(), OwnerUser: f.actor, OwnerDevice: f.fields.OwnerDeviceID.String(), RecipientUser: f.peerUser, RecipientDevice: f.fields.RecipientDeviceID.String(), OwnerKey: proposal.OwnerKey, RecipientKey: proposal.RecipientKey, OwnerTrust: 1, RecipientTrust: 1}
	encoded, err := json.Marshal(p)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), 8192)
	return encoded
}

const nativePublicGoldenProposal = `{"version":1,"run":"00000000-0000-4000-8000-0000000000a1","owner_key":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","recipient_key":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"}`

func TestPairNativePublicProposalCanonical(t *testing.T) {
	run := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	raw := []byte(nativePublicGoldenProposal)
	p, owner, recipient, err := decodePairNativeProposal(raw, run)
	require.NoError(t, err)
	require.Equal(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public(), owner)
	require.Equal(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)).Public(), recipient)
	for _, bad := range [][]byte{append([]byte(" "), raw...), bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1), bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"seed":"denied"`), 1), bytes.Replace(raw, []byte(p.RecipientKey), []byte(p.OwnerKey), 1), bytes.Replace(raw, []byte(p.RecipientKey), bytes.Repeat([]byte("0"), 64), 1), append(bytes.Clone(raw), []byte(`{}`)...), bytes.Repeat([]byte("x"), 513)} {
		_, _, _, err = decodePairNativeProposal(bad, run)
		require.ErrorIs(t, err, errPairNativeProposal)
	}
	_, _, _, err = decodePairNativeProposal(raw, uuid.New())
	require.ErrorIs(t, err, errPairNativeProposal)
}

func TestPairNativePublicProvisionActualRegisteredPGAndTLS(t *testing.T) {
	run := uuid.New()
	owner, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	recipient, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	raw, err := json.Marshal(pairNativePublicProposal{Version: 1, Run: run.String(), OwnerKey: hex.EncodeToString(owner), RecipientKey: hex.EncodeToString(recipient)})
	require.NoError(t, err)
	_, own, peer, err := decodePairNativeProposal(raw, run)
	require.NoError(t, err)
	f := newPairPrivateFixtureWithPublicKeys(t, own, peer)
	cfg := keyPackageRPCConfigs(t)
	dial := func(caller, target, addr string) *grpc.ClientConn {
		t.Helper()
		conn, e := cfg[caller].Dial(addr, target)
		require.NoError(t, e)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	authNormal := keyPackageRPCListener(t, cfg["auth"], func(s *grpc.Server) { authv1.RegisterAuthServiceServer(s, authhandler.NewAuthGRPCHandler(f.auth.svc)) })
	authPair := pairAcceptanceListener(t, cfg["auth"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryAuthServiceServer(s, authhandler.NewPairDeliveryAcceptanceRPC(f.admission))
	})
	ch := chathandler.NewGRPCHandler(f.chat, nil, authv1.NewAuthServiceClient(dial("chat", "auth", authNormal)), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	chatPair := pairAcceptanceListener(t, cfg["chat"], func(s *grpc.Server) {
		pb.RegisterPairDeliveryChatServiceServer(s, chathandler.NewPairDeliveryAcceptanceRPC(ch, pb.NewPairDeliveryAuthServiceClient(dial("chat", "auth", authPair))))
	})
	bridge := newPairNativeHTTPSBridge(t, cfg["gateway"], authNormal, chatPair, f.deployment)
	provision := makePairNativePublicProvision(t, run, raw, f, bridge)
	var p pairNativePublicProvision
	require.NoError(t, json.Unmarshal(provision, &p))
	require.Equal(t, run.String(), p.Run)
	require.Equal(t, bridge.origin, p.Origin)
	require.Equal(t, bridge.caDER, p.CADer)
	require.Equal(t, f.deployment.String(), p.Deployment)
	require.Equal(t, f.roomID, p.Room)
	require.Equal(t, f.fields.GroupID.String(), p.Group)
	require.Equal(t, hex.EncodeToString(owner), p.OwnerKey)
	require.Equal(t, hex.EncodeToString(recipient), p.RecipientKey)
	require.False(t, bytes.Contains(provision, []byte(f.peerRefresh)))
	require.False(t, bytes.Contains(provision, []byte(f.peerAccess)))
	// Private control is bound to the exact public provision and actual fixture
	// families, never included in the public descriptor. Tokens are synthetic.
	controlRaw := makePairNativePrivateControl(t, run, raw, provision, f, bridge)
	defer clear(controlRaw)
	var control pairNativePrivateControl
	require.NoError(t, json.Unmarshal(controlRaw, &control))
	provisionDigest := sha256.Sum256(provision)
	require.Equal(t, hex.EncodeToString(provisionDigest[:]), control.ProvisionSHA256)
	require.Equal(t, p.Run, control.Run)
	require.Equal(t, p.Deployment, control.Deployment)
	require.Equal(t, p.Origin, control.Origin)
	require.Equal(t, p.OwnerUser, control.OwnerUser)
	require.Equal(t, p.OwnerDevice, control.OwnerDevice)
	require.Equal(t, p.RecipientUser, control.RecipientUser)
	require.Equal(t, p.RecipientDevice, control.RecipientDevice)
	require.True(t, control.OwnerRefresh == f.ownerRefresh && control.RecipientRefresh == f.peerRefresh, "fixture credential mismatch")
	require.False(t, bytes.Contains(provision, []byte(control.OwnerRefresh)))
	// Actual TLS/refresh still uses the registered synthetic account and family.
	before, err := f.auth.svc.ValidateToken(f.auth.ctx, f.peerAccess)
	require.NoError(t, err)
	require.Equal(t, before.LoginID, control.RecipientFamily)
	access := bridge.refresh(f.auth.ctx, t, control.RecipientRefresh, f.peerUser)
	after, err := f.auth.svc.ValidateToken(f.auth.ctx, access)
	require.NoError(t, err)
	require.NotEqual(t, before.SessionID, after.SessionID)
	require.Equal(t, before.LoginID, after.LoginID)
}
