package handler_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/handler"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/service/mocks"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/validator"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

// Exercise the actual admission service with narrowly fake storage. Separate
// real PG/mTLS integration tests establish signature and transaction behavior.
type pairRPCStore struct {
	t         *testing.T
	want      repository.PairAdmissionScope
	intent    pairdelivery.ChallengeIntent
	artifacts pairdelivery.PublishArtifacts
	now       time.Time
	calls     int
	err       error
}

var pairRPCNonce = [32]byte{1}
var pairRPCSignature = [64]byte{2}
var pairRPCRecipientSignature = [64]byte{3}
var pairRPCWire = []byte("synthetic unit fixture key package")

func (s *pairRPCStore) check(scope repository.PairAdmissionScope, op validator.PairProofOperation) {
	s.t.Helper()
	s.calls++
	require.Equal(s.t, s.want, scope)
	require.Equal(s.t, op, scope.Intent.Operation)
}
func (s *pairRPCStore) proof(scope repository.PairAdmissionScope, op validator.PairProofOperation, n [32]byte, sig [64]byte) {
	s.t.Helper()
	s.check(scope, op)
	require.Equal(s.t, pairRPCNonce, n)
	require.Equal(s.t, pairRPCSignature, sig)
}

func (s *pairRPCStore) IssuePairDeliveryChallenge(_ context.Context, scope repository.PairAdmissionScope) (pairdelivery.ChallengeResponse, error) {
	s.check(scope, s.want.Intent.Operation)
	if s.err != nil {
		return pairdelivery.ChallengeResponse{}, s.err
	}
	i := scope.Intent
	digest, err := validator.PairProofIntentDigest(i)
	require.NoError(s.t, err)
	return pairdelivery.ChallengeResponse{Deployment: i.Deployment, Family: i.Family, RoomID: i.Room, OwnerUserID: i.OwnerUser, RecipientUserID: i.RecipientUser, IntentDigest: digest, Nonce: pairRPCNonce, ExpiresAt: s.now.Add(time.Minute)}, nil
}

func (s *pairRPCStore) TakePairDelivery(_ context.Context, scope repository.PairAdmissionScope, n [32]byte, sig [64]byte) (pairdelivery.TakeResponse, error) {
	s.proof(scope, validator.PairProofTake, n, sig)
	if s.err != nil {
		return pairdelivery.TakeResponse{}, s.err
	}
	i := scope.Intent
	return pairdelivery.TakeResponse{Binding: [32]byte{1}, Reference: [32]byte{2}, WireDigest: sha256.Sum256(pairRPCWire), RoomID: i.Room, GroupID: i.Group, PeerUserID: i.RecipientUser, PeerDeviceID: i.RecipientDevice, TrustVersion: i.RecipientTrust, Wire: pairRPCWire, NotBefore: s.now.Add(-time.Hour), NotAfter: s.now.Add(48 * time.Hour), BoundAt: s.now, ExpiresAt: s.now.Add(time.Hour)}, nil
}

func (s *pairRPCStore) PublishPairDelivery(_ context.Context, scope repository.PairAdmissionScope, n [32]byte, sig [64]byte, a pairdelivery.PublishArtifacts) (pairdelivery.PublishReceipt, error) {
	s.proof(scope, validator.PairProofPublish, n, sig)
	require.Equal(s.t, s.artifacts, a)
	if s.err != nil {
		return pairdelivery.PublishReceipt{}, s.err
	}
	return pairdelivery.PublishReceipt{Binding: scope.Intent.Binding, Manifest: scope.Intent.Manifest, PublishedAt: s.now, ExpiresAt: s.now.Add(time.Hour)}, nil
}

func (s *pairRPCStore) ReadPairDelivery(_ context.Context, scope repository.PairAdmissionScope, n [32]byte, sig [64]byte) (pairdelivery.ReadResponse, error) {
	s.proof(scope, validator.PairProofRead, n, sig)
	if s.err != nil {
		return pairdelivery.ReadResponse{}, s.err
	}
	i := scope.Intent
	return pairdelivery.ReadResponse{RoomID: i.Room, OwnerUserID: i.OwnerUser, RecipientUserID: i.RecipientUser, Intent: s.intent, KPWireDigest: sha256.Sum256(pairRPCWire), Epoch: 1, Artifacts: s.artifacts, PublishedAt: s.now, ExpiresAt: s.now.Add(time.Hour)}, nil
}

func (s *pairRPCStore) AckPairDelivery(_ context.Context, scope repository.PairAdmissionScope, n [32]byte, sig [64]byte, inner [64]byte) (pairdelivery.AckReceipt, error) {
	s.proof(scope, validator.PairProofAck, n, sig)
	require.Equal(s.t, pairRPCRecipientSignature, inner)
	if s.err != nil {
		return pairdelivery.AckReceipt{}, s.err
	}
	digest, err := validator.PairDeliveryAckDigestForIntent(scope.Intent)
	require.NoError(s.t, err)
	return pairdelivery.AckReceipt{Binding: scope.Intent.Binding, Manifest: scope.Intent.Manifest, AckDigest: digest, RecipientSignature: inner, AcknowledgedAt: s.now, ExpiresAt: s.now.Add(time.Hour)}, nil
}

const pairRPCActor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const pairRPCPeer = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
const pairRPCSession = "11111111-1111-4111-8111-111111111111"
const pairRPCFamily = "22222222-2222-4222-8222-222222222222"
const pairRPCToken = "synthetic-access-token"

func newPairRPCFixture(t *testing.T, op validator.PairProofOperation) (*handler.PairDeliveryAcceptanceRPC, *pairRPCStore, *mocks.MockTokenManager, *mocks.MockSessionRepository) {
	t.Helper()
	tokens := mocks.NewMockTokenManager(t)
	sessions := mocks.NewMockSessionRepository(t)
	auth, err := service.NewService(mocks.NewMockUserRepository(t), sessions, service.NewArgon2idHasher(service.Argon2idParams{MemoryKiB: 1024, Time: 1, Parallelism: 2, SaltLength: 16, KeyLength: 32}), tokens, slog.Default())
	require.NoError(t, err)
	actor, peer := uuid.MustParse(pairRPCActor), uuid.MustParse(pairRPCPeer)
	fields := pairdelivery.TakeFields{GroupID: uuid.New(), OwnerDeviceID: uuid.New(), RecipientDeviceID: uuid.New(), OwnerTrust: 1, RecipientTrust: 2}
	i := validator.PairProofIntent{Operation: op, Role: validator.PairProofOwner, Deployment: uuid.New(), Family: uuid.MustParse(pairRPCFamily), Room: uuid.New(), Group: fields.GroupID, OwnerUser: actor, RecipientUser: peer, OwnerDevice: fields.OwnerDeviceID, RecipientDevice: fields.RecipientDeviceID, OwnerTrust: fields.OwnerTrust, RecipientTrust: fields.RecipientTrust}
	intent := pairdelivery.ChallengeIntent{Fields: fields, Role: pairdelivery.Owner}
	switch op {
	case validator.PairProofTake:
		intent.Operation = pairdelivery.Take
	case validator.PairProofPublish:
		intent.Operation = pairdelivery.Publish
	case validator.PairProofRead:
		intent.Operation = pairdelivery.Read
	case validator.PairProofAck:
		intent.Operation = pairdelivery.Ack
	default:
		t.Fatal("unexpected test operation")
	}
	if op == validator.PairProofRead || op == validator.PairProofAck {
		i.Role = validator.PairProofRecipient
		i.OwnerUser, i.RecipientUser = peer, actor
		intent.Role = pairdelivery.Recipient
	}
	artifacts := pairdelivery.PublishArtifacts{Commit: []byte("commit"), Welcome: []byte("welcome"), Tree: []byte("tree"), OwnerSignature: [64]byte{4}}
	if op != validator.PairProofTake {
		i.Binding, i.Reference = [32]byte{5}, [32]byte{6}
		m, err := validator.BuildPairManifest(validator.PairManifestScope{Binding: i.Binding, Room: i.Room, Group: i.Group, OwnerUser: i.OwnerUser, RecipientUser: i.RecipientUser, OwnerDevice: i.OwnerDevice, RecipientDevice: i.RecipientDevice, OwnerTrust: i.OwnerTrust, RecipientTrust: i.RecipientTrust, Reference: i.Reference, Epoch: 1, WireDigest: sha256.Sum256(pairRPCWire)}, artifacts.Commit, artifacts.Welcome, artifacts.Tree)
		require.NoError(t, err)
		i.Manifest, err = validator.PairManifestDigest(m)
		require.NoError(t, err)
		intent.Binding, intent.Reference, intent.Manifest = i.Binding, i.Reference, i.Manifest
	}
	store := &pairRPCStore{t: t, want: repository.PairAdmissionScope{Deployment: i.Deployment, Actor: actor, Session: uuid.MustParse(pairRPCSession), Intent: i}, intent: intent, artifacts: artifacts, now: time.Now().UTC().Truncate(time.Microsecond)}
	a, err := service.NewPairDeliveryAdmission(auth, store, i.Deployment)
	require.NoError(t, err)
	return handler.NewPairDeliveryAcceptanceRPC(a), store, tokens, sessions
}

func pairRPCExpectActive(tokens *mocks.MockTokenManager, sessions *mocks.MockSessionRepository) {
	tokens.EXPECT().Validate(pairRPCToken).Return(&jwt.Claims{UserID: pairRPCActor, SessionID: pairRPCSession, TokenType: jwt.AccessToken}, nil).Once()
	sessions.EXPECT().ActiveFamily(mock.Anything, pairRPCActor, pairRPCSession).Return(pairRPCFamily, nil).Once()
}

type pairRPCMethod func(context.Context, *handler.PairDeliveryAcceptanceRPC, proto.Message) (proto.Message, error)
type pairRPCRequest func(*pairRPCStore) proto.Message
type pairRPCCheck func(*testing.T, *pairRPCStore, proto.Message)

type pairRPCSpec struct {
	name    string
	op      validator.PairProofOperation
	request pairRPCRequest
	invoke  pairRPCMethod
	check   pairRPCCheck
	extra   string
}

func pairRPCMutate(req proto.Message, field string) proto.Message {
	out := proto.Clone(req)
	p := out.ProtoReflect()
	for j := 0; j < p.Descriptor().Fields().Len(); j++ {
		f := p.Descriptor().Fields().Get(j)
		if string(f.Name()) == field {
			p.Clear(f)
			return out
		}
	}
	panic("unknown test fixture field")
}

func TestPairAcceptanceAuthRPC(t *testing.T) {
	specs := []pairRPCSpec{
		{name: "IssueTakeChallenge", op: validator.PairProofTake, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceIssueTakeChallengeRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodeFields(s.intent.Fields)}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.IssueTakeChallenge(ctx, p.(*pb.PairDeliveryAuthServiceIssueTakeChallengeRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeChallenge(out.(*pb.PairDeliveryAuthServiceIssueTakeChallengeResponse).GetChallenge(), s.want.Intent.Room, s.want.Intent.OwnerUser, s.want.Intent.RecipientUser)
			require.NoError(t, err)
			require.Equal(t, s.want.Intent.Deployment, r.Deployment)
			require.Equal(t, s.want.Intent.Family, r.Family)
			require.Equal(t, pairRPCNonce, r.Nonce)
			digest, err := validator.PairProofIntentDigest(s.want.Intent)
			require.NoError(t, err)
			require.Equal(t, digest, r.IntentDigest)
		}, extra: ""},
		{name: "Take", op: validator.PairProofTake, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceTakeRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodeFields(s.intent.Fields), Nonce: pairRPCNonce[:], Signature: pairRPCSignature[:]}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.Take(ctx, p.(*pb.PairDeliveryAuthServiceTakeRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeTake(out.(*pb.PairDeliveryAuthServiceTakeResponse).GetResult(), pairdelivery.RoomScope{RoomID: s.want.Intent.Room, PeerUserID: uuid.MustParse(pairRPCPeer)}, s.intent.Fields)
			require.NoError(t, err)
			require.Equal(t, pairRPCWire, r.Wire)
			require.Equal(t, [32]byte{1}, r.Binding)
		}, extra: ""},
		{name: "IssuePublishChallenge", op: validator.PairProofPublish, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceIssuePublishChallengeRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodePublishFields(s.intent)}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.IssuePublishChallenge(ctx, p.(*pb.PairDeliveryAuthServiceIssuePublishChallengeRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeChallenge(out.(*pb.PairDeliveryAuthServiceIssuePublishChallengeResponse).GetChallenge(), s.want.Intent.Room, s.want.Intent.OwnerUser, s.want.Intent.RecipientUser)
			require.NoError(t, err)
			require.Equal(t, s.want.Intent.Deployment, r.Deployment)
			require.Equal(t, s.want.Intent.Family, r.Family)
			require.Equal(t, pairRPCNonce, r.Nonce)
			digest, err := validator.PairProofIntentDigest(s.want.Intent)
			require.NoError(t, err)
			require.Equal(t, digest, r.IntentDigest)
		}, extra: ""},
		{name: "Publish", op: validator.PairProofPublish, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServicePublishRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodePublishFields(s.intent), Nonce: pairRPCNonce[:], Signature: pairRPCSignature[:], Artifacts: pairdelivery.EncodePublishArtifacts(s.artifacts)}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.Publish(ctx, p.(*pb.PairDeliveryAuthServicePublishRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodePublishReceipt(out.(*pb.PairDeliveryAuthServicePublishResponse).GetReceipt(), s.intent)
			require.NoError(t, err)
			require.Equal(t, s.now.UnixMicro(), r.PublishedAt.UnixMicro())
		}, extra: "artifacts"},
		{name: "IssueReadChallenge", op: validator.PairProofRead, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceIssueReadChallengeRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodeReadFields(s.intent)}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.IssueReadChallenge(ctx, p.(*pb.PairDeliveryAuthServiceIssueReadChallengeRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeChallenge(out.(*pb.PairDeliveryAuthServiceIssueReadChallengeResponse).GetChallenge(), s.want.Intent.Room, s.want.Intent.OwnerUser, s.want.Intent.RecipientUser)
			require.NoError(t, err)
			require.Equal(t, s.want.Intent.Deployment, r.Deployment)
			require.Equal(t, s.want.Intent.Family, r.Family)
			require.Equal(t, pairRPCNonce, r.Nonce)
			digest, err := validator.PairProofIntentDigest(s.want.Intent)
			require.NoError(t, err)
			require.Equal(t, digest, r.IntentDigest)
		}, extra: ""},
		{name: "Read", op: validator.PairProofRead, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceReadRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodeReadFields(s.intent), Nonce: pairRPCNonce[:], Signature: pairRPCSignature[:]}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.Read(ctx, p.(*pb.PairDeliveryAuthServiceReadRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeReadResponse(out.(*pb.PairDeliveryAuthServiceReadResponse).GetResult(), s.intent, s.want.Intent.Room, s.want.Intent.OwnerUser, s.want.Intent.RecipientUser)
			require.NoError(t, err)
			require.Equal(t, s.artifacts, r.Artifacts)
		}, extra: ""},
		{name: "IssueAckChallenge", op: validator.PairProofAck, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceIssueAckChallengeRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodeAckFields(s.intent)}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.IssueAckChallenge(ctx, p.(*pb.PairDeliveryAuthServiceIssueAckChallengeRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeChallenge(out.(*pb.PairDeliveryAuthServiceIssueAckChallengeResponse).GetChallenge(), s.want.Intent.Room, s.want.Intent.OwnerUser, s.want.Intent.RecipientUser)
			require.NoError(t, err)
			require.Equal(t, s.want.Intent.Deployment, r.Deployment)
			require.Equal(t, s.want.Intent.Family, r.Family)
			require.Equal(t, pairRPCNonce, r.Nonce)
			digest, err := validator.PairProofIntentDigest(s.want.Intent)
			require.NoError(t, err)
			require.Equal(t, digest, r.IntentDigest)
		}, extra: ""},
		{name: "Ack", op: validator.PairProofAck, request: func(s *pairRPCStore) proto.Message {
			return &pb.PairDeliveryAuthServiceAckRequest{AccessToken: pairRPCToken, RoomId: s.want.Intent.Room.String(), PeerUserId: pairRPCPeer, Fields: pairdelivery.EncodeAckFields(s.intent), Nonce: pairRPCNonce[:], Signature: pairRPCSignature[:], RecipientSignature: pairRPCRecipientSignature[:]}
		}, invoke: func(ctx context.Context, h *handler.PairDeliveryAcceptanceRPC, p proto.Message) (proto.Message, error) {
			return h.Ack(ctx, p.(*pb.PairDeliveryAuthServiceAckRequest))
		}, check: func(t *testing.T, s *pairRPCStore, out proto.Message) {
			r, err := pairdelivery.DecodeAckReceipt(out.(*pb.PairDeliveryAuthServiceAckResponse).GetReceipt(), s.intent, pairRPCRecipientSignature, s.want.Intent.Room, s.want.Intent.OwnerUser, s.want.Intent.RecipientUser)
			require.NoError(t, err)
			require.Equal(t, s.now.UnixMicro(), r.AcknowledgedAt.UnixMicro())
		}, extra: "recipient_signature"},
	}
	for _, spec := range specs {
		t.Run(spec.name, func(t *testing.T) {
			h, store, tokens, sessions := newPairRPCFixture(t, spec.op)
			ctx := verifiedServiceContext(t, "chat")
			request := spec.request(store)
			checkError := func(ctx context.Context, rpc *handler.PairDeliveryAcceptanceRPC, req proto.Message, code codes.Code, message string) {
				t.Helper()
				out, err := spec.invoke(ctx, rpc, req)
				require.Nil(t, out)
				require.Equal(t, code, status.Code(err))
				if message != "" {
					require.Equal(t, message, status.Convert(err).Message())
				}
			}
			checkError(context.Background(), h, request, codes.Unauthenticated, "")
			checkError(verifiedServiceContext(t, "gateway"), h, request, codes.PermissionDenied, "")
			checkError(ctx, handler.NewPairDeliveryAcceptanceRPC(nil), request, codes.Unimplemented, "private pair admission unavailable")
			unknown := proto.Clone(request)
			unknown.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
			checkError(ctx, h, unknown, codes.InvalidArgument, "invalid pair request")
			checkError(ctx, h, pairRPCMutate(request, "room_id"), codes.InvalidArgument, "invalid pair scope")
			checkError(ctx, h, pairRPCMutate(request, "fields"), codes.InvalidArgument, "invalid pair fields")
			if request.ProtoReflect().Descriptor().Fields().ByName("nonce") != nil {
				checkError(ctx, h, pairRPCMutate(request, "nonce"), codes.InvalidArgument, "invalid pair proof")
			}
			if spec.extra == "artifacts" {
				checkError(ctx, h, pairRPCMutate(request, spec.extra), codes.InvalidArgument, "invalid pair artifacts")
			}
			if spec.extra == "recipient_signature" {
				checkError(ctx, h, pairRPCMutate(request, spec.extra), codes.InvalidArgument, "invalid recipient signature")
			}
			checkError(ctx, h, pairRPCMutate(request, "access_token"), codes.Unauthenticated, "invalid access token")
			tokens.EXPECT().Validate(pairRPCToken).Return(&jwt.Claims{UserID: pairRPCActor, SessionID: pairRPCSession, TokenType: jwt.AccessToken}, nil).Once()
			sessions.EXPECT().ActiveFamily(mock.Anything, pairRPCActor, pairRPCSession).Return("", nil).Once()
			checkError(ctx, h, request, codes.Unauthenticated, "invalid access token")
			require.Zero(t, store.calls, "unverified, malformed or revoked requests must not reach storage")

			for _, failure := range []struct {
				err     error
				code    codes.Code
				message string
			}{
				{repository.ErrPairAdmissionInvalid, codes.PermissionDenied, "pair admission rejected"},
				{repository.ErrPairAdmissionLimit, codes.ResourceExhausted, "pair admission limit"},
				{repository.ErrKeyPackageNotFound, codes.NotFound, "key package unavailable"},
				{errors.New("private fixture storage detail"), codes.Unavailable, "pair admission unavailable"},
			} {
				before := store.calls
				store.err = failure.err
				pairRPCExpectActive(tokens, sessions)
				checkError(ctx, h, request, failure.code, failure.message)
				require.Equal(t, before+1, store.calls, "must not retry or fall back")
			}
			store.err = nil
			pairRPCExpectActive(tokens, sessions)
			out, err := spec.invoke(ctx, h, request)
			require.NoError(t, err)
			require.NotNil(t, out)
			spec.check(t, store, out)
			require.Equal(t, 5, store.calls, "one storage call per authenticated request")
		})
	}
}
