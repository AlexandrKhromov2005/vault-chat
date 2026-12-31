package handler

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/service"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

// These unit tests verify Chat's typed forwarding and independent membership
// checks. The actual Auth/PostgreSQL/mTLS integration tests are separate.
type pairChatRPCClient struct {
	pb.PairDeliveryAuthServiceClient
	t     *testing.T
	want  proto.Message
	resp  proto.Message
	err   error
	calls int
}

func (c *pairChatRPCClient) call(req proto.Message) {
	c.t.Helper()
	c.calls++
	require.True(c.t, proto.Equal(c.want, req), "exact Auth scope, original bearer, and typed payload required")
}

type pairChatRPCSpec struct {
	name                                         string
	request, authRequest, authResponse, response proto.Message
	responseField, extra                         string
	take                                         bool
	invoke                                       func(context.Context, *PairDeliveryAcceptanceRPC, proto.Message) (proto.Message, error)
}

func pairChatClear(m proto.Message, name string) proto.Message {
	out := proto.Clone(m)
	p := out.ProtoReflect()
	for j := 0; j < p.Descriptor().Fields().Len(); j++ {
		f := p.Descriptor().Fields().Get(j)
		if string(f.Name()) == name {
			p.Clear(f)
			return out
		}
	}
	panic("unknown test fixture field")
}

func TestPairAcceptanceChatRPC(t *testing.T) {
	fields := pairHandlerTakeFields()
	actor, peer, room := uuid.MustParse(pairHandlerActor), uuid.MustParse(pairHandlerPeer), uuid.MustParse(pairHandlerRoom)
	now := time.Now().UTC().Truncate(time.Microsecond)
	ownerChallenge := pairdelivery.ChallengeResponse{Deployment: uuid.New(), Family: uuid.New(), RoomID: room, OwnerUserID: actor, RecipientUserID: peer, IntentDigest: [32]byte{1}, Nonce: [32]byte{2}, ExpiresAt: now.Add(time.Minute)}
	recipientChallenge := ownerChallenge
	recipientChallenge.OwnerUserID, recipientChallenge.RecipientUserID = peer, actor
	wire := []byte("synthetic unit key package")
	take := pairdelivery.TakeResponse{Binding: [32]byte{1}, Reference: [32]byte{2}, WireDigest: sha256.Sum256(wire), RoomID: room, GroupID: fields.GroupID, PeerUserID: peer, PeerDeviceID: fields.RecipientDeviceID, TrustVersion: fields.RecipientTrust, Wire: wire, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), BoundAt: now, ExpiresAt: now.Add(time.Hour)}
	publish := pairdelivery.ChallengeIntent{Operation: pairdelivery.Publish, Role: pairdelivery.Owner, Fields: fields, Binding: [32]byte{1}, Reference: [32]byte{2}, Manifest: [32]byte{3}}
	read := publish
	read.Operation, read.Role = pairdelivery.Read, pairdelivery.Recipient
	ack := read
	ack.Operation = pairdelivery.Ack
	artifacts := pairdelivery.PublishArtifacts{Commit: []byte("commit"), Welcome: []byte("welcome"), Tree: []byte("tree"), OwnerSignature: [64]byte{4}}
	pubReceipt := pairdelivery.PublishReceipt{Binding: publish.Binding, Manifest: publish.Manifest, PublishedAt: now, ExpiresAt: now.Add(time.Hour)}
	readResult := pairdelivery.ReadResponse{RoomID: room, OwnerUserID: peer, RecipientUserID: actor, Intent: read, KPWireDigest: sha256.Sum256(wire), Epoch: 1, Artifacts: artifacts, PublishedAt: now, ExpiresAt: now.Add(time.Hour)}
	nonce, sig, inner := [32]byte{1}, [64]byte{2}, [64]byte{3}
	digest, err := pairdelivery.ExpectedAckDigest(ack, room, peer, actor)
	require.NoError(t, err)
	ackReceipt := pairdelivery.AckReceipt{Binding: ack.Binding, Manifest: ack.Manifest, AckDigest: digest, RecipientSignature: inner, AcknowledgedAt: now, ExpiresAt: now.Add(time.Hour)}
	specs := []pairChatRPCSpec{
		{name: "IssueTakeChallenge", request: &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeFields(fields)}, authRequest: &pb.PairDeliveryAuthServiceIssueTakeChallengeRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeFields(fields)}, authResponse: &pb.PairDeliveryAuthServiceIssueTakeChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, response: &pb.PairDeliveryChatServiceIssueTakeChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, responseField: "challenge", extra: "", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.IssueTakeChallenge(ctx, r.(*pb.PairDeliveryChatServiceIssueTakeChallengeRequest))
		}},
		{name: "Take", request: &pb.PairDeliveryChatServiceTakeRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeFields(fields), Nonce: nonce[:], Signature: sig[:]}, authRequest: &pb.PairDeliveryAuthServiceTakeRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeFields(fields), Nonce: nonce[:], Signature: sig[:]}, authResponse: &pb.PairDeliveryAuthServiceTakeResponse{Result: pairdelivery.EncodeTake(take)}, response: &pb.PairDeliveryChatServiceTakeResponse{Result: pairdelivery.EncodeTake(take)}, responseField: "result", extra: "", take: true, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.Take(ctx, r.(*pb.PairDeliveryChatServiceTakeRequest))
		}},
		{name: "IssuePublishChallenge", request: &pb.PairDeliveryChatServiceIssuePublishChallengeRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodePublishFields(publish)}, authRequest: &pb.PairDeliveryAuthServiceIssuePublishChallengeRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodePublishFields(publish)}, authResponse: &pb.PairDeliveryAuthServiceIssuePublishChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, response: &pb.PairDeliveryChatServiceIssuePublishChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, responseField: "challenge", extra: "", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.IssuePublishChallenge(ctx, r.(*pb.PairDeliveryChatServiceIssuePublishChallengeRequest))
		}},
		{name: "Publish", request: &pb.PairDeliveryChatServicePublishRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodePublishFields(publish), Nonce: nonce[:], Signature: sig[:], Artifacts: pairdelivery.EncodePublishArtifacts(artifacts)}, authRequest: &pb.PairDeliveryAuthServicePublishRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodePublishFields(publish), Nonce: nonce[:], Signature: sig[:], Artifacts: pairdelivery.EncodePublishArtifacts(artifacts)}, authResponse: &pb.PairDeliveryAuthServicePublishResponse{Receipt: pairdelivery.EncodePublishReceipt(pubReceipt)}, response: &pb.PairDeliveryChatServicePublishResponse{Receipt: pairdelivery.EncodePublishReceipt(pubReceipt)}, responseField: "receipt", extra: "artifacts", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.Publish(ctx, r.(*pb.PairDeliveryChatServicePublishRequest))
		}},
		{name: "IssueReadChallenge", request: &pb.PairDeliveryChatServiceIssueReadChallengeRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeReadFields(read)}, authRequest: &pb.PairDeliveryAuthServiceIssueReadChallengeRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeReadFields(read)}, authResponse: &pb.PairDeliveryAuthServiceIssueReadChallengeResponse{Challenge: pairdelivery.EncodeChallenge(recipientChallenge)}, response: &pb.PairDeliveryChatServiceIssueReadChallengeResponse{Challenge: pairdelivery.EncodeChallenge(recipientChallenge)}, responseField: "challenge", extra: "", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.IssueReadChallenge(ctx, r.(*pb.PairDeliveryChatServiceIssueReadChallengeRequest))
		}},
		{name: "Read", request: &pb.PairDeliveryChatServiceReadRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeReadFields(read), Nonce: nonce[:], Signature: sig[:]}, authRequest: &pb.PairDeliveryAuthServiceReadRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeReadFields(read), Nonce: nonce[:], Signature: sig[:]}, authResponse: &pb.PairDeliveryAuthServiceReadResponse{Result: pairdelivery.EncodeReadResponse(readResult)}, response: &pb.PairDeliveryChatServiceReadResponse{Result: pairdelivery.EncodeReadResponse(readResult)}, responseField: "result", extra: "", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.Read(ctx, r.(*pb.PairDeliveryChatServiceReadRequest))
		}},
		{name: "IssueAckChallenge", request: &pb.PairDeliveryChatServiceIssueAckChallengeRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeAckFields(ack)}, authRequest: &pb.PairDeliveryAuthServiceIssueAckChallengeRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeAckFields(ack)}, authResponse: &pb.PairDeliveryAuthServiceIssueAckChallengeResponse{Challenge: pairdelivery.EncodeChallenge(recipientChallenge)}, response: &pb.PairDeliveryChatServiceIssueAckChallengeResponse{Challenge: pairdelivery.EncodeChallenge(recipientChallenge)}, responseField: "challenge", extra: "", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.IssueAckChallenge(ctx, r.(*pb.PairDeliveryChatServiceIssueAckChallengeRequest))
		}},
		{name: "Ack", request: &pb.PairDeliveryChatServiceAckRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeAckFields(ack), Nonce: nonce[:], Signature: sig[:], RecipientSignature: inner[:]}, authRequest: &pb.PairDeliveryAuthServiceAckRequest{AccessToken: pairHandlerToken, PeerUserId: pairHandlerPeer, RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeAckFields(ack), Nonce: nonce[:], Signature: sig[:], RecipientSignature: inner[:]}, authResponse: &pb.PairDeliveryAuthServiceAckResponse{Receipt: pairdelivery.EncodeAckReceipt(ackReceipt)}, response: &pb.PairDeliveryChatServiceAckResponse{Receipt: pairdelivery.EncodeAckReceipt(ackReceipt)}, responseField: "receipt", extra: "recipient_signature", take: false, invoke: func(ctx context.Context, h *PairDeliveryAcceptanceRPC, r proto.Message) (proto.Message, error) {
			return h.Ack(ctx, r.(*pb.PairDeliveryChatServiceAckRequest))
		}},
	}
	for _, spec := range specs {
		t.Run(spec.name, func(t *testing.T) {
			h, rooms, id := newPairBoundaryHandler()
			client := &pairChatRPCClient{t: t, want: spec.authRequest, resp: spec.authResponse}
			rpc := NewPairDeliveryAcceptanceRPC(h, client)
			ctx := pairBoundaryTestContext(t, "gateway", true)
			checkError := func(ctx context.Context, target *PairDeliveryAcceptanceRPC, req proto.Message, code codes.Code, message string) {
				t.Helper()
				out, err := spec.invoke(ctx, target, req)
				require.Nil(t, out)
				require.Equal(t, code, status.Code(err))
				if message != "" {
					require.Equal(t, message, status.Convert(err).Message())
				}
			}
			checkError(pairBoundaryTestContext(t, "", true), rpc, spec.request, codes.Unauthenticated, "")
			checkError(pairBoundaryTestContext(t, "auth", true), rpc, spec.request, codes.PermissionDenied, "")
			checkError(ctx, NewPairDeliveryAcceptanceRPC(h, nil), spec.request, codes.Unimplemented, "private pair admission unavailable")
			unknown := proto.Clone(spec.request)
			unknown.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
			checkError(ctx, rpc, unknown, codes.InvalidArgument, "invalid pair request")
			checkError(ctx, rpc, pairChatClear(spec.request, "fields"), codes.InvalidArgument, "invalid pair fields")
			if spec.request.ProtoReflect().Descriptor().Fields().ByName("nonce") != nil {
				checkError(ctx, rpc, pairChatClear(spec.request, "nonce"), codes.InvalidArgument, "invalid pair proof")
			}
			if spec.extra == "artifacts" {
				checkError(ctx, rpc, pairChatClear(spec.request, spec.extra), codes.InvalidArgument, "invalid pair artifacts")
			}
			if spec.extra == "recipient_signature" {
				checkError(ctx, rpc, pairChatClear(spec.request, spec.extra), codes.InvalidArgument, "invalid recipient signature")
			}
			require.Zero(t, rooms.reads)
			require.Zero(t, rooms.reserves)

			checkError(pairBoundaryTestContext(t, "gateway", false), rpc, spec.request, codes.Unauthenticated, "")
			id.valid = false
			checkError(ctx, rpc, spec.request, codes.Unauthenticated, "")
			id.valid = true
			rooms.readErr, rooms.reserveErr = service.ErrRoomKeyPackageIneligible, service.ErrRoomKeyPackageIneligible
			checkError(ctx, rpc, spec.request, codes.NotFound, "room not found")
			rooms.readErr, rooms.reserveErr = nil, nil
			require.Zero(t, client.calls, "denial must not send an Auth RPC")

			reads, reserves := rooms.reads, rooms.reserves
			for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.NotFound, codes.ResourceExhausted, codes.InvalidArgument, codes.Internal} {
				client.err = status.Error(code, "private storage detail")
				want, msg := code, "pair admission rejected"
				if code == codes.Internal {
					want, msg = codes.Unavailable, "pair admission unavailable"
				}
				before := client.calls
				checkError(ctx, rpc, spec.request, want, msg)
				require.Equal(t, before+1, client.calls, "no retry or fallback")
			}
			client.err = nil
			client.resp = nil
			checkError(ctx, rpc, spec.request, codes.Internal, "invalid pair response")
			client.resp = pairChatClear(spec.authResponse, spec.responseField)
			checkError(ctx, rpc, spec.request, codes.Internal, "invalid pair response")
			client.resp = spec.authResponse
			out, err := spec.invoke(ctx, rpc, spec.request)
			require.NoError(t, err)
			require.True(t, proto.Equal(spec.response, out), "exact validated typed projection")
			require.Equal(t, 9, client.calls)
			require.Equal(t, pairHandlerActor, rooms.actor)
			require.Equal(t, pairHandlerRoom, rooms.room)
			require.Equal(t, pairHandlerToken, id.token)
			if spec.take {
				require.Equal(t, 9, rooms.reserves-reserves, "each execute TAKE has its own reservation")
				require.Equal(t, reads, rooms.reads)
			} else {
				require.Equal(t, 9, rooms.reads-reads, "current membership rechecked on every request")
				require.Equal(t, reserves, rooms.reserves, "other operations never charge TAKE budget")
			}
		})
	}
}

func (c *pairChatRPCClient) IssueTakeChallenge(_ context.Context, req *pb.PairDeliveryAuthServiceIssueTakeChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceIssueTakeChallengeResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceIssueTakeChallengeResponse), nil
}

func (c *pairChatRPCClient) Take(_ context.Context, req *pb.PairDeliveryAuthServiceTakeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceTakeResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceTakeResponse), nil
}

func (c *pairChatRPCClient) IssuePublishChallenge(_ context.Context, req *pb.PairDeliveryAuthServiceIssuePublishChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceIssuePublishChallengeResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceIssuePublishChallengeResponse), nil
}

func (c *pairChatRPCClient) Publish(_ context.Context, req *pb.PairDeliveryAuthServicePublishRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServicePublishResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServicePublishResponse), nil
}

func (c *pairChatRPCClient) IssueReadChallenge(_ context.Context, req *pb.PairDeliveryAuthServiceIssueReadChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceIssueReadChallengeResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceIssueReadChallengeResponse), nil
}

func (c *pairChatRPCClient) Read(_ context.Context, req *pb.PairDeliveryAuthServiceReadRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceReadResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceReadResponse), nil
}

func (c *pairChatRPCClient) IssueAckChallenge(_ context.Context, req *pb.PairDeliveryAuthServiceIssueAckChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceIssueAckChallengeResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceIssueAckChallengeResponse), nil
}

func (c *pairChatRPCClient) Ack(_ context.Context, req *pb.PairDeliveryAuthServiceAckRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceAckResponse, error) {
	c.call(req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryAuthServiceAckResponse), nil
}
