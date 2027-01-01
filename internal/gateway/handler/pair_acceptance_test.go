package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// Unit-only Chat client; separate real Gateway/Auth/Chat mTLS+PG acceptance
// exercises transport, authorization and current server state end to end.
type pairGatewayClient struct {
	pb.PairDeliveryChatServiceClient
	t          *testing.T
	want, resp proto.Message
	err        error
	calls      int
}

const pairGatewayToken = "synthetic-pair-token"

func (c *pairGatewayClient) call(ctx context.Context, req proto.Message) {
	c.t.Helper()
	c.calls++
	require.True(c.t, proto.Equal(c.want, req), "exact decoded HTTP request")
	md, ok := metadata.FromOutgoingContext(ctx)
	require.True(c.t, ok)
	require.Equal(c.t, []string{"Bearer " + pairGatewayToken}, md.Get("authorization"))
	deadline, ok := ctx.Deadline()
	require.True(c.t, ok)
	require.WithinDuration(c.t, time.Now().Add(10*time.Second), deadline, time.Second)
}

type pairGatewaySpec struct {
	name                 string
	request, response    proto.Message
	responseField, extra string
	challenge            bool
	handler              func(*pairGatewayClient, uuid.UUID) http.HandlerFunc
}

func pairGatewayClear(m proto.Message, name string) proto.Message {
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

func pairGatewayRequest(t *testing.T, m proto.Message, id *middleware.Identity) *http.Request {
	t.Helper()
	b, err := protojson.Marshal(m)
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "/private-test-only", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	if id != nil {
		r = r.WithContext(middleware.WithIdentity(r.Context(), *id))
	}
	return r
}

func TestPairAcceptanceGatewayRequiresProvisionedTLS(t *testing.T) {
	for name, makeHandler := range map[string]func(*rpctls.Config, string, string, uuid.UUID) (http.Handler, func(), error){
		"take": NewPairTakeAcceptanceHandler, "publish": NewPairPublishAcceptanceHandler, "read": NewPairReadAcceptanceHandler, "ack": NewPairAckAcceptanceHandler, "owner-status": NewPairOwnerManifestStatusAcceptanceHandler,
	} {
		t.Run(name, func(t *testing.T) {
			h, closeFn, err := makeHandler(nil, "synthetic-auth", "synthetic-chat", uuid.New())
			require.Error(t, err)
			require.Nil(t, h)
			require.Nil(t, closeFn)
		})
	}
}

func TestPairAcceptanceGatewayHTTP(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	actor, peer, room, deployment, family := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	id := middleware.Identity{UserID: actor.String(), SessionID: family.String(), Token: pairGatewayToken, ExpiresAt: now.Add(time.Hour)}
	fields := pairdelivery.TakeFields{GroupID: uuid.New(), OwnerDeviceID: uuid.New(), RecipientDeviceID: uuid.New(), OwnerTrust: 1, RecipientTrust: 2}
	ownerChallenge := pairdelivery.ChallengeResponse{Deployment: deployment, Family: family, RoomID: room, OwnerUserID: actor, RecipientUserID: peer, IntentDigest: [32]byte{1}, Nonce: [32]byte{2}, ExpiresAt: now.Add(30 * time.Second)}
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
	statusIntent := publish
	statusIntent.Operation = pairdelivery.ManifestStatus
	statusResult := pairdelivery.ManifestObservation{RoomID: room, OwnerUserID: actor, RecipientUserID: peer, Intent: statusIntent, Epoch: 1, Phase: pairdelivery.ManifestPublished, PublishedAt: now, ObservedAt: now, ExpiresAt: now.Add(time.Hour)}
	ackIntent := statusIntent
	ackIntent.Operation, ackIntent.Role = pairdelivery.Ack, pairdelivery.Recipient
	ownerAckDigest, err := pairdelivery.ExpectedAckDigest(ackIntent, room, actor, peer)
	require.NoError(t, err)
	acknowledgedResult := statusResult
	acknowledgedResult.Phase = pairdelivery.ManifestAcknowledged
	acknowledgedResult.Ack = &pairdelivery.AckReceipt{Binding: statusIntent.Binding, Manifest: statusIntent.Manifest, AckDigest: ownerAckDigest, RecipientSignature: inner, AcknowledgedAt: now, ExpiresAt: now.Add(time.Hour)}
	specs := []pairGatewaySpec{
		{name: "IssueOwnerManifestStatusChallenge", request: &pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeRequest{RoomId: room.String(), Fields: pairdelivery.EncodeOwnerManifestStatusFields(statusIntent)}, response: &pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, responseField: "challenge", challenge: true, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairOwnerManifestStatusAcceptanceHandler{client: c, deployment: d}).challenge
		}},
		{name: "ObserveOwnerManifestPublished", request: &pb.PairDeliveryChatServiceObserveOwnerManifestRequest{RoomId: room.String(), Fields: pairdelivery.EncodeOwnerManifestStatusFields(statusIntent), Nonce: nonce[:], Signature: sig[:]}, response: &pb.PairDeliveryChatServiceObserveOwnerManifestResponse{Result: pairdelivery.EncodeManifestObservation(statusResult)}, responseField: "result", handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairOwnerManifestStatusAcceptanceHandler{client: c, deployment: d}).observe
		}},
		{name: "ObserveOwnerManifestAcknowledged", request: &pb.PairDeliveryChatServiceObserveOwnerManifestRequest{RoomId: room.String(), Fields: pairdelivery.EncodeOwnerManifestStatusFields(statusIntent), Nonce: nonce[:], Signature: sig[:]}, response: &pb.PairDeliveryChatServiceObserveOwnerManifestResponse{Result: pairdelivery.EncodeManifestObservation(acknowledgedResult)}, responseField: "result", handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairOwnerManifestStatusAcceptanceHandler{client: c, deployment: d}).observe
		}},
		{name: "IssueTakeChallenge", request: &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{RoomId: room.String(), Fields: pairdelivery.EncodeFields(fields)}, response: &pb.PairDeliveryChatServiceIssueTakeChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, responseField: "challenge", extra: "", challenge: true, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairTakeAcceptanceHandler{client: c, deployment: d}).challenge
		}},
		{name: "Take", request: &pb.PairDeliveryChatServiceTakeRequest{RoomId: room.String(), Fields: pairdelivery.EncodeFields(fields), Nonce: nonce[:], Signature: sig[:]}, response: &pb.PairDeliveryChatServiceTakeResponse{Result: pairdelivery.EncodeTake(take)}, responseField: "result", extra: "", challenge: false, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairTakeAcceptanceHandler{client: c, deployment: d}).take
		}},
		{name: "IssuePublishChallenge", request: &pb.PairDeliveryChatServiceIssuePublishChallengeRequest{RoomId: room.String(), Fields: pairdelivery.EncodePublishFields(publish)}, response: &pb.PairDeliveryChatServiceIssuePublishChallengeResponse{Challenge: pairdelivery.EncodeChallenge(ownerChallenge)}, responseField: "challenge", extra: "", challenge: true, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairPublishAcceptanceHandler{client: c, deployment: d}).challenge
		}},
		{name: "Publish", request: &pb.PairDeliveryChatServicePublishRequest{RoomId: room.String(), Fields: pairdelivery.EncodePublishFields(publish), Nonce: nonce[:], Signature: sig[:], Artifacts: pairdelivery.EncodePublishArtifacts(artifacts)}, response: &pb.PairDeliveryChatServicePublishResponse{Receipt: pairdelivery.EncodePublishReceipt(pubReceipt)}, responseField: "receipt", extra: "artifacts", challenge: false, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairPublishAcceptanceHandler{client: c, deployment: d}).publish
		}},
		{name: "IssueReadChallenge", request: &pb.PairDeliveryChatServiceIssueReadChallengeRequest{RoomId: room.String(), Fields: pairdelivery.EncodeReadFields(read)}, response: &pb.PairDeliveryChatServiceIssueReadChallengeResponse{Challenge: pairdelivery.EncodeChallenge(recipientChallenge)}, responseField: "challenge", extra: "", challenge: true, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairReadAcceptanceHandler{client: c, deployment: d}).challenge
		}},
		{name: "Read", request: &pb.PairDeliveryChatServiceReadRequest{RoomId: room.String(), Fields: pairdelivery.EncodeReadFields(read), Nonce: nonce[:], Signature: sig[:]}, response: &pb.PairDeliveryChatServiceReadResponse{Result: pairdelivery.EncodeReadResponse(readResult)}, responseField: "result", extra: "", challenge: false, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairReadAcceptanceHandler{client: c, deployment: d}).read
		}},
		{name: "IssueAckChallenge", request: &pb.PairDeliveryChatServiceIssueAckChallengeRequest{RoomId: room.String(), Fields: pairdelivery.EncodeAckFields(ack)}, response: &pb.PairDeliveryChatServiceIssueAckChallengeResponse{Challenge: pairdelivery.EncodeChallenge(recipientChallenge)}, responseField: "challenge", extra: "", challenge: true, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairAckAcceptanceHandler{client: c, deployment: d}).challenge
		}},
		{name: "Ack", request: &pb.PairDeliveryChatServiceAckRequest{RoomId: room.String(), Fields: pairdelivery.EncodeAckFields(ack), Nonce: nonce[:], Signature: sig[:], RecipientSignature: inner[:]}, response: &pb.PairDeliveryChatServiceAckResponse{Receipt: pairdelivery.EncodeAckReceipt(ackReceipt)}, responseField: "receipt", extra: "recipient_signature", challenge: false, handler: func(c *pairGatewayClient, d uuid.UUID) http.HandlerFunc {
			return (pairAckAcceptanceHandler{client: c, deployment: d}).ack
		}},
	}
	for _, spec := range specs {
		t.Run(spec.name, func(t *testing.T) {
			client := &pairGatewayClient{t: t, want: spec.request, resp: spec.response}
			h := spec.handler(client, deployment)
			checkError := func(r *http.Request, code int, message string) {
				t.Helper()
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				require.Equal(t, code, rec.Code)
				require.NotContains(t, rec.Body.String(), "private storage detail")
				require.NotContains(t, rec.Body.String(), pairGatewayToken)
				if message != "" {
					require.Contains(t, rec.Body.String(), message)
				}
			}
			checkError(pairGatewayRequest(t, spec.request, nil), http.StatusUnauthorized, "authentication required")
			expired := id
			expired.ExpiresAt = now.Add(-time.Second)
			checkError(pairGatewayRequest(t, spec.request, &expired), http.StatusUnauthorized, "authentication required")
			badFamily := id
			badFamily.SessionID = "invalid-family"
			checkError(pairGatewayRequest(t, spec.request, &badFamily), http.StatusUnauthorized, "authentication required")
			wrongMedia := pairGatewayRequest(t, spec.request, &id)
			wrongMedia.Header.Set("Content-Type", "text/plain")
			checkError(wrongMedia, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			unknown := httptest.NewRequest(http.MethodPost, "/private-test-only", strings.NewReader(`{"actor_user_id":"synthetic"}`))
			unknown.Header.Set("Content-Type", "application/json")
			unknown = unknown.WithContext(middleware.WithIdentity(unknown.Context(), id))
			checkError(unknown, http.StatusBadRequest, "invalid pair request")
			limit := 4096
			if spec.extra == "artifacts" {
				limit = maxPairPublishHTTPBytes
			}
			oversized := httptest.NewRequest(http.MethodPost, "/private-test-only", strings.NewReader(strings.Repeat("x", limit+1)))
			oversized.Header.Set("Content-Type", "application/json")
			oversized = oversized.WithContext(middleware.WithIdentity(oversized.Context(), id))
			checkError(oversized, http.StatusRequestEntityTooLarge, "request body is too large")
			checkError(pairGatewayRequest(t, pairGatewayClear(spec.request, "room_id"), &id), http.StatusBadRequest, "invalid pair request")
			checkError(pairGatewayRequest(t, pairGatewayClear(spec.request, "fields"), &id), http.StatusBadRequest, "invalid pair request")
			if !spec.challenge {
				checkError(pairGatewayRequest(t, pairGatewayClear(spec.request, "nonce"), &id), http.StatusBadRequest, "invalid pair request")
			}
			if spec.extra != "" {
				checkError(pairGatewayRequest(t, pairGatewayClear(spec.request, spec.extra), &id), http.StatusBadRequest, "invalid pair request")
			}
			require.Zero(t, client.calls, "invalid requests never reach Chat")

			for _, failure := range []struct {
				code codes.Code
				http int
			}{
				{codes.PermissionDenied, http.StatusForbidden},
				{codes.ResourceExhausted, http.StatusTooManyRequests},
				{codes.Unavailable, http.StatusServiceUnavailable},
			} {
				client.err = status.Error(failure.code, "private storage detail")
				before := client.calls
				checkError(pairGatewayRequest(t, spec.request, &id), failure.http, "pair request failed")
				require.Equal(t, before+1, client.calls, "no retry")
			}
			client.err = nil
			client.resp = nil
			checkError(pairGatewayRequest(t, spec.request, &id), http.StatusInternalServerError, "invalid pair response")
			client.resp = pairGatewayClear(spec.response, spec.responseField)
			checkError(pairGatewayRequest(t, spec.request, &id), http.StatusInternalServerError, "invalid pair response")
			if spec.challenge {
				// A structurally valid but foreign challenge cannot establish
				// the independently provisioned deployment or current family.
				for _, field := range []string{"deployment", "family", "expires_at_unix_micros"} {
					wrong := proto.Clone(spec.response)
					p := wrong.ProtoReflect()
					ch := p.Mutable(p.Descriptor().Fields().ByName("challenge")).Message()
					descriptor := ch.Descriptor().Fields().ByName(protoreflect.Name(field))
					if field == "expires_at_unix_micros" {
						ch.Set(descriptor, protoreflect.ValueOfInt64(now.Add(-time.Second).UnixMicro()))
					} else {
						ch.Set(descriptor, protoreflect.ValueOfString(uuid.NewString()))
					}
					client.resp = wrong
					checkError(pairGatewayRequest(t, spec.request, &id), http.StatusInternalServerError, "invalid pair response")
				}
			}
			if statusResp, ok := spec.response.(*pb.PairDeliveryChatServiceObserveOwnerManifestResponse); ok {
				wrong := proto.Clone(statusResp).(*pb.PairDeliveryChatServiceObserveOwnerManifestResponse)
				wrong.Result.OwnerUserId = uuid.NewString()
				client.resp = wrong
				checkError(pairGatewayRequest(t, spec.request, &id), http.StatusInternalServerError, "invalid pair response")
				wrong = proto.Clone(statusResp).(*pb.PairDeliveryChatServiceObserveOwnerManifestResponse)
				wrong.Result.ObservedAtUnixMicros = now.Add(time.Minute).UnixMicro()
				client.resp = wrong
				checkError(pairGatewayRequest(t, spec.request, &id), http.StatusInternalServerError, "invalid pair response")
				if statusResp.Result.Ack != nil {
					wrong = proto.Clone(statusResp).(*pb.PairDeliveryChatServiceObserveOwnerManifestResponse)
					wrong.Result.Ack.AckDigest[0] ^= 1
					client.resp = wrong
					checkError(pairGatewayRequest(t, spec.request, &id), http.StatusInternalServerError, "invalid pair response")
				}
			}
			client.resp = spec.response
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, pairGatewayRequest(t, spec.request, &id))
			require.Equal(t, http.StatusOK, rec.Code)
			require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			out := spec.response.ProtoReflect().New().Interface()
			require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), out))
			require.True(t, proto.Equal(spec.response, out), "exact successful typed payload")
			require.NotContains(t, rec.Body.String(), pairGatewayToken)
			wantCalls := 6
			if spec.challenge {
				wantCalls += 3
			}
			if statusResp, ok := spec.response.(*pb.PairDeliveryChatServiceObserveOwnerManifestResponse); ok {
				wantCalls += 2
				if statusResp.Result.Ack != nil {
					wantCalls++
				}
			}
			require.Equal(t, wantCalls, client.calls)
		})
	}
}

func (c *pairGatewayClient) IssueTakeChallenge(ctx context.Context, req *pb.PairDeliveryChatServiceIssueTakeChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceIssueTakeChallengeResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceIssueTakeChallengeResponse), nil
}

func (c *pairGatewayClient) Take(ctx context.Context, req *pb.PairDeliveryChatServiceTakeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceTakeResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceTakeResponse), nil
}

func (c *pairGatewayClient) IssuePublishChallenge(ctx context.Context, req *pb.PairDeliveryChatServiceIssuePublishChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceIssuePublishChallengeResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceIssuePublishChallengeResponse), nil
}

func (c *pairGatewayClient) Publish(ctx context.Context, req *pb.PairDeliveryChatServicePublishRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServicePublishResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServicePublishResponse), nil
}

func (c *pairGatewayClient) IssueReadChallenge(ctx context.Context, req *pb.PairDeliveryChatServiceIssueReadChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceIssueReadChallengeResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceIssueReadChallengeResponse), nil
}

func (c *pairGatewayClient) Read(ctx context.Context, req *pb.PairDeliveryChatServiceReadRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceReadResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceReadResponse), nil
}

func (c *pairGatewayClient) IssueAckChallenge(ctx context.Context, req *pb.PairDeliveryChatServiceIssueAckChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceIssueAckChallengeResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceIssueAckChallengeResponse), nil
}

func (c *pairGatewayClient) Ack(ctx context.Context, req *pb.PairDeliveryChatServiceAckRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceAckResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceAckResponse), nil
}

func (c *pairGatewayClient) IssueOwnerManifestStatusChallenge(ctx context.Context, req *pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeResponse), nil
}
func (c *pairGatewayClient) ObserveOwnerManifest(ctx context.Context, req *pb.PairDeliveryChatServiceObserveOwnerManifestRequest, _ ...grpc.CallOption) (*pb.PairDeliveryChatServiceObserveOwnerManifestResponse, error) {
	c.call(ctx, req)
	if c.err != nil {
		return nil, c.err
	}
	if c.resp == nil {
		return nil, nil
	}
	return c.resp.(*pb.PairDeliveryChatServiceObserveOwnerManifestResponse), nil
}
