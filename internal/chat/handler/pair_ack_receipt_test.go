package handler

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
)

type ackReceiptTestClient struct {
	pb.PairDeliveryAuthServiceClient
	response *pb.PairDeliveryAuthServiceAckResponse
	calls    int
}

func (c *ackReceiptTestClient) Ack(_ context.Context, _ *pb.PairDeliveryAuthServiceAckRequest, _ ...grpc.CallOption) (*pb.PairDeliveryAuthServiceAckResponse, error) {
	c.calls++
	return c.response, nil
}
func TestPairDeliveryAckChatRejectsWrongNonzeroDigest(t *testing.T) {
	h, rooms, _ := newPairBoundaryHandler()
	ctx := pairBoundaryTestContext(t, "gateway", true)
	i := pairdelivery.ChallengeIntent{Operation: pairdelivery.Ack, Role: pairdelivery.Recipient, Fields: pairHandlerTakeFields(), Binding: [32]byte{1}, Reference: [32]byte{2}, Manifest: [32]byte{3}}
	sig := [64]byte{4}
	room, owner, recipient := uuid.MustParse(pairHandlerRoom), uuid.MustParse(pairHandlerPeer), uuid.MustParse(pairHandlerActor)
	digest, e := pairdelivery.ExpectedAckDigest(i, room, owner, recipient)
	require.NoError(t, e)
	now := time.UnixMicro(time.Now().UnixMicro())
	receipt := pairdelivery.AckReceipt{Binding: i.Binding, Manifest: i.Manifest, AckDigest: digest, RecipientSignature: sig, AcknowledgedAt: now, ExpiresAt: now.Add(time.Hour)}
	fake := &ackReceiptTestClient{}
	rpc := NewPairDeliveryAcceptanceRPC(h, fake)
	request := &pb.PairDeliveryChatServiceAckRequest{RoomId: pairHandlerRoom, Fields: pairdelivery.EncodeAckFields(i), Nonce: make([]byte, 32), Signature: make([]byte, 64), RecipientSignature: sig[:]}
	request.Nonce[0] = 1
	request.Signature[0] = 2
	wrong := receipt
	wrong.AckDigest[0] ^= 1
	require.NotEqual(t, [32]byte{}, wrong.AckDigest)
	fake.response = &pb.PairDeliveryAuthServiceAckResponse{Receipt: pairdelivery.EncodeAckReceipt(wrong)}
	out, e := rpc.Ack(ctx, request)
	require.Equal(t, codes.Internal, status.Code(e))
	require.Nil(t, out)
	require.Equal(t, 1, fake.calls)
	fake.response = &pb.PairDeliveryAuthServiceAckResponse{Receipt: pairdelivery.EncodeAckReceipt(receipt)}
	out, e = rpc.Ack(ctx, request)
	require.NoError(t, e)
	r, e := pairdelivery.DecodeAckReceipt(out.GetReceipt(), i, sig, room, owner, recipient)
	require.NoError(t, e)
	require.Equal(t, receipt, r)
	require.Equal(t, 2, fake.calls)
	require.Equal(t, 2, rooms.reads)
	require.Zero(t, rooms.reserves)
	// Reversing independently authenticated owner/recipient cannot validate response.
	r, e = pairdelivery.DecodeAckReceipt(out.GetReceipt(), i, sig, room, recipient, owner)
	require.Error(t, e)
	require.Equal(t, pairdelivery.AckReceipt{}, r)
}
