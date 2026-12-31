package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// NewPairTakeAcceptanceHandler is an unregistered private acceptance mux.
// Never install on the production router. The provisioned deployment and
// service identities are independent of request and response data.
func NewPairTakeAcceptanceHandler(cfg *rpctls.Config, authAddr, chatAddr string, deployment uuid.UUID) (http.Handler, func(), error) {
	if cfg == nil || !cfg.Enabled() || deployment == uuid.Nil || authAddr == "" || chatAddr == "" {
		return nil, nil, errors.New("pair take acceptance requires mutual TLS and provisioned deployment")
	}
	auth, err := cfg.Dial(authAddr, "auth")
	if err != nil {
		return nil, nil, err
	}
	chat, err := cfg.Dial(chatAddr, "chat")
	if err != nil {
		_ = auth.Close()
		return nil, nil, err
	}
	h := pairTakeAcceptanceHandler{client: pb.NewPairDeliveryChatServiceClient(chat), deployment: deployment}
	mux := http.NewServeMux()
	authenticate := middleware.Authenticate(authv1.NewAuthServiceClient(auth))
	mux.Handle("POST /pair-delivery/take/challenge", authenticate(http.HandlerFunc(h.challenge)))
	mux.Handle("POST /pair-delivery/take", authenticate(http.HandlerFunc(h.take)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), func() { _ = chat.Close(); _ = auth.Close() }, nil
}

type pairTakeAcceptanceHandler struct {
	client     pb.PairDeliveryChatServiceClient
	deployment uuid.UUID
}

func (h pairTakeAcceptanceHandler) challenge(w http.ResponseWriter, r *http.Request) {
	ctx, id, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceIssueTakeChallengeRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	room, e := pairdelivery.CanonicalUUID(req.GetRoomId())
	if _, err := pairdelivery.DecodeFields(req.GetFields()); e != nil || err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := h.client.IssueTakeChallenge(ctx, req, grpc.MaxCallRecvMsgSize(4096))
	if err != nil {
		pairAckRPCError(w, err)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	p := resp.GetChallenge()
	peer, e := pairdelivery.CanonicalUUID(p.GetRecipientUserId())
	actor := uuid.MustParse(id.UserID)
	c, err := pairdelivery.DecodeChallenge(p, room, actor, peer)
	now := time.Now()
	if e != nil || peer == actor || err != nil || c.Deployment != h.deployment || c.Family.String() != id.SessionID || !now.Before(c.ExpiresAt) || c.ExpiresAt.After(now.Add(time.Minute)) {
		pairAckBadResponse(w)
		return
	}
	pairAckJSON(w, resp)
}

func (h pairTakeAcceptanceHandler) take(w http.ResponseWriter, r *http.Request) {
	ctx, id, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceTakeRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	room, e := pairdelivery.CanonicalUUID(req.GetRoomId())
	fields, err := pairdelivery.DecodeFields(req.GetFields())
	if e != nil || err != nil {
		pairAckInvalid(w)
		return
	}
	if _, _, err := pairdelivery.DecodeProof(req.GetNonce(), req.GetSignature()); err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// 16KiB opaque wire plus bounded typed metadata. No retries on one-shot TAKE.
	resp, err := h.client.Take(ctx, req, grpc.MaxCallRecvMsgSize(20*1024))
	if err != nil {
		pairAckRPCError(w, err)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	p := resp.GetResult()
	peer, e := pairdelivery.CanonicalUUID(p.GetPeerUserId())
	if _, err := pairdelivery.DecodeTake(p, pairdelivery.RoomScope{RoomID: room, PeerUserID: peer}, fields); e != nil || peer.String() == id.UserID || err != nil {
		pairAckBadResponse(w)
		return
	}
	// Chat derives the peer from authoritative membership and Auth consumes
	// the exact signed proof atomically. Client must verify independently
	// expected peer/device and native package metadata before native create.
	pairAckJSON(w, resp)
}
