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

// NewPairOwnerManifestStatusAcceptanceHandler is an unregistered isolated acceptance mux,
// never a production router or legacy fallback. Provisioned deployment and
// mTLS service identities are independent of request and response data.
func NewPairOwnerManifestStatusAcceptanceHandler(cfg *rpctls.Config, authAddr, chatAddr string, deployment uuid.UUID) (http.Handler, func(), error) {
	if cfg == nil || !cfg.Enabled() || deployment == uuid.Nil || authAddr == "" || chatAddr == "" {
		return nil, nil, errors.New("pair owner manifest status acceptance requires mutual TLS and provisioned deployment")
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
	h := pairOwnerManifestStatusAcceptanceHandler{client: pb.NewPairDeliveryChatServiceClient(chat), deployment: deployment}
	mux := http.NewServeMux()
	authenticate := middleware.Authenticate(authv1.NewAuthServiceClient(auth))
	mux.Handle("POST /pair-delivery/owner-manifest-status/challenge", authenticate(http.HandlerFunc(h.challenge)))
	mux.Handle("POST /pair-delivery/owner-manifest-status", authenticate(http.HandlerFunc(h.observe)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), func() { _ = chat.Close(); _ = auth.Close() }, nil
}

type pairOwnerManifestStatusAcceptanceHandler struct {
	client     pb.PairDeliveryChatServiceClient
	deployment uuid.UUID
}

func (h pairOwnerManifestStatusAcceptanceHandler) challenge(w http.ResponseWriter, r *http.Request) {
	ctx, id, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceIssueOwnerManifestStatusChallengeRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	room, e := pairdelivery.CanonicalUUID(req.GetRoomId())
	if _, err := pairdelivery.DecodeOwnerManifestStatusFields(req.GetFields()); e != nil || err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := h.client.IssueOwnerManifestStatusChallenge(ctx, req, grpc.MaxCallRecvMsgSize(4096))
	if err != nil {
		pairAckRPCError(w, err)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	p := resp.GetChallenge()
	recipient, e := pairdelivery.CanonicalUUID(p.GetRecipientUserId())
	actor := uuid.MustParse(id.UserID)
	c, err := pairdelivery.DecodeChallenge(p, room, actor, recipient)
	now := time.Now()
	if e != nil || recipient == actor || err != nil || c.Deployment != h.deployment || c.Family.String() != id.SessionID || !now.Before(c.ExpiresAt) || c.ExpiresAt.After(now.Add(time.Minute)) {
		pairAckBadResponse(w)
		return
	}
	pairAckJSON(w, resp)
}

func (h pairOwnerManifestStatusAcceptanceHandler) observe(w http.ResponseWriter, r *http.Request) {
	ctx, id, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceObserveOwnerManifestRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	room, err := pairdelivery.CanonicalUUID(req.GetRoomId())
	i, e := pairdelivery.DecodeOwnerManifestStatusFields(req.GetFields())
	if err != nil || e != nil {
		pairAckInvalid(w)
		return
	}
	if _, _, e := pairdelivery.DecodeProof(req.GetNonce(), req.GetSignature()); e != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Chat derives current direct participants; Auth verifies exact current
	// owner proof and historical ledger. No discovery or admission.
	resp, e := h.client.ObserveOwnerManifest(ctx, req, grpc.MaxCallRecvMsgSize(4096))
	if e != nil {
		pairAckRPCError(w, e)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	p := resp.GetResult()
	if p == nil {
		pairAckBadResponse(w)
		return
	}
	recipient, e := pairdelivery.CanonicalUUID(p.GetRecipientUserId())
	actor := uuid.MustParse(id.UserID)
	out, err := pairdelivery.DecodeManifestObservation(p, i, room, actor, recipient)
	now := time.Now()
	if e != nil || recipient == actor || err != nil || out.ObservedAt.After(now) || !now.Before(out.ExpiresAt) {
		pairAckBadResponse(w)
		return
	}
	// Fixed bounded observation and optional historical receipt only. No
	// raw artifacts, keys, token or entitlement.
	pairAckJSON(w, resp)
}
