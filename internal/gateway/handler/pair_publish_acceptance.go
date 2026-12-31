package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// NewPairPublishAcceptanceHandler is an unregistered isolated acceptance mux,
// never a production router or legacy fallback. Provisioned deployment and
// mTLS service identities are independent of request and response data.
func NewPairPublishAcceptanceHandler(cfg *rpctls.Config, authAddr, chatAddr string, deployment uuid.UUID) (http.Handler, func(), error) {
	if cfg == nil || !cfg.Enabled() || deployment == uuid.Nil || authAddr == "" || chatAddr == "" {
		return nil, nil, errors.New("pair publish acceptance requires mutual TLS and provisioned deployment")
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
	h := pairPublishAcceptanceHandler{client: pb.NewPairDeliveryChatServiceClient(chat), deployment: deployment}
	mux := http.NewServeMux()
	authenticate := middleware.Authenticate(authv1.NewAuthServiceClient(auth))
	mux.Handle("POST /pair-delivery/publish/challenge", authenticate(http.HandlerFunc(h.challenge)))
	mux.Handle("POST /pair-delivery/publish", authenticate(http.HandlerFunc(h.publish)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), func() { _ = chat.Close(); _ = auth.Close() }, nil
}

type pairPublishAcceptanceHandler struct {
	client     pb.PairDeliveryChatServiceClient
	deployment uuid.UUID
}

// Only PUBLISH may receive the base64 expansion of three bounded artifacts.
// The dedicated JSON cap (~448KiB) leaves limited typed envelope overhead;
// exact individual decoded artifacts remain subject to DecodePublishArtifacts.
const maxPairPublishHTTPBytes = 448 * 1024

func pairPublishBody(w http.ResponseWriter, r *http.Request, m *pb.PairDeliveryChatServicePublishRequest) bool {
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(media), "application/json") {
		response.Error(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPairPublishHTTPBytes)
	b, err := io.ReadAll(r.Body)
	defer clear(b)
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		response.Error(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large")
		return false
	}
	if err != nil || (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(b, m) != nil {
		pairAckInvalid(w)
		return false
	}
	return true
}

func (h pairPublishAcceptanceHandler) challenge(w http.ResponseWriter, r *http.Request) {
	ctx, id, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceIssuePublishChallengeRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	room, e := pairdelivery.CanonicalUUID(req.GetRoomId())
	if _, err := pairdelivery.DecodePublishFields(req.GetFields()); e != nil || err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := h.client.IssuePublishChallenge(ctx, req, grpc.MaxCallRecvMsgSize(4096))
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

func (h pairPublishAcceptanceHandler) publish(w http.ResponseWriter, r *http.Request) {
	ctx, _, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServicePublishRequest{}
	if !pairPublishBody(w, r, req) {
		return
	}
	if !canonicalKeyPackageUUID(req.GetRoomId()) {
		pairAckInvalid(w)
		return
	}
	i, err := pairdelivery.DecodePublishFields(req.GetFields())
	if err != nil {
		pairAckInvalid(w)
		return
	}
	if _, _, err := pairdelivery.DecodeProof(req.GetNonce(), req.GetSignature()); err != nil {
		pairAckInvalid(w)
		return
	}
	if _, err := pairdelivery.DecodePublishArtifacts(req.GetArtifacts()); err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Auth reconstructs the stable manifest from actual bounded byte copies
	// and exact binding in the proof transaction. Chat derives membership;
	// neither actor/family nor peer can be asserted by this request body.
	resp, err := h.client.Publish(ctx, req, grpc.MaxCallSendMsgSize(pairdelivery.MaxPublishRPCBytes), grpc.MaxCallRecvMsgSize(4096))
	if err != nil {
		pairAckRPCError(w, err)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	if _, err := pairdelivery.DecodePublishReceipt(resp.GetReceipt(), i); err != nil {
		pairAckBadResponse(w)
		return
	}
	pairAckJSON(w, resp)
}
