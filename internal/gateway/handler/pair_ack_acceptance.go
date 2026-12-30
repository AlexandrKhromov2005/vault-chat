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
	"google.golang.org/protobuf/proto"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	pb "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/pairdelivery/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/middleware"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pairdelivery"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// NewPairAckAcceptanceHandler constructs a separate, unregistered mux for
// isolated acceptance only. Never mount it on the production router. The
// expected deployment must originate independently from the trusted fixture,
// not from a challenge, HTTP header, or request body. Both upstream services
// are authenticated by the existing pinned internal mTLS identity checks.
func NewPairAckAcceptanceHandler(cfg *rpctls.Config, authAddr, chatAddr string, deployment uuid.UUID) (http.Handler, func(), error) {
	if cfg == nil || !cfg.Enabled() || deployment == uuid.Nil || authAddr == "" || chatAddr == "" {
		return nil, nil, errors.New("pair ack acceptance requires mutual TLS and provisioned deployment")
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
	h := pairAckAcceptanceHandler{client: pb.NewPairDeliveryChatServiceClient(chat), deployment: deployment}
	mux := http.NewServeMux()
	authenticate := middleware.Authenticate(authv1.NewAuthServiceClient(auth))
	mux.Handle("POST /pair-delivery/ack/challenge", authenticate(http.HandlerFunc(h.challenge)))
	mux.Handle("POST /pair-delivery/ack", authenticate(http.HandlerFunc(h.ack)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), func() { _ = chat.Close(); _ = auth.Close() }, nil
}

type pairAckAcceptanceHandler struct {
	client     pb.PairDeliveryChatServiceClient
	deployment uuid.UUID
}

func pairAckBody(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if !strings.EqualFold(strings.TrimSpace(media), "application/json") {
		response.Error(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	b, err := io.ReadAll(r.Body)
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		response.Error(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body is too large")
		return false
	}
	if err != nil || (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(b, m) != nil {
		response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid pair request")
		return false
	}
	return true
}

func pairAckContext(w http.ResponseWriter, r *http.Request) (context.Context, middleware.Identity, bool) {
	ctx, ok := chatContext(w, r)
	if !ok {
		return nil, middleware.Identity{}, false
	}
	id, _ := middleware.IdentityFromContext(ctx)
	if !canonicalKeyPackageUUID(id.UserID) || !canonicalKeyPackageUUID(id.SessionID) || !time.Now().Before(id.ExpiresAt) {
		response.Error(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return nil, middleware.Identity{}, false
	}
	return ctx, id, true
}

func pairAckInvalid(w http.ResponseWriter) {
	response.Error(w, http.StatusBadRequest, "invalid_argument", "invalid pair request")
}
func pairAckBadResponse(w http.ResponseWriter) {
	response.Error(w, http.StatusInternalServerError, "internal", "invalid pair response")
}
func pairAckRPCError(w http.ResponseWriter, err error) {
	code, tag, _ := response.FromGRPC(err)
	response.Error(w, code, tag, "pair request failed")
}
func pairAckJSON(w http.ResponseWriter, m proto.Message) {
	b, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(m)
	if err != nil {
		pairAckBadResponse(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (h pairAckAcceptanceHandler) challenge(w http.ResponseWriter, r *http.Request) {
	ctx, id, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceIssueAckChallengeRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	if !canonicalKeyPackageUUID(req.GetRoomId()) {
		pairAckInvalid(w)
		return
	}
	if _, err := pairdelivery.DecodeAckFields(req.GetFields()); err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := h.client.IssueAckChallenge(ctx, req, grpc.MaxCallRecvMsgSize(4096))
	if err != nil {
		pairAckRPCError(w, err)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	// Chat independently derives the owner. Never accept a client-supplied
	// participant, session family or deployment. Auth binds the exact digest.
	p := resp.GetChallenge()
	owner, e := pairdelivery.CanonicalUUID(p.GetOwnerUserId())
	actor := uuid.MustParse(id.UserID)
	c, err := pairdelivery.DecodeChallenge(p, uuid.MustParse(req.GetRoomId()), owner, actor)
	now := time.Now()
	if e != nil || owner == actor || err != nil || c.Deployment != h.deployment || c.Family.String() != id.SessionID || !now.Before(c.ExpiresAt) || c.ExpiresAt.After(now.Add(time.Minute)) {
		pairAckBadResponse(w)
		return
	}
	pairAckJSON(w, resp)
}

func (h pairAckAcceptanceHandler) ack(w http.ResponseWriter, r *http.Request) {
	ctx, _, ok := pairAckContext(w, r)
	if !ok {
		return
	}
	req := &pb.PairDeliveryChatServiceAckRequest{}
	if !pairAckBody(w, r, req) {
		return
	}
	if !canonicalKeyPackageUUID(req.GetRoomId()) {
		pairAckInvalid(w)
		return
	}
	i, err := pairdelivery.DecodeAckFields(req.GetFields())
	if err != nil {
		pairAckInvalid(w)
		return
	}
	if _, _, err := pairdelivery.DecodeProof(req.GetNonce(), req.GetSignature()); err != nil {
		pairAckInvalid(w)
		return
	}
	sig, err := pairdelivery.DecodeRecipientSignature(req.GetRecipientSignature())
	if err != nil {
		pairAckInvalid(w)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := h.client.Ack(ctx, req, grpc.MaxCallRecvMsgSize(4096))
	if err != nil {
		pairAckRPCError(w, err)
		return
	}
	if !pairdelivery.CleanMessage(resp) {
		pairAckBadResponse(w)
		return
	}
	p := resp.GetReceipt()
	// The independently authorized Chat method verifies the full stable digest
	// with DB-derived owner and authenticated recipient. Check our exact wire
	// projection too; never require an owner identity supplied by the client.
	if !pairdelivery.CleanMessage(p) || len(p.GetBinding()) != 32 || [32]byte(p.GetBinding()) != i.Binding || len(p.GetManifest()) != 32 || [32]byte(p.GetManifest()) != i.Manifest || len(p.GetAckDigest()) != 32 || [32]byte(p.GetAckDigest()) == ([32]byte{}) || len(p.GetRecipientSignature()) != 64 || [64]byte(p.GetRecipientSignature()) != sig || p.GetAcknowledgedAtUnixMicros() <= 0 || p.GetExpiresAtUnixMicros() <= p.GetAcknowledgedAtUnixMicros() || p.GetExpiresAtUnixMicros()-p.GetAcknowledgedAtUnixMicros() > int64((24*time.Hour)/time.Microsecond) {
		pairAckBadResponse(w)
		return
	}
	pairAckJSON(w, resp)
}
