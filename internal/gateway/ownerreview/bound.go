package ownerreview

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/ownerwire"
)

// BoundPrefix is intentionally separate from the ordinary owner-review
// adapter. No production router mounts it; constructing the handler alone
// does not start a listener or authorize an external AS.
const BoundPrefix = "/api/v1/mcp/bound-owner-review/"

// NewBound requires the typed private mTLS RPC client, not the ordinary
// backend interface. This initial-only route cannot fall back to ordinary
// review or expose generic cancellation. The existing explicit cancel
// operation remains a separate, unchanged owner-authorized action.
func NewBound(origin string, backend *RPCBackend) (*Handler, error) {
	if backend == nil || backend.conn == nil || backend.client == nil {
		return nil, errors.New("bound owner review requires private Auth RPC backend")
	}
	h, err := newHandler(origin)
	if err != nil {
		return nil, err
	}
	h.boundBackend = backend
	return h, nil
}

type boundProposal struct {
	TransactionID  string    `json:"transaction_id"`
	AgentID        string    `json:"agent_id"`
	RoomIDs        []string  `json:"room_ids"`
	GrantExpiresAt time.Time `json:"grant_expires_at"`
}

func (p boundProposal) request() (domain.MCPBoundReviewRequest, bool) {
	var req domain.MCPBoundReviewRequest
	if !id(p.TransactionID) || !id(p.AgentID) || len(p.RoomIDs) < 1 || len(p.RoomIDs) > 32 || p.GrantExpiresAt.IsZero() {
		return req, false
	}
	seen := make(map[string]bool, len(p.RoomIDs))
	for _, room := range p.RoomIDs {
		if !id(room) || seen[room] {
			return req, false
		}
		seen[room] = true
	}
	return domain.MCPBoundReviewRequest{TransactionID: p.TransactionID, AgentID: p.AgentID, RoomIDs: append([]string(nil), p.RoomIDs...), GrantExpiresAt: p.GrantExpiresAt.Truncate(time.Microsecond)}, true
}

type boundReviewResponse struct {
	TransactionID string    `json:"transaction_id"`
	ReviewID      string    `json:"review_id"`
	Snapshot      snapshot  `json:"snapshot"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Challenge     string    `json:"challenge"`
}

func (h *Handler) serveBound(ctx context.Context, w http.ResponseWriter, path string, body []byte, token string) {
	// The common ServeHTTP guard already enforced TLS, configured exact Origin,
	// same-origin Fetch Metadata/custom CSRF header, ordinary bearer shape,
	// bounded body, concurrency and deadline. This mode has no generic fallback.
	switch path {
	case BoundPrefix + "prepare":
		h.prepareBound(ctx, w, body, token)
	case BoundPrefix + "confirm":
		h.confirmBound(ctx, w, body, token)
	case BoundPrefix + "status":
		h.statusBound(ctx, w, body, token)
	default:
		reject(w, http.StatusNotFound, "not_found")
	}
}

func (h *Handler) prepareBound(ctx context.Context, w http.ResponseWriter, body []byte, token string) {
	var proposal boundProposal
	if !decode(body, &proposal, "transaction_id", "agent_id", "room_ids", "grant_expires_at") {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	req, ok := proposal.request()
	if !ok {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	sent := req
	sent.RoomIDs = append([]string(nil), req.RoomIDs...)
	review, proof, err := h.boundBackend.PrepareMCPBoundInitialReview(ctx, token, h.origin, sent)
	if err != nil {
		backendError(w, err)
		return
	}
	if review == nil || review.ASTransactionID != req.TransactionID || !id(review.ID) || !challenge(proof) || review.Request.Prior != (domain.MCPConsentRenewal{}) || review.CreatedAt.IsZero() || !review.ExpiresAt.After(review.CreatedAt) || review.ExpiresAt.Sub(review.CreatedAt) > 2*time.Minute || !review.ExpiresAt.After(time.Now()) || review.ExpiresAt.After(req.GrantExpiresAt) {
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	// Only Auth supplies the verified principal and scope. Compare every owner
	// decision field again, and validate the bounded display projection; never
	// accept an issuer, scope, prior, challenge or owner identity from Prepare.
	c := review.Request.Consent
	approved := snapshot{AgentID: c.AgentID, Issuer: c.Principal.Issuer, Subject: c.Principal.Subject, ClientID: c.Principal.ClientID, Resource: c.Principal.Resource, RoomIDs: append([]string(nil), c.RoomIDs...), Scope: c.Scope, GrantExpiresAt: c.GrantExpiresAt}
	decoded, ok := approved.request()
	decision := req.Decision()
	decision.Consent.Principal = c.Principal
	if !ok || !sameRequest(decoded, review.Request) || !sameRequest(decision, review.Request) {
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	response.JSON(w, http.StatusOK, boundReviewResponse{TransactionID: review.ASTransactionID, ReviewID: review.ID, Snapshot: approved, CreatedAt: review.CreatedAt, ExpiresAt: review.ExpiresAt, Challenge: proof})
}

func writeBoundStatus(w http.ResponseWriter, status *domain.MCPBoundReviewStatus, requirePending bool) {
	if status == nil || !ownerwire.ValidBoundStatus(status.State, status.PendingID, requirePending) {
		reject(w, http.StatusServiceUnavailable, "review_unavailable")
		return
	}
	// Pending is nonauthorizing; never return a grant ID, AS handle, nonce,
	// password evidence, token or connected state.
	response.JSON(w, http.StatusOK, statusResponse{State: status.State, PendingID: status.PendingID})
}

func (h *Handler) confirmBound(ctx context.Context, w http.ResponseWriter, body []byte, token string) {
	var req confirmRequest
	if !decode(body, &req, "review_id", "challenge", "password") || !id(req.ReviewID) || !challenge(req.Challenge) || len(req.Password) == 0 || len(req.Password) > 128 {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	status, err := h.boundBackend.ConfirmMCPBoundInitialReview(ctx, token, req.Password, h.origin, req.ReviewID, req.Challenge)
	if err != nil {
		backendError(w, err)
		return
	}
	writeBoundStatus(w, status, true)
}

func (h *Handler) statusBound(ctx context.Context, w http.ResponseWriter, body []byte, token string) {
	var req statusRequest
	if !decode(body, &req, "review_id") || !id(req.ReviewID) {
		reject(w, http.StatusBadRequest, "invalid_request")
		return
	}
	status, err := h.boundBackend.MCPBoundInitialReviewStatus(ctx, token, h.origin, req.ReviewID)
	if err != nil {
		backendError(w, err)
		return
	}
	writeBoundStatus(w, status, false)
}
