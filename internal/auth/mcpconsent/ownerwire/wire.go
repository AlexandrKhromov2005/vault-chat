// Package ownerwire converts the bounded private Gateway--Auth owner-review
// snapshot. It validates wire shape, not ownership or external identity.
package ownerwire

import (
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/jwt"
)

const MaxWireBytes = 12 * 1024

func ValidEnvelope(msg proto.Message) bool {
	return msg != nil && msg.ProtoReflect().IsValid() && len(msg.ProtoReflect().GetUnknown()) == 0 && proto.Size(msg) <= MaxWireBytes
}

func ValidID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func ValidTokenOrigin(token, origin string) bool {
	if len(token) == 0 || len(token) > jwt.MaxTokenLength || len(origin) == 0 || len(origin) > 512 {
		return false
	}
	for _, r := range token {
		if r <= ' ' || r >= 0x7f || r == ',' {
			return false
		}
	}
	// The configured origin and current session are authoritatively checked
	// by the existing Auth service/repository, never derived from metadata.
	return true
}

func ValidChallenge(value string) bool {
	const prefix = "mcp-review1."
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value[len(prefix):])
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value[len(prefix):]
}

func validTimestamp(t *timestamppb.Timestamp) bool {
	return t != nil && len(t.ProtoReflect().GetUnknown()) == 0 && t.CheckValid() == nil
}

func DecodeSnapshot(s *authv1.MCPOwnerReviewSnapshot) (domain.MCPReviewRequest, bool) {
	var req domain.MCPReviewRequest
	if !ValidEnvelope(s) || !ValidID(s.GetAgentId()) || s.GetScope() != "mcp:read" || len(s.GetRoomIds()) < 1 || len(s.GetRoomIds()) > 32 || !validTimestamp(s.GetGrantExpiresAt()) ||
		len(s.GetIssuer()) == 0 || len(s.GetIssuer()) > 512 || len(s.GetResource()) == 0 || len(s.GetResource()) > 512 || len(s.GetSubject()) == 0 || len(s.GetSubject()) > 256 || len(s.GetClientId()) == 0 || len(s.GetClientId()) > 256 {
		return req, false
	}
	seen := make(map[string]bool, len(s.GetRoomIds()))
	for _, room := range s.GetRoomIds() {
		if !ValidID(room) || seen[room] {
			return req, false
		}
		seen[room] = true
	}
	req.Consent = domain.MCPConsentRequest{AgentID: s.GetAgentId(), Principal: domain.MCPPrincipal{Issuer: s.GetIssuer(), Subject: s.GetSubject(), ClientID: s.GetClientId(), Resource: s.GetResource()}, RoomIDs: append([]string(nil), s.GetRoomIds()...), Scope: s.GetScope(), GrantExpiresAt: s.GetGrantExpiresAt().AsTime()}
	if req.Consent.GrantExpiresAt.IsZero() {
		return req, false
	}
	if s.GetPriorGrantId() == "" && s.GetPriorEpoch() == 0 && s.GetPriorVersion() == 0 {
		return req, true
	}
	if !ValidID(s.GetPriorGrantId()) || s.GetPriorEpoch() <= 0 || s.GetPriorEpoch() == 1<<63-1 || (s.GetPriorVersion() != 1 && s.GetPriorVersion() != 2) {
		return req, false
	}
	req.Prior = domain.MCPConsentRenewal{PriorGrantID: s.GetPriorGrantId(), PriorEpoch: s.GetPriorEpoch(), PriorVersion: s.GetPriorVersion()}
	return req, true
}

func EncodeSnapshot(r domain.MCPReviewRequest) *authv1.MCPOwnerReviewSnapshot {
	c, p := r.Consent, r.Prior
	return &authv1.MCPOwnerReviewSnapshot{AgentId: c.AgentID, Issuer: c.Principal.Issuer, Subject: c.Principal.Subject, ClientId: c.Principal.ClientID, Resource: c.Principal.Resource, RoomIds: append([]string(nil), c.RoomIDs...), Scope: c.Scope, GrantExpiresAt: timestamppb.New(c.GrantExpiresAt), PriorGrantId: p.PriorGrantID, PriorEpoch: p.PriorEpoch, PriorVersion: p.PriorVersion}
}

func ValidReviewTimes(created, expires *timestamppb.Timestamp, grantExpiry time.Time) bool {
	if !validTimestamp(created) || !validTimestamp(expires) {
		return false
	}
	a, b := created.AsTime(), expires.AsTime()
	return !a.IsZero() && b.After(a) && b.Sub(a) <= 2*time.Minute && b.After(time.Now()) && !b.After(grantExpiry)
}

func ValidStatus(state, pendingID string, requirePending bool) bool {
	if state == "pending" {
		return ValidID(pendingID)
	}
	if requirePending || pendingID != "" {
		return false
	}
	switch state {
	case "ready", "claimed", "cancelled", "expired":
		return true
	default:
		return false
	}
}

// DecodeBoundPrepare validates only the initial owner's decision. Principal
// and scope are derived in Auth, never provided on the request.
func DecodeBoundPrepare(req *authv1.PrepareBoundOwnerReviewRequest) (domain.MCPBoundReviewRequest, bool) {
	var decision domain.MCPBoundReviewRequest
	if !ValidEnvelope(req) || !ValidTokenOrigin(req.GetAccessToken(), req.GetOrigin()) || !ValidID(req.GetTransactionId()) || !ValidID(req.GetAgentId()) || !validTimestamp(req.GetGrantExpiresAt()) || len(req.GetRoomIds()) < 1 || len(req.GetRoomIds()) > 32 {
		return decision, false
	}
	seen := make(map[string]bool, len(req.GetRoomIds()))
	for _, room := range req.GetRoomIds() {
		if !ValidID(room) || seen[room] {
			return decision, false
		}
		seen[room] = true
	}
	decision = domain.MCPBoundReviewRequest{TransactionID: req.GetTransactionId(), AgentID: req.GetAgentId(), RoomIDs: append([]string(nil), req.GetRoomIds()...), GrantExpiresAt: req.GetGrantExpiresAt().AsTime().Truncate(time.Microsecond)}
	return decision, !decision.GrantExpiresAt.IsZero()
}

// DecodeBoundReview checks the exact server-approved immutable snapshot
// against the initial proposed decision; principal is Auth-derived.
func DecodeBoundReview(out *authv1.PrepareBoundOwnerReviewResponse, decision domain.MCPBoundReviewRequest) (*domain.MCPConsentReview, string, bool) {
	if !ValidEnvelope(out) || out.GetTransactionId() != decision.TransactionID || !ValidID(out.GetTransactionId()) || !ValidID(out.GetReviewId()) || !ValidChallenge(out.GetChallenge()) || decision.Prior != (domain.MCPConsentRenewal{}) {
		return nil, "", false
	}
	approved, ok := DecodeSnapshot(out.GetSnapshot())
	if !ok || approved.Prior != (domain.MCPConsentRenewal{}) || approved.Consent.AgentID != decision.AgentID || !slices.Equal(approved.Consent.RoomIDs, decision.RoomIDs) || !approved.Consent.GrantExpiresAt.Equal(decision.GrantExpiresAt.Truncate(time.Microsecond)) || !ValidReviewTimes(out.GetCreatedAt(), out.GetExpiresAt(), approved.Consent.GrantExpiresAt) {
		return nil, "", false
	}
	return &domain.MCPConsentReview{ID: out.GetReviewId(), ASTransactionID: out.GetTransactionId(), Request: approved, CreatedAt: out.GetCreatedAt().AsTime(), ExpiresAt: out.GetExpiresAt().AsTime()}, out.GetChallenge(), true
}

func ValidBoundStatus(state, pendingID string, requirePending bool) bool {
	return ValidStatus(state, pendingID, requirePending) || (!requirePending && state == "password_verified" && pendingID == "")
}
