// Package rpc contains the private MCP Auth adapter. It is intentionally not
// registered by the ordinary Auth service or exposed through the Gateway.
package rpc

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/mcpread"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

const (
	maxExternalBearer  = 4096
	capabilityPrefix   = "mcp1."
	capabilityLifetime = 10 * time.Second
)

type readResolver interface {
	Resolve(context.Context, string) (*mcpread.Admission, error)
}

type readBroker interface {
	Issue(context.Context, string, string) (string, time.Time, error)
	Consume(context.Context, string, string, string) (*domain.MCPAuthorizedRead, error)
}

// Handler implements only private MCP delegation. Workload certificates are
// checked again here, independently of the server's method interceptor.
type Handler struct {
	authv1.UnimplementedMCPDelegationServiceServer
	broker   readBroker
	resolver readResolver
}

// NewHandler accepts the concrete Auth-owned broker, without default behavior.
// No ordinary user/session service, listener or registration is performed.
func NewHandler(broker *mcpread.Broker) (*Handler, error) {
	if broker == nil {
		return nil, errors.New("MCP read broker required")
	}
	return &Handler{broker: broker}, nil
}

// NewHandlerWithResolver wires the private admission operation while keeping
// capability issuance and consumption under their independent broker.
func NewHandlerWithResolver(broker *mcpread.Broker, resolver *mcpread.Resolver) (*Handler, error) {
	if broker == nil || resolver == nil {
		return nil, errors.New("MCP read broker and admission resolver required")
	}
	return &Handler{broker: broker, resolver: resolver}, nil
}

// IssueReadCapability forwards only the explicit external bearer to the
// independent broker. The operation is fixed, never a client argument.
func (h *Handler) IssueReadCapability(ctx context.Context, req *authv1.IssueReadCapabilityRequest) (*authv1.IssueReadCapabilityResponse, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "mcp"); err != nil {
		return nil, err
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || hasAuthorizationMetadata(ctx) || !validExternalBearer(req.GetOauthAccessToken()) {
		return nil, invalidCredential()
	}
	if h.broker == nil {
		return nil, unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, capabilityLifetime)
	defer cancel()
	token, expiry, err := h.broker.Issue(ctx, req.GetOauthAccessToken(), domain.MCPRoomsList)
	if err != nil {
		return nil, brokerStatus(err)
	}
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil || !validCapability(token) || !validExpiry(expiry) || expiry.After(deadline) {
		return nil, unavailable()
	}
	return &authv1.IssueReadCapabilityResponse{Capability: token, ExpiresAt: timestamppb.New(expiry)}, nil
}

// ConsumeReadCapability accepts only one opaque capability from Chat. It
// returns the current Auth-owned binding and finite room set, never identity
// or scope taken from request fields or forwarded metadata.
func (h *Handler) ConsumeReadCapability(ctx context.Context, req *authv1.ConsumeReadCapabilityRequest) (*authv1.ConsumeReadCapabilityResponse, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "chat"); err != nil {
		return nil, err
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || hasAuthorizationMetadata(ctx) || !validCapability(req.GetCapability()) {
		return nil, invalidCredential()
	}
	if h.broker == nil {
		return nil, unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	granted, err := h.broker.Consume(ctx, req.GetCapability(), domain.MCPRoomsList, domain.MCPReadAudience)
	if err != nil {
		return nil, brokerStatus(err)
	}
	if ctx.Err() != nil || !validRead(granted) {
		return nil, unavailable()
	}
	return &authv1.ConsumeReadCapabilityResponse{GrantId: granted.GrantID, OwnerId: granted.OwnerID, AgentId: granted.AgentID, RoomIds: append([]string(nil), granted.RoomIDs...), GrantVersion: granted.GrantVersion, ExpiresAt: timestamppb.New(granted.ExpiresAt)}, nil
}

func hasAuthorizationMetadata(ctx context.Context) bool {
	return len(metadata.ValueFromIncomingContext(ctx, "authorization")) != 0
}

func validExternalBearer(token string) bool {
	if len(token) == 0 || len(token) > maxExternalBearer {
		return false
	}
	// The broker's strict verifier remains the actual issuer trust boundary.
	// Reject whitespace/control and non-ASCII before any verifier operation.
	for i := range len(token) {
		if token[i] <= ' ' || token[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validCapability(value string) bool {
	if !strings.HasPrefix(value, capabilityPrefix) || len(value) != len(capabilityPrefix)+base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	encoded := strings.TrimPrefix(value, capabilityPrefix)
	secret, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(secret) == 32 && base64.RawURLEncoding.EncodeToString(secret) == encoded
}

func canonicalID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func validExpiry(expiry time.Time) bool {
	now := time.Now()
	return expiry.After(now) && !expiry.After(now.Add(capabilityLifetime)) && timestamppb.New(expiry).CheckValid() == nil
}

func validRead(g *domain.MCPAuthorizedRead) bool {
	if g == nil || !canonicalID(g.GrantID) || !canonicalID(g.OwnerID) || !canonicalID(g.AgentID) || g.OwnerID == g.AgentID || g.GrantVersion != 1 ||
		g.Operation != domain.MCPRoomsList || g.Audience != domain.MCPReadAudience || !validExpiry(g.ExpiresAt) || len(g.RoomIDs) < 1 || len(g.RoomIDs) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(g.RoomIDs))
	for _, id := range g.RoomIDs {
		if !canonicalID(id) {
			return false
		}
		if _, ok := seen[id]; ok {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}

func invalidCredential() error { return status.Error(codes.InvalidArgument, "invalid MCP credential") }
func unavailable() error       { return status.Error(codes.Unavailable, "MCP read unavailable") }
func brokerStatus(err error) error {
	if errors.Is(err, mcpread.ErrMCPReadDenied) {
		return status.Error(codes.PermissionDenied, "MCP read denied")
	}
	// Never reflect verifier, storage or unknown error text to the wire.
	return unavailable()
}
