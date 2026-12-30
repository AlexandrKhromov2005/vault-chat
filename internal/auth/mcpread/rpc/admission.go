package rpc

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/AlexandrKhromov2005/vault-chat/api/gen/go/auth/v1"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/rpctls"
)

// ResolveReadGrant accepts the external OAuth bearer only from the verified
// private mcp workload. Auth independently verifies the AS and reads current
// state. No capability is minted and no ordinary session is created.
func (h *Handler) ResolveReadGrant(ctx context.Context, req *authv1.ResolveReadGrantRequest) (*authv1.ResolveReadGrantResponse, error) {
	if err := rpctls.RequireVerifiedCaller(ctx, "mcp"); err != nil {
		return nil, err
	}
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || hasAuthorizationMetadata(ctx) || !validExternalBearer(req.GetOauthAccessToken()) {
		return nil, invalidCredential()
	}
	if h.resolver == nil {
		return nil, unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admitted, err := h.resolver.Resolve(ctx, req.GetOauthAccessToken())
	if err != nil {
		return nil, brokerStatus(err)
	}
	if ctx.Err() != nil || !admitted.Valid(time.Now()) {
		return nil, unavailable()
	}
	c, g := admitted.Claims, admitted.Grant
	response := &authv1.ResolveReadGrantResponse{Issuer: c.Principal.Issuer, Subject: c.Principal.Subject, ClientId: c.Principal.ClientID, Resource: c.Resource, Audience: c.Audience,
		GrantId: g.ID, OwnerId: g.OwnerID, AgentId: g.AgentID, RoomIds: append([]string(nil), g.RoomIDs...), Scope: g.Scope, GrantVersion: g.Version,
		TokenIssuedAt: timestamppb.New(c.IssuedAt), TokenExpiresAt: timestamppb.New(c.ExpiresAt), GrantCreatedAt: timestamppb.New(g.CreatedAt), GrantExpiresAt: timestamppb.New(g.ExpiresAt)}
	for _, ts := range []*timestamppb.Timestamp{response.TokenIssuedAt, response.TokenExpiresAt, response.GrantCreatedAt, response.GrantExpiresAt} {
		if ts.CheckValid() != nil {
			return nil, unavailable()
		}
	}
	if ctx.Err() != nil || !admitted.Valid(time.Now()) {
		return nil, unavailable()
	}
	return response, nil
}
