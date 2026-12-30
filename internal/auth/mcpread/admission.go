package mcpread

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
)

// CurrentGrantStore can only resolve current Auth grants; it cannot mint an
// operation capability or create an ordinary account/session.
type CurrentGrantStore interface {
	ResolveCurrent(context.Context, domain.MCPPrincipal, string, string) (*domain.MCPGrant, error)
}

// Admission is the bounded result of independent external verification and
// current Auth grant resolution. It contains no external or internal token.
type Admission struct {
	Claims httpserver.Claims
	Grant  domain.MCPGrant
}

// Resolver owns Auth-only read admission. No capability store or ordinary
// credential service is injected, so discovery cannot mint either credential.
type Resolver struct {
	verifier         Verifier
	store            CurrentGrantStore
	issuer, resource string
}

// NewResolver accepts only the configured AS profile and current grant store.
func NewResolver(verifier Verifier, store CurrentGrantStore, issuer, resource string) (*Resolver, error) {
	if verifier == nil || store == nil || !admissionHTTPS(issuer, false) || !admissionHTTPS(resource, true) {
		return nil, ErrMCPReadUnavailable
	}
	return &Resolver{verifier: verifier, store: store, issuer: issuer, resource: resource}, nil
}

// Resolve independently verifies the external AS bearer, then reads the exact
// current grant. No caller-supplied principal or identity is accepted.
func (r *Resolver) Resolve(ctx context.Context, bearer string) (*Admission, error) {
	if bearer == "" || len(bearer) > 4096 || ctx.Err() != nil {
		return nil, ErrMCPReadDenied
	}
	for i := range len(bearer) {
		if bearer[i] <= ' ' || bearer[i] >= 0x7f {
			return nil, ErrMCPReadDenied
		}
	}
	claims, err := r.verifier.Verify(ctx, bearer)
	if err != nil || ctx.Err() != nil || !validReadClaims(claims, r.issuer, r.resource, time.Now()) || !admissionID(claims.GrantID) || !admissionID(claims.AgentID) || !admissionIdentity(claims.Principal.Subject) || !admissionIdentity(claims.Principal.ClientID) {
		return nil, ErrMCPReadDenied
	}
	principal := domain.MCPPrincipal{Issuer: claims.Principal.Issuer, Subject: claims.Principal.Subject, ClientID: claims.Principal.ClientID, Resource: claims.Resource}
	grant, err := r.store.ResolveCurrent(ctx, principal, claims.GrantID, httpserver.ReadScope)
	if errors.Is(err, repository.ErrMCPGrantDenied) {
		return nil, ErrMCPReadDenied
	}
	if err != nil {
		return nil, ErrMCPReadUnavailable
	}
	if grant == nil || ctx.Err() != nil {
		return nil, ErrMCPReadDenied
	}
	result := &Admission{Claims: claims, Grant: *grant}
	result.Claims.Scopes = append([]string(nil), claims.Scopes...)
	result.Grant.RoomIDs = append([]string(nil), grant.RoomIDs...)
	if !result.Valid(time.Now()) {
		return nil, ErrMCPReadDenied
	}
	return result, nil
}

// Valid rechecks bounded identity, exact binding, timestamps and finite room
// set before a private response is serialized. It conveys no authorization
// beyond a current admission snapshot; Issue and Consume remain independent.
func (a *Admission) Valid(now time.Time) bool {
	if a == nil {
		return false
	}
	c, g := a.Claims, a.Grant
	p := domain.MCPPrincipal{Issuer: c.Principal.Issuer, Subject: c.Principal.Subject, ClientID: c.Principal.ClientID, Resource: c.Resource}
	if !validReadClaims(c, p.Issuer, p.Resource, now) || !admissionHTTPS(p.Issuer, false) || !admissionHTTPS(p.Resource, true) ||
		!admissionIdentity(p.Subject) || !admissionIdentity(p.ClientID) || !admissionID(c.GrantID) || !admissionID(c.AgentID) ||
		g.Principal != p || g.ID != c.GrantID || g.AgentID != c.AgentID || !admissionID(g.OwnerID) || g.OwnerID == g.AgentID ||
		g.Scope != httpserver.ReadScope || g.Version != 1 || g.CreatedAt.IsZero() || g.CreatedAt.After(now) ||
		c.IssuedAt.Before(g.CreatedAt) || !g.ExpiresAt.After(now) || g.ExpiresAt.Sub(g.CreatedAt) > 720*time.Hour || len(g.RoomIDs) < 1 || len(g.RoomIDs) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(g.RoomIDs))
	for _, id := range g.RoomIDs {
		if !admissionID(id) {
			return false
		}
		if _, ok := seen[id]; ok {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}

func admissionID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed != uuid.Nil && parsed.String() == value
}
func admissionIdentity(value string) bool {
	return value != "" && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}
func admissionHTTPS(value string, resource bool) bool {
	u, err := url.Parse(value)
	if err != nil || len(value) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(value, "?#") || strings.Contains(u.Host, "*") || u.String() != value {
		return false
	}
	return !resource || (u.Path == "/mcp" && u.RawPath == "")
}
