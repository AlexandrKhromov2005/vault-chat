// Package mcpread provides Auth-owned private read capability issuance and consumption.
package mcpread

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/agentmcp/httpserver"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/domain"
	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/repository"
)

const mcpCapabilityPrefix = "mcp1."

// ErrMCPReadDenied is a generic invalid or no-longer-authorized operation.
var ErrMCPReadDenied = errors.New("MCP read capability denied")

// ErrMCPReadUnavailable masks transport, verifier or storage failures.
var ErrMCPReadUnavailable = errors.New("MCP read capability unavailable")

// Verifier is a trusted dependency; the configured strict mTLS
// IntrospectionVerifier implements it. This is not a caller claims input.
type Verifier interface {
	Verify(context.Context, string) (httpserver.Claims, error)
}

// MCPCapabilityStore is the private Auth persistence interface.
type MCPCapabilityStore interface {
	Mint(context.Context, [32]byte, domain.MCPReadEvidence, string) (time.Time, error)
	Consume(context.Context, [32]byte, string, string) (*domain.MCPAuthorizedRead, error)
}

// Broker is an unregistered capability issuer and consumer. A future
// private RPC adapter must enforce workload mTLS identities before calling it.
// This library has no listener, no user-session path and no public token grant.
type Broker struct {
	verifier         Verifier
	store            MCPCapabilityStore
	issuer, resource string
}

// NewBroker requires explicit trusted components and exact OAuth
// issuer/resource configuration. There is no default or permissive verifier.
func NewBroker(verifier Verifier, store MCPCapabilityStore, issuer, resource string) (*Broker, error) {
	if verifier == nil || store == nil || issuer == "" || resource == "" {
		return nil, ErrMCPReadUnavailable
	}
	return &Broker{verifier: verifier, store: store, issuer: issuer, resource: resource}, nil
}

func mcpCapabilityDigest(secret [32]byte) [32]byte {
	// Separate from any external OAuth/JWT token hashes. Random 256-bit secrets
	// make offline guessing infeasible even with the Auth capability table.
	return sha256.Sum256(append([]byte("vault-chat:mcp-read-capability:v1\x00"), secret[:]...))
}

func parseMCPCapability(value string) ([32]byte, bool) {
	var secret [32]byte
	if !strings.HasPrefix(value, mcpCapabilityPrefix) || len(value) != len(mcpCapabilityPrefix)+base64.RawURLEncoding.EncodedLen(len(secret)) {
		return secret, false
	}
	encoded := strings.TrimPrefix(value, mcpCapabilityPrefix)
	n, err := base64.RawURLEncoding.Strict().Decode(secret[:], []byte(encoded))
	return secret, err == nil && n == len(secret) && base64.RawURLEncoding.EncodeToString(secret[:]) == encoded
}

// Issue independently verifies the external AS bearer and authorizes only
// rooms_list. The returned secret stays on the private MCP-to-Chat bridge;
// it must not be logged, exposed to the external client, or sent to Gateway.
func (b *Broker) Issue(ctx context.Context, externalBearer, operation string) (string, time.Time, error) {
	if operation != domain.MCPRoomsList || externalBearer == "" || len(externalBearer) > 4096 {
		return "", time.Time{}, ErrMCPReadDenied
	}
	claims, err := b.verifier.Verify(ctx, externalBearer)
	if err != nil {
		return "", time.Time{}, ErrMCPReadDenied
	}
	now := time.Now()
	if !validReadClaims(claims, b.issuer, b.resource, now) {
		return "", time.Time{}, ErrMCPReadDenied
	}
	notAfter := claims.ExpiresAt
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(notAfter) {
		notAfter = deadline
	}
	if ctx.Err() != nil || !notAfter.After(now) {
		return "", time.Time{}, ErrMCPReadDenied
	}
	evidence := domain.MCPReadEvidence{Principal: domain.MCPPrincipal{Issuer: claims.Principal.Issuer, Subject: claims.Principal.Subject, ClientID: claims.Principal.ClientID, Resource: claims.Resource},
		GrantID: claims.GrantID, AgentID: claims.AgentID, Scope: claims.Scopes[0], IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, NotAfter: notAfter}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return "", time.Time{}, ErrMCPReadUnavailable
	}
	expiry, err := b.store.Mint(ctx, mcpCapabilityDigest(secret), evidence, operation)
	if err != nil {
		return "", time.Time{}, mcpReadStoreError(err)
	}
	if ctx.Err() != nil || !expiry.After(time.Now()) || expiry.After(notAfter) {
		return "", time.Time{}, ErrMCPReadDenied
	}
	return mcpCapabilityPrefix + base64.RawURLEncoding.EncodeToString(secret[:]), expiry, nil
}

// Consume takes one operation for the exact internal Chat read audience. A
// future Chat handler must derive the actor from the returned authorization
// and still enforce membership and plain-room policy. No other API may call it.
func (b *Broker) Consume(ctx context.Context, capability, operation, audience string) (*domain.MCPAuthorizedRead, error) {
	if operation != domain.MCPRoomsList || audience != domain.MCPReadAudience {
		return nil, ErrMCPReadDenied
	}
	secret, ok := parseMCPCapability(capability)
	if !ok {
		return nil, ErrMCPReadDenied
	}
	authorized, err := b.store.Consume(ctx, mcpCapabilityDigest(secret), operation, audience)
	if err != nil {
		return nil, mcpReadStoreError(err)
	}
	if ctx.Err() != nil || authorized == nil || authorized.Operation != operation || authorized.Audience != audience || !authorized.ExpiresAt.After(time.Now()) {
		return nil, ErrMCPReadDenied
	}
	return authorized, nil
}

func mcpReadStoreError(err error) error {
	if errors.Is(err, repository.ErrMCPCapabilityDenied) {
		return ErrMCPReadDenied
	}
	return ErrMCPReadUnavailable
}

// The same AS profile is required for admission and operation issuance.
// Keep the original Issue conditions exact; admission adds current grant checks.
func validReadClaims(claims httpserver.Claims, issuer, resource string, now time.Time) bool {
	return claims.Principal.Issuer == issuer && claims.Audience == resource && claims.Resource == resource && len(claims.Scopes) == 1 && claims.Scopes[0] == httpserver.ReadScope &&
		!claims.IssuedAt.IsZero() && !claims.IssuedAt.After(now) && claims.ExpiresAt.After(now) && claims.ExpiresAt.After(claims.IssuedAt) && claims.ExpiresAt.Sub(claims.IssuedAt) <= 5*time.Minute
}
