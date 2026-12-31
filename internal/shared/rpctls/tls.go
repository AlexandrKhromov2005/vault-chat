// Package rpctls authenticates internal gRPC peers and restricts their RPCs.
package rpctls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

// Config holds an immutable certificate snapshot. Rotate leaves by restarting processes.
type Config struct {
	service string
	tls     *tls.Config
	expiry  float64
}

// Load permits plaintext only when explicitly selected or in the default local setup.
// Any partially configured TLS mode fails startup instead of downgrading.
func Load(service string) (*Config, error) {
	mode, dir := os.Getenv("RPC_TLS_MODE"), os.Getenv("RPC_TLS_DIR")
	c := &Config{service: service}
	if mode == "" || mode == "plaintext" {
		if service == mcpServiceIdentity {
			return nil, errors.New("MCP RPC requires mutual TLS")
		}
		if dir != "" {
			return nil, errors.New("RPC_TLS_DIR requires RPC_TLS_MODE=mtls")
		}
		slog.Warn("internal RPC TLS disabled; use only in local development")
		return c, nil
	}
	if mode != "mtls" || !known(service) || dir == "" {
		return nil, errors.New("invalid RPC TLS configuration")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, fmt.Errorf("read RPC CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid RPC CA PEM")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, fmt.Errorf("load RPC certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if identity(leaf) != service {
		return nil, errors.New("RPC certificate does not identify this service")
	}
	c.expiry = float64(leaf.NotAfter.Unix())
	c.tls = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	return c, nil
}

// Enabled reports whether mutual TLS and RPC authorization are enabled.
func (c *Config) Enabled() bool { return c.tls != nil }

// CertificateExpiry is the loaded certificate expiry, or zero in plaintext mode.
func (c *Config) CertificateExpiry() float64 { return c.expiry }

// MCP is a private client workload, not a general RPC server identity.
const mcpServiceIdentity = "mcp"

func knownServer(s string) bool {
	return s == "auth" || s == "chat" || s == "media" || s == "gateway" || s == "calls" || s == "preview"
}
func known(s string) bool { return knownServer(s) || s == mcpServiceIdentity }
func identity(cert *x509.Certificate) string {
	if len(cert.URIs) != 1 {
		return ""
	}
	for _, s := range []string{"auth", "chat", "media", "gateway", "calls", "preview", mcpServiceIdentity} {
		if cert.URIs[0].String() == "spiffe://vault-chat/service/"+s {
			return s
		}
	}
	return ""
}

// connectTimeout bounds one attempt to set up a connection, TLS handshake
// included. A peer on the internal network answers in milliseconds; one that
// does not is gone. Without this bound gRPC waits 20 s, so after a stopped
// container left its address behind (Docker's DNS stops answering for the
// name, and gRPC keeps the last addresses it had) every RPC waited out its
// caller's deadline instead of failing as unavailable.
const connectTimeout = 2 * time.Second

// reconnectBackoff spaces attempts to reach a peer that is down. gRPC's
// default grows to 120 s, and a client whose attempts end after
// connectTimeout makes more of them, so after a minute's outage it took most
// of a minute to notice that the peer was back. Its MaxDelay bounds that.
var reconnectBackoff = backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 5 * time.Second}

// Dial verifies both the CA/DNS name and the exact service URI in the server leaf.
// A connection that is not set up within connectTimeout fails, and RPCs then
// fail fast as unavailable until a later attempt, at most reconnectBackoff's
// MaxDelay (plus jitter) after the previous one, succeeds.
func (c *Config) Dial(addr, target string) (*grpc.ClientConn, error) {
	return c.dial(addr, target)
}

func (c *Config) dial(addr, target string, extra ...grpc.DialOption) (*grpc.ClientConn, error) {
	if c.service == mcpServiceIdentity && !c.Enabled() {
		return nil, errors.New("MCP RPC requires mutual TLS")
	}
	creds := insecure.NewCredentials()
	if c.Enabled() {
		if !knownServer(target) {
			return nil, errors.New("unknown RPC target identity")
		}
		cfg := c.tls.Clone()
		cfg.ServerName = target + ".vault.internal"
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || identity(state.PeerCertificates[0]) != target {
				return errors.New("unexpected RPC server identity")
			}
			return nil
		}
		creds = credentials.NewTLS(cfg)
	}
	options := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: reconnectBackoff, MinConnectTimeout: connectTimeout}),
		grpc.WithUnaryInterceptor(requestid.UnaryClientInterceptor()),
	}
	return grpc.NewClient(addr, append(options, extra...)...)
}

// DialRequired is for private credential-bearing RPCs. Existing development
// calls may use Dial, but a private caller must not send credentials over the
// plaintext fallback, even when the target would reject the method.
func (c *Config) DialRequired(addr, target string) (*grpc.ClientConn, error) {
	if !c.Enabled() {
		return nil, errors.New("RPC TLS required")
	}
	// Do not permit a resolver-supplied retry policy to repeat an ambiguous
	// one-shot capability consumption. Transparent pre-delivery transport
	// retry may still exist; the Auth database is the single-use authority.
	return c.dial(addr, target, grpc.WithDisableRetry())
}

// ClientTLS is the client side of a connection to an internal server that is
// not a gRPC service of this package's matrix, such as the "nats" broker:
// this service's certificate, the deployment CA and the server's exact
// service URI. It fails when internal TLS is disabled; there is no plaintext
// fallback.
func (c *Config) ClientTLS(target string) (*tls.Config, error) {
	if !c.Enabled() {
		return nil, errors.New("internal TLS is disabled; set RPC_TLS_MODE=mtls")
	}
	if target != "nats" && !knownServer(target) {
		return nil, errors.New("unknown internal server identity")
	}
	cfg := c.tls.Clone()
	cfg.ClientCAs, cfg.ClientAuth = nil, tls.NoClientCert
	cfg.ServerName = target + ".vault.internal"
	uri := "spiffe://vault-chat/service/" + target
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates[0].URIs) != 1 || state.PeerCertificates[0].URIs[0].String() != uri {
			return errors.New("unexpected internal server identity")
		}
		return nil
	}
	return cfg, nil
}

// ServerOption requires a client certificate issued by this deployment's private CA.
func (c *Config) ServerOption() grpc.ServerOption {
	if !c.Enabled() {
		return grpc.EmptyServerOption{}
	}
	cfg := c.tls.Clone()
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || identity(state.PeerCertificates[0]) == "" {
			return errors.New("unknown RPC client identity")
		}
		return nil
	}
	return grpc.Creds(credentials.NewTLS(cfg))
}

// takeKeyPackageForRoom is available only to the internal Chat service over
// verified mutual TLS. It must not be reachable through the public Gateway or
// through plaintext internal RPC, including when RPC_TLS_MODE is disabled.
const takeKeyPackageForRoom = "/auth.v1.AuthService/TakeKeyPackageForRoom"

// chatTakeKeyPackageForRoom is available only to the verified internal Gateway
// service over mutual TLS. It must not be reachable through plaintext internal
// RPC, including when RPC_TLS_MODE is disabled.
const chatTakeKeyPackageForRoom = "/chat.v1.ChatService/TakeKeyPackageForRoom"

// verifiedCaller returns the exact SPIFFE service identity of a peer whose
// client certificate chain was verified by the server's TLS configuration.
// Request metadata and headers are never consulted.
func verifiedCaller(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "RPC peer certificate required")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.PeerCertificates) == 0 {
		return "", status.Error(codes.Unauthenticated, "verified RPC certificate required")
	}
	caller := identity(info.State.PeerCertificates[0])
	if caller == "" {
		return "", status.Error(codes.Unauthenticated, "unknown RPC identity")
	}
	return caller, nil
}

// RequireVerifiedCaller also protects sensitive handlers when registered without
// the normal interceptor. Only the authenticated TLS certificate is consulted.
func RequireVerifiedCaller(ctx context.Context, expected string) error {
	caller, err := verifiedCaller(ctx)
	if err != nil {
		return err
	}
	if caller != expected {
		return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
	}
	return nil
}

// These are names reserved for the unregistered private MCP services.
// A new method under any service must be explicitly authorized; it cannot
// inherit a generic gateway grant or the local plaintext development policy.
const (
	mcpDelegationService         = "/auth.v1.MCPDelegationService"
	mcpReadService               = "/chat.v1.MCPReadService"
	mcpOwnerReviewService        = "/auth.v1.MCPOwnerReviewService"
	mcpPrepareOwnerReview        = mcpOwnerReviewService + "/PrepareOwnerReview"
	mcpConfirmOwnerReview        = mcpOwnerReviewService + "/ConfirmOwnerReview"
	mcpGetOwnerReviewStatus      = mcpOwnerReviewService + "/GetOwnerReviewStatus"
	mcpCancelOwnerReview         = mcpOwnerReviewService + "/CancelOwnerReview"
	mcpPrepareBoundOwnerReview   = mcpOwnerReviewService + "/PrepareBoundOwnerReview"
	mcpConfirmBoundOwnerReview   = mcpOwnerReviewService + "/ConfirmBoundOwnerReview"
	mcpGetBoundOwnerReviewStatus = mcpOwnerReviewService + "/GetBoundOwnerReviewStatus"
	mcpResolveReadGrant          = mcpDelegationService + "/ResolveReadGrant"
	mcpIssueCapability           = mcpDelegationService + "/IssueReadCapability"
	mcpConsumeCapability         = mcpDelegationService + "/ConsumeReadCapability"
	mcpListGrantedRooms          = mcpReadService + "/ListGrantedRooms"
)

func protectedMCPMethod(method string) bool {
	return method == mcpDelegationService || strings.HasPrefix(method, mcpDelegationService+"/") ||
		method == mcpReadService || strings.HasPrefix(method, mcpReadService+"/") ||
		method == mcpOwnerReviewService || strings.HasPrefix(method, mcpOwnerReviewService+"/")
}

func (c *Config) authorizeMCP(ctx context.Context, method string) error {
	if !c.Enabled() {
		return status.Error(codes.Unauthenticated, "RPC TLS required")
	}
	caller, err := verifiedCaller(ctx)
	if err != nil {
		return err
	}
	allowed := (method == mcpIssueCapability || method == mcpResolveReadGrant) && c.service == "auth" && caller == mcpServiceIdentity ||
		method == mcpConsumeCapability && c.service == "auth" && caller == "chat" ||
		method == mcpListGrantedRooms && c.service == "chat" && caller == mcpServiceIdentity ||
		(method == mcpPrepareOwnerReview || method == mcpConfirmOwnerReview || method == mcpGetOwnerReviewStatus || method == mcpCancelOwnerReview || method == mcpPrepareBoundOwnerReview || method == mcpConfirmBoundOwnerReview || method == mcpGetBoundOwnerReviewStatus) && c.service == "auth" && caller == "gateway"
	if !allowed {
		return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
	}
	return nil
}

func (c *Config) authorize(ctx context.Context, method string) error {
	if protectedMCPMethod(method) {
		return c.authorizeMCP(ctx, method)
	}
	// The MCP workload has no RPC server and no access to the existing
	// ordinary user/session, service or health APIs.
	if c.service == mcpServiceIdentity {
		return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
	}
	if method == takeKeyPackageForRoom {
		// Do not let a disabled or plaintext server configuration downgrade this
		// method. Require active mTLS and exactly the Chat service certificate;
		// the generic gateway grant for AuthService methods does not apply.
		if !c.Enabled() {
			return status.Error(codes.Unauthenticated, "RPC TLS required")
		}
		caller, err := verifiedCaller(ctx)
		if err != nil {
			return err
		}
		if c.service != "auth" || caller != "chat" {
			return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
		}
		return nil
	}
	if method == chatTakeKeyPackageForRoom {
		// This Chat method is reachable only from the verified Gateway service
		// over mutual TLS. A disabled TLS configuration must not downgrade it.
		if !c.Enabled() {
			return status.Error(codes.Unauthenticated, "RPC TLS required")
		}
		caller, err := verifiedCaller(ctx)
		if err != nil {
			return err
		}
		if c.service != "chat" || caller != "gateway" {
			return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
		}
		return nil
	}
	if !c.Enabled() {
		return nil
	}
	caller, err := verifiedCaller(ctx)
	if err != nil {
		return err
	}
	if caller == mcpServiceIdentity {
		return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
	}
	allowed := method == "/grpc.health.v1.Health/Check" || method == "/grpc.health.v1.Health/Watch"
	if caller == "gateway" && c.service != "preview" {
		allowed = allowed || strings.HasPrefix(method, "/"+c.service+".v1."+strings.ToUpper(c.service[:1])+c.service[1:]+"Service/")
	}
	switch c.service {
	case "auth":
		allowed = allowed || (caller == "chat" && (method == "/auth.v1.AuthService/ValidateToken" || method == "/auth.v1.AuthService/GetUser")) || ((caller == "media" || caller == "calls") && method == "/auth.v1.AuthService/ValidateToken") || (caller == "calls" && method == "/auth.v1.AuthService/ValidateSession")
	case "chat":
		allowed = allowed || ((caller == "media" || caller == "calls") && method == "/chat.v1.ChatService/GetRoom") || (caller == "calls" && method == "/chat.v1.ChatService/CheckMembership")
	case "media":
		allowed = allowed || (caller == "chat" && method == "/media.v1.MediaService/GetFile")
	case "preview":
		allowed = allowed || caller == "media" && method == "/preview.v1.PreviewService/Decode"
	}
	if !allowed {
		return status.Error(codes.PermissionDenied, "RPC not permitted for this service")
	}
	return nil
}

// Unary authorizes service identity in addition to the handler's user token checks.
func (c *Config) Unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		if err := c.authorize(ctx, info.FullMethod); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

// Stream protects streaming uploads/downloads and prevents reflection bypasses.
func (c *Config) Stream() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		if err := c.authorize(stream.Context(), info.FullMethod); err != nil {
			return err
		}
		return next(srv, stream)
	}
}
