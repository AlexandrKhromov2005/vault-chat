package httpserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	introspectionGrantClaim  = "urn:vault-chat:mcp:grant_id"
	introspectionAgentClaim  = "urn:vault-chat:mcp:agent_id"
	maxIntrospectionResponse = 16 << 10
	maxIntrospectionLifetime = 5 * time.Minute
)

var (
	errIntrospectionDenied      = errors.New("MCP OAuth authorization denied")
	errIntrospectionUnavailable = errors.New("MCP OAuth verifier unavailable")
)

// IntrospectionConfig is deliberately explicit. Certificate returns the currently active
// resource-server mTLS credential; it is not an end-user OAuth credential.
type IntrospectionConfig struct {
	Enabled                                              bool
	Issuer, ResourceURL, Endpoint, IntrospectionClientID string
	Roots                                                *x509.CertPool
	Certificate                                          func(context.Context) (tls.Certificate, error)
}

// IntrospectionVerifier queries one configured AS on every call. No token or positive
// authorization cache exists. No external token is passed to the Vault API.
type IntrospectionVerifier struct {
	issuer, resource, endpoint, clientID string
	client                               *http.Client
}

// NewIntrospectionVerifier creates a fail-closed mTLS introspection client. The first
// profile requires endpoint and issuer to share an explicitly configured origin;
// any future mTLS endpoint alias must receive a separate trust review.
func NewIntrospectionVerifier(config IntrospectionConfig) (*IntrospectionVerifier, error) {
	if !config.Enabled || config.Roots == nil || config.Certificate == nil || !validIdentity(config.IntrospectionClientID) {
		return nil, errIntrospectionUnavailable
	}
	issuer, err := parseHTTPS(config.Issuer)
	if err != nil {
		return nil, errIntrospectionUnavailable
	}
	endpoint, err := parseHTTPS(config.Endpoint)
	if err != nil || endpoint.Host != issuer.Host {
		return nil, errIntrospectionUnavailable
	}
	resource, err := parseHTTPS(config.ResourceURL)
	if err != nil || resource.Path != "/mcp" || resource.RawPath != "" {
		return nil, errIntrospectionUnavailable
	}
	// Per-connection TLS configuration ensures that a misconfigured AS which
	// never requests a client certificate cannot receive an access token.
	baseTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    config.Roots.Clone(),
		ServerName: endpoint.Hostname(),
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		ResponseHeaderTimeout:  2 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		MaxConnsPerHost:        8,
		DisableKeepAlives:      true,
		// Fresh HTTP/1.1 connections ensure a new mTLS credential is selected
		// after rotation; no multiplexed previous connection is reused.
		TLSNextProto:    make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSClientConfig: baseTLS,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			localTLS := baseTLS.Clone()
			presented := false
			localTLS.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				cert, err := config.Certificate(info.Context())
				if err != nil || !validClientCertificate(cert, time.Now()) || info.SupportsCertificate(&cert) != nil {
					return nil, errIntrospectionUnavailable
				}
				presented = true
				return &cert, nil
			}
			dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: localTLS}
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, errIntrospectionUnavailable
			}
			if !presented {
				_ = conn.Close()
				return nil, errIntrospectionUnavailable
			}
			return conn, nil
		},
	}
	return &IntrospectionVerifier{issuer: config.Issuer, resource: config.ResourceURL, endpoint: config.Endpoint, clientID: config.IntrospectionClientID,
		client: &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func validClientCertificate(cert tls.Certificate, now time.Time) bool {
	if len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	var clientAuth bool
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientAuth = true
		}
	}
	if !clientAuth {
		return false
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return false
	}
	certKey, certErr := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	privateKey, keyErr := x509.MarshalPKIXPublicKey(signer.Public())
	return certErr == nil && keyErr == nil && bytes.Equal(certKey, privateKey)
}

// Verify authoritatively validates one access token through the configured AS.
// All transport/AS errors are replaced with fixed messages.
func (v *IntrospectionVerifier) Verify(ctx context.Context, token string) (Claims, error) {
	if len(token) == 0 || len(token) > maxTokenBytes || !bearerValue.MatchString(token) {
		return Claims{}, errIntrospectionDenied
	}
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}, "client_id": {v.clientID}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, errIntrospectionUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return Claims{}, errIntrospectionUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" || resp.ContentLength > maxIntrospectionResponse {
		return Claims{}, errIntrospectionUnavailable
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxIntrospectionResponse+1))
	if err != nil || len(payload) > maxIntrospectionResponse {
		return Claims{}, errIntrospectionUnavailable
	}
	return parseIntrospectionClaims(payload, v.issuer, v.resource, time.Now())
}

// A response with duplicate security fields (even identical values) is invalid.
func uniqueIntrospectionObject(payload []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyToken, err := dec.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil, false
		}
		fields[key] = value
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false
	}
	var trailing json.RawMessage
	return fields, errors.Is(dec.Decode(&trailing), io.EOF)
}

func introspectionField[T any](fields map[string]json.RawMessage, key string) (T, bool) {
	var result T
	raw, ok := fields[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &result) != nil {
		return result, false
	}
	return result, true
}

func exactIntrospectionAudience(raw json.RawMessage, resource string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == resource
	}
	var many []string
	return json.Unmarshal(raw, &many) == nil && len(many) == 1 && many[0] == resource
}

func parseIntrospectionClaims(payload []byte, issuer, resource string, now time.Time) (Claims, error) {
	fields, ok := uniqueIntrospectionObject(payload)
	if !ok {
		return Claims{}, errIntrospectionDenied
	}
	active, activeOK := introspectionField[bool](fields, "active")
	iss, issOK := introspectionField[string](fields, "iss")
	sub, subOK := introspectionField[string](fields, "sub")
	clientID, clientOK := introspectionField[string](fields, "client_id")
	grantID, grantOK := introspectionField[string](fields, introspectionGrantClaim)
	agentID, agentOK := introspectionField[string](fields, introspectionAgentClaim)
	jti, jtiOK := introspectionField[string](fields, "jti")
	scope, scopeOK := introspectionField[string](fields, "scope")
	tokenType, typeOK := introspectionField[string](fields, "token_type")
	exp, expOK := introspectionField[int64](fields, "exp")
	iat, iatOK := introspectionField[int64](fields, "iat")
	if !activeOK || !active || !issOK || iss != issuer || !exactIntrospectionAudience(fields["aud"], resource) ||
		!subOK || !validIdentity(sub) || !clientOK || !validIdentity(clientID) || !jtiOK || !validIdentity(jti) ||
		!grantOK || !canonicalUUID(grantID) || !agentOK || !canonicalUUID(agentID) ||
		!scopeOK || scope != ReadScope || !typeOK || !strings.EqualFold(tokenType, "Bearer") || !expOK || !iatOK || exp <= 0 || iat <= 0 {
		return Claims{}, errIntrospectionDenied
	}
	expires, issued := time.Unix(exp, 0), time.Unix(iat, 0)
	if !expires.After(now) || issued.After(now) || !expires.After(issued) || expires.Sub(issued) > maxIntrospectionLifetime {
		return Claims{}, errIntrospectionDenied
	}
	if _, exists := fields["nbf"]; exists {
		nbf, ok := introspectionField[int64](fields, "nbf")
		if !ok || nbf <= 0 || time.Unix(nbf, 0).After(now) {
			return Claims{}, errIntrospectionDenied
		}
	}
	if _, exists := fields["resource"]; exists {
		actual, ok := introspectionField[string](fields, "resource")
		if !ok || actual != resource {
			return Claims{}, errIntrospectionDenied
		}
	}
	// Do not accept a proof-of-possession token as a plain bearer token.
	if _, exists := fields["cnf"]; exists {
		return Claims{}, errIntrospectionDenied
	}
	return Claims{Principal: Principal{Issuer: iss, Subject: sub, ClientID: clientID}, GrantID: grantID, AgentID: agentID, Audience: resource, Resource: resource,
		IssuedAt: issued, ExpiresAt: expires, Scopes: []string{ReadScope}}, nil
}
