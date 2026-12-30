package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// The path is derived from the exact canonical /mcp resource URI, following
// RFC 9728 and the pinned MCP SDK discovery contract. Do not advertise a
// root-wide resource or a different issuer selected from request headers.
const protectedResourceMetadataPath = "/.well-known/oauth-protected-resource/mcp"

type protectedResourceDiscovery struct {
	metadata  []byte
	challenge string
}

func newProtectedResourceDiscovery(resource *url.URL, issuer string) (*protectedResourceDiscovery, error) {
	// Both resource and issuer were already validated by newHandler. Only
	// the one configured issuer used by admission validation is advertised.
	metadataURL := *resource
	metadataURL.Path = protectedResourceMetadataPath
	value := metadataURL.String()
	if strings.IndexFunc(value, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '"' || r == '\\' }) >= 0 {
		return nil, errors.New("MCP discovery requires a canonical ASCII metadata URL")
	}
	body, err := json.Marshal(oauthex.ProtectedResourceMetadata{
		Resource: resource.String(), AuthorizationServers: []string{issuer},
		ScopesSupported: []string{ReadScope}, BearerMethodsSupported: []string{"header"},
	})
	if err != nil {
		return nil, errors.New("invalid MCP protected resource metadata")
	}
	return &protectedResourceDiscovery{metadata: body, challenge: fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", value, ReadScope)}, nil
}

// serve exposes only immutable public resource metadata after the Handler's
// exact HTTPS Host/path/origin checks. This is not authorization-server
// metadata, authorization, registration, token issuance or proof of a real
// AS deployment. The real AS must be configured and independently accepted
// before any operator activates this opt-in route.
func (d *protectedResourceDiscovery) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		http.Error(w, "invalid metadata request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Vary", "Origin")
	// Origin has already been checked against the exact configured allowlist.
	// Never grant wildcard or credential-bearing CORS access.
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
	_, _ = w.Write(d.metadata)
}
