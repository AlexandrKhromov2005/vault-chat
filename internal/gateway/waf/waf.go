// Package waf screens Gateway requests with selected OWASP CRS rules before
// they reach rate limits and handlers (docs/gateway/waf.md).
package waf

import (
	_ "embed"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/response"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/requestid"
)

//go:embed rules.conf
var rules string

// Mode is what the firewall does with a request that crosses the threshold.
type Mode string

const (
	// Block answers 403 and does not pass the request on.
	Block Mode = "block"
	// Detect only logs, for diagnosing a false positive in production.
	Detect Mode = "detect"
)

// engines maps a mode to the Coraza engine setting.
var engines = map[Mode]string{Block: "On", Detect: "DetectionOnly"}

// Firewall inspects requests with the rules of rules.conf.
type Firewall struct {
	waf    coraza.WAF
	mode   Mode
	logger *slog.Logger
}

// New loads the rules. Any error leaves the Gateway without a firewall, so
// the caller must not start.
func New(mode Mode, logger *slog.Logger) (*Firewall, error) {
	engine, ok := engines[mode]
	if !ok {
		return nil, fmt.Errorf("waf mode: want block or detect, got %q", mode)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives("SecRuleEngine " + engine + "\n" + rules))
	if err != nil {
		return nil, fmt.Errorf("load waf rules: %w", err)
	}
	return &Firewall{waf: waf, mode: mode, logger: logger}, nil
}

// Middleware inspects the request line and headers before next sees the
// request. The body is left to next unread. The transaction ends before next
// runs, so a long upload or WebSocket keeps no firewall state.
func (f *Firewall) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tx := f.waf.NewTransaction()
		interruption, err := inspect(tx, r)
		matched := ruleIDs(tx.MatchedRules())
		tx.ProcessLogging()
		_ = tx.Close()

		// Coraza does not fail with the body unread; if it ever does, the
		// request was not inspected and is refused in either mode.
		blocked := interruption != nil || err != nil
		if err != nil {
			f.logger.ErrorContext(r.Context(), "waf inspection failed", "error", err,
				"request_id", requestid.FromContext(r.Context()))
		}
		if len(matched) > 0 {
			// Only rule ids: matched data could be a token or a password.
			f.logger.LogAttrs(r.Context(), slog.LevelWarn, "waf matched request",
				slog.String("mode", string(f.mode)),
				slog.Bool("blocked", blocked),
				slog.Any("rules", matched),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("request_id", requestid.FromContext(r.Context())),
			)
		}
		if blocked {
			response.Error(w, http.StatusForbidden, "request_rejected", "request rejected by the web application firewall")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// inspect runs the request phases without the body.
func inspect(tx types.Transaction, r *http.Request) (*types.Interruption, error) {
	if host, port, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		portNumber, _ := strconv.Atoi(port)
		tx.ProcessConnection(host, portNumber, "", 0)
	}
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	tx.ProcessURI(uri, r.Method, r.Proto)
	// net/http moves these out of Header; the rules check them as headers.
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(hostName(r.Host))
	}
	for _, coding := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", coding)
	}
	for name, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	if interruption := tx.ProcessRequestHeaders(); interruption != nil {
		return interruption, nil
	}
	// With SecRequestBodyAccess Off this evaluates phase 2 without reading.
	return tx.ProcessRequestBody()
}

func hostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return host
}

// The CRS numbers its setup and initialization rules from 900000 to
// 909999, and they match every request. The rules of rules.conf below
// 900000 are detections.
const (
	firstSetupRule     = 900000
	firstDetectionRule = 910000
)

// ruleIDs lists the detection rules that matched. Rules without a message
// are flow control, such as skipping higher paranoia levels.
func ruleIDs(rules []types.MatchedRule) []string {
	var ids []string
	for _, rule := range rules {
		id := rule.Rule().ID()
		if (id >= firstSetupRule && id < firstDetectionRule) || rule.Message() == "" {
			continue
		}
		if name := strconv.Itoa(id); !slices.Contains(ids, name) {
			ids = append(ids, name)
		}
	}
	return ids
}
