//go:build compose

package compose

// TestBalancer checks the VPS deployment of two Gateway replicas behind
// HAProxy (docs/gateway/load-balancer.md) on a disposable stack that
// tests/compose/balancer_acceptance.py starts. Without its variables the test
// is skipped. The steps run in order: the last ones stop a replica and Redis.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// balancerAddress is HAProxy's address on the internal network `balancer`,
// the only peer the replicas accept PROXY headers from.
const balancerAddress = "172.31.240.82"

// forged lists forwarding headers a client might send to choose its address.
var forged = map[string]string{
	"X-Forwarded-For": "192.0.2.66",
	"Forwarded":       "for=192.0.2.67",
	"X-Real-IP":       "192.0.2.68",
}

type lbStack struct {
	t       *testing.T
	url     map[string]string // balancer, gateway, gateway-2
	tls     *tls.Config
	http    *http.Client
	compose []string
}

func newLBStack(t *testing.T) *lbStack {
	t.Helper()
	if os.Getenv("VAULT_CHAT_BALANCER_URL") == "" {
		t.Skip("VAULT_CHAT_BALANCER_URL is not set; run tests/compose/balancer_acceptance.py")
	}
	pem, err := os.ReadFile(os.Getenv("VAULT_CHAT_BALANCER_CA"))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	s := &lbStack{t: t, tls: config, url: map[string]string{
		"balancer":  os.Getenv("VAULT_CHAT_BALANCER_URL"),
		"gateway":   os.Getenv("VAULT_CHAT_BALANCER_GATEWAY_URL"),
		"gateway-2": os.Getenv("VAULT_CHAT_BALANCER_GATEWAY_2_URL"),
	}}
	// One connection per request, so that HAProxy balances every request.
	s.http = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: config, DisableKeepAlives: true,
	}}
	require.NoError(t, json.Unmarshal([]byte(os.Getenv("VAULT_CHAT_BALANCER_COMPOSE")), &s.compose))
	return s
}

// with returns the stack bound to a subtest, so that failures stop that subtest.
func (s *lbStack) with(t *testing.T) *lbStack {
	bound := *s
	bound.t = t
	return &bound
}

// run executes a Compose command of the stack.
func (s *lbStack) run(timeout time.Duration, args ...string) string {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.compose[0], append(append([]string{}, s.compose[1:]...), args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(s.t, err, "%v: %s", args, stderr.String())
	return string(out)
}

// request sends method to path through one entry and returns the status and
// the decoded JSON body; transport errors are returned, not fatal.
func (s *lbStack) request(entry, method, path, token, body string, header map[string]string) (int, map[string]any, error) {
	req, err := http.NewRequest(method, s.url[entry]+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	var decoded map[string]any
	if len(raw) > 0 && json.Unmarshal(raw, &decoded) != nil {
		decoded = map[string]any{"raw": string(raw)}
	}
	return resp.StatusCode, decoded, nil
}

func (s *lbStack) must(entry, method, path, token, body string, want int) map[string]any {
	s.t.Helper()
	code, decoded, err := s.request(entry, method, path, token, body, nil)
	require.NoError(s.t, err)
	require.Equal(s.t, want, code, "%s %s via %s: %v", method, path, entry, decoded)
	return decoded
}

// signUp invites, registers and logs in a user through the balancer.
func (s *lbStack) signUp(prefix string) (string, string) {
	s.t.Helper()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	email, username := prefix+suffix+"@example.com", prefix+"_"+suffix
	secret := make([]byte, 32)
	_, err := rand.Read(secret)
	require.NoError(s.t, err)
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	s.run(30*time.Second, "exec", "-T", "postgres", "psql", "-U", "auth", "-d", "auth_db", "-v", "ON_ERROR_STOP=1", "-c",
		fmt.Sprintf(`INSERT INTO registration_invitations (token_hash, email, expires_at) VALUES ('\x%x'::bytea, '%s', now() + interval '1 day')`, hash, email))
	user := s.must("balancer", http.MethodPost, "/api/v1/auth/register", "",
		`{"email":"`+email+`","username":"`+username+`","password":"password1","invitation_token":"`+token+`"}`, http.StatusCreated)
	session := s.must("balancer", http.MethodPost, "/api/v1/auth/login", "",
		`{"email":"`+email+`","password":"password1"}`, http.StatusOK)
	return user["user_id"].(string), session["access_token"].(string)
}

// dial opens an authenticated WebSocket through one entry.
func (s *lbStack) dial(entry, token string) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	url := "wss" + strings.TrimPrefix(s.url[entry], "https") + "/api/v1/ws"
	conn, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: s.http})
	if err != nil {
		return nil, err
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"`+token+`"}`)); err != nil {
		_ = conn.CloseNow()
		return nil, err
	}
	_, data, err := conn.Read(ctx)
	if err != nil || !strings.Contains(string(data), `"type":"ready"`) {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("no ready frame: %s %v", data, err)
	}
	return conn, nil
}

// nextMessage waits for the next message.created frame of room.
func nextMessage(t *testing.T, conn *websocket.Conn, room string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		_, data, err := conn.Read(ctx)
		require.NoError(t, err, "no message.created within 10 s")
		var frame map[string]any
		require.NoError(t, json.Unmarshal(data, &frame), string(data))
		if frame["type"] == "message.created" && frame["room_id"] == room {
			return frame["message"].(map[string]any)
		}
	}
}

func sequence(t *testing.T, value any) int64 {
	t.Helper()
	n, err := strconv.ParseInt(fmt.Sprint(value), 10, 64)
	require.NoError(t, err, "sequence %v", value)
	return n
}

func (s *lbStack) send(entry, token, room, text string) map[string]any {
	s.t.Helper()
	return s.must(entry, http.MethodPost, "/api/v1/rooms/"+room+"/messages", token,
		`{"client_message_id":"`+uuid.NewString()+`","text":"`+text+`"}`, http.StatusOK)
}

// requestLogs reads a replica once and returns the remote address by entry.
func (s *lbStack) requestLogs(replica, since string, ids map[string]string) map[string]string {
	wanted := make(map[string]string, len(ids))
	for entry, id := range ids {
		wanted[id] = entry
	}
	found := map[string]string{}
	for _, line := range strings.Split(s.run(30*time.Second, "--ansi", "never", "logs", "--no-log-prefix", "--since", since, replica), "\n") {
		var entry struct {
			Msg       string `json:"msg"`
			RequestID string `json:"request_id"`
			RemoteIP  string `json:"remote_ip"`
		}
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "http request" {
			if name, ok := wanted[entry.RequestID]; ok {
				found[name] = entry.RemoteIP
			}
		}
	}
	return found
}

func keys(m map[string]string) []string {
	result := make([]string, 0, len(m))
	for key := range m {
		result = append(result, key)
	}
	return result
}

var haproxyClient = regexp.MustCompile(`^([0-9.]+):\d+ \[`)

// balancerClients lists the client addresses HAProxy logged.
func (s *lbStack) balancerClients() map[string]bool {
	clients := map[string]bool{}
	for _, line := range strings.Split(s.run(30*time.Second, "--ansi", "never", "logs", "--no-log-prefix", "haproxy"), "\n") {
		if m := haproxyClient.FindStringSubmatch(line); m != nil {
			clients[m[1]] = true
		}
	}
	return clients
}

func TestBalancer(t *testing.T) {
	s := newLBStack(t)

	t.Run("every entry reaches a live replica", func(t *testing.T) {
		s := s.with(t)
		for entry := range s.url {
			s.must(entry, http.MethodGet, "/health", "", "", http.StatusOK)
		}
	})

	t.Run("the client address comes from HAProxy, never from forwarding headers", func(t *testing.T) {
		s := s.with(t)
		ids := map[string]string{}
		since := time.Now().UTC().Format(time.RFC3339Nano)
		for _, entry := range []string{"balancer", "gateway", "gateway-2"} {
			ids[entry] = "lb-address-" + entry + "-" + uuid.NewString()[:8]
			header := map[string]string{"X-Request-ID": ids[entry]}
			for name, value := range forged {
				header[name] = value
			}
			// An unauthenticated API request is logged with its address.
			code, _, err := s.request(entry, http.MethodGet, "/api/v1/auth/me", "", "", header)
			require.NoError(t, err)
			require.Equal(t, http.StatusUnauthorized, code)
		}
		// logged maps each request to the replicas that logged it and the
		// address they logged.
		logged := func() map[string]map[string]string {
			found := map[string]map[string]string{}
			for entry := range ids {
				found[entry] = map[string]string{}
			}
			for _, replica := range []string{"gateway", "gateway-2"} {
				for entry, remote := range s.requestLogs(replica, since, ids) {
					found[entry][replica] = remote
				}
			}
			return found
		}
		var found map[string]map[string]string
		require.Eventually(t, func() bool {
			found = logged()

			for _, replicas := range found {
				if len(replicas) == 0 {
					return false
				}
			}
			return true
		}, 15*time.Second, 500*time.Millisecond, "the replicas did not log the requests")

		require.Equal(t, []string{"gateway"}, keys(found["gateway"]), "the pinned entry reached another replica")
		require.Equal(t, []string{"gateway-2"}, keys(found["gateway-2"]), "the pinned entry reached another replica")
		require.Len(t, found["balancer"], 1, "one request was served twice")
		clients := s.balancerClients()
		forgedAddresses := []string{"192.0.2.66", "192.0.2.67", "192.0.2.68"}
		for entry, replicas := range found {
			for replica, remote := range replicas {
				require.NotEqual(t, balancerAddress, remote, "%s via %s: Gateway saw the balancer, not the client", replica, entry)
				require.NotContains(t, forgedAddresses, remote, "%s via %s: a forwarding header chose the address", replica, entry)
				require.True(t, clients[remote], "%s via %s: Gateway logged %s, HAProxy saw %v", replica, entry, remote, clients)
			}
		}
	})

	t.Run("the replicas share one rate-limit bucket in Redis", func(t *testing.T) {
		s := s.with(t)
		burst, err := strconv.Atoi(os.Getenv("GATEWAY_RATE_LIMIT_BURST"))
		require.NoError(t, err)
		_, token := s.signUp("limited")
		admitted, rejected := map[string]int{}, map[string]int{}
		for i := range 2 * burst {
			entry := []string{"gateway", "gateway-2"}[i%2]
			code, body, err := s.request(entry, http.MethodGet, "/api/v1/auth/me", token, "", nil)
			require.NoError(t, err)
			switch code {
			case http.StatusOK:
				admitted[entry]++
			case http.StatusTooManyRequests:
				rejected[entry]++
			default:
				t.Fatalf("unexpected %d: %v", code, body)
			}
		}
		// Separate buckets would admit all 2*burst requests. The bucket
		// refills one token a second while the requests run.
		total := admitted["gateway"] + admitted["gateway-2"]
		require.GreaterOrEqual(t, total, burst)
		require.LessOrEqual(t, total, burst+3, "admitted %v rejected %v", admitted, rejected)
		require.Positive(t, rejected["gateway"], "gateway did not use the shared bucket")
		require.Positive(t, rejected["gateway-2"], "gateway-2 did not use the shared bucket")
	})

	_, sender := s.signUp("sender")
	peerID, peer := s.signUp("peer")
	room := s.must("balancer", http.MethodPost, "/api/v1/rooms/direct", sender, `{"peer_user_id":"`+peerID+`"}`, http.StatusOK)["room_id"].(string)
	var conn *websocket.Conn
	var last int64

	t.Run("a message sent through one replica reaches a WebSocket on the other", func(t *testing.T) {
		s := s.with(t)
		var err error
		conn, err = s.dial("gateway-2", peer)
		require.NoError(t, err)
		sent := s.send("gateway", sender, room, "across replicas")
		live := nextMessage(t, conn, room)
		require.Equal(t, sent["message_id"], live["message_id"])
		last = sequence(t, sent["sequence"])
	})

	t.Run("stopping a replica: the client reconnects and catches up, the other keeps serving", func(t *testing.T) {
		s := s.with(t)
		require.NotNil(t, conn)
		defer func() { _ = conn.CloseNow() }()
		closed := make(chan time.Time, 1)
		go func() {
			for {
				if _, _, err := conn.Read(context.Background()); err != nil {
					closed <- time.Now()
					return
				}
			}
		}()

		// Requests through the balancer while the replica shuts down.
		var failures []string
		var mu sync.Mutex
		var served atomic.Int64
		stopLoad := make(chan struct{})
		loadDone := make(chan struct{})
		go func() {
			defer close(loadDone)
			for {
				select {
				case <-stopLoad:
					return
				default:
				}
				// /health has no rate limit, so only the balancer can fail it.
				code, _, err := s.request("balancer", http.MethodGet, "/health", "", "", nil)
				if err != nil || code != http.StatusOK {
					mu.Lock()
					failures = append(failures, fmt.Sprintf("%d %v", code, err))
					mu.Unlock()
				} else {
					served.Add(1)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()

		stopped := time.Now()
		s.run(60*time.Second, "stop", "gateway-2")
		t.Logf("gateway-2 stopped in %s", time.Since(stopped))
		select {
		case at := <-closed:
			require.Less(t, at.Sub(stopped), 25*time.Second, "the WebSocket outlived the stop")
		case <-time.After(30 * time.Second):
			t.Fatal("the WebSocket on the stopped replica stayed open")
		}

		missed := []map[string]any{s.send("balancer", sender, room, "while away 1"), s.send("balancer", sender, room, "while away 2")}

		reconnected := time.Now()
		var again *websocket.Conn
		require.Eventually(t, func() bool {
			var err error
			again, err = s.dial("balancer", peer)
			return err == nil
		}, 10*time.Second, 200*time.Millisecond, "no reconnect through the balancer")
		defer func() { _ = again.CloseNow() }()
		t.Logf("reconnected through the balancer in %s", time.Since(reconnected))

		page := s.must("balancer", http.MethodGet, fmt.Sprintf("/api/v1/rooms/%s/messages?after=%d", room, last), peer, "", http.StatusOK)
		messages := page["messages"].([]any)
		require.Len(t, messages, len(missed), "catch-up after %d", last)
		for i, raw := range messages {
			message := raw.(map[string]any)
			require.Equal(t, missed[i]["message_id"], message["message_id"])
			require.Equal(t, last+int64(i)+1, sequence(t, message["sequence"]), "sequences have no gap")
		}

		after := s.send("balancer", sender, room, "after reconnect")
		require.Equal(t, after["message_id"], nextMessage(t, again, room)["message_id"])

		time.Sleep(3 * time.Second)
		close(stopLoad)
		<-loadDone
		require.Empty(t, failures, "requests failed while a replica stopped")
		require.Positive(t, served.Load())
		t.Logf("%d requests served through the balancer while gateway-2 stopped", served.Load())
	})

	t.Run("a Redis outage follows the documented policy", func(t *testing.T) {
		s := s.with(t)
		s.run(60*time.Second, "stop", "redis")
		// docs/gateway/rate-limits.md: credential routes answer 503, other
		// API routes fail open.
		code, _, err := s.request("balancer", http.MethodPost, "/api/v1/auth/login", "", `{"email":"nobody@example.com","password":"password1"}`, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusServiceUnavailable, code)
		s.must("balancer", http.MethodGet, "/api/v1/rooms", sender, "", http.StatusOK)
	})
}
