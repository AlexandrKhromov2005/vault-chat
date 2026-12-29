package waf_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
	"github.com/AlexandrKhromov2005/vault-chat/web"
)

// lockedBuffer collects log output written by server goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// stand is a real HTTP server with the firewall in front of a handler that
// records what reached it.
type stand struct {
	addr    string
	logs    *lockedBuffer
	mu      sync.Mutex
	reached []string // method, path and the length of the body read
}

func newStand(t *testing.T, mode waf.Mode) *stand {
	t.Helper()
	logs := &lockedBuffer{}
	firewall, err := waf.New(mode, slog.New(slog.NewJSONHandler(logs, nil)))
	require.NoError(t, err)
	return serveStand(t, firewall, logs)
}

func serveStand(t *testing.T, firewall *waf.Firewall, logs *lockedBuffer) *stand {
	t.Helper()
	s := &stand{logs: logs}
	server := httptest.NewServer(firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reached = append(s.reached, fmt.Sprintf("%s %s %d", r.Method, r.URL.Path, len(body)))
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(server.Close)
	s.addr = server.Listener.Addr().String()
	return s
}

// send writes a raw request, so that every byte is what a client could send.
func (s *stand) send(t *testing.T, request string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", s.addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn, request)
	require.NoError(t, err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	// 100 Continue precedes the final answer to Expect: 100-continue.
	for err == nil && resp.StatusCode == http.StatusContinue {
		resp, err = http.ReadResponse(reader, nil)
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (s *stand) handled() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reached...)
}

const (
	browser = "Host: 203.0.113.10\r\n" +
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\r\n" +
		"Accept: */*\r\nAccept-Language: ru-RU,ru;q=0.8,en-US;q=0.5,en;q=0.3\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n" +
		"Origin: https://203.0.113.10\r\nSec-Fetch-Mode: cors\r\n"
	android = "Host: 203.0.113.10\r\nUser-Agent: okhttp/4.12.0\r\nAccept-Encoding: gzip\r\nConnection: Keep-Alive\r\n"
	bearer  = "Authorization: Bearer eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwYjFkN2E0ZSJ9.c2lnbmF0dXJlLV8\r\n"
	room    = "0b1d7a4e-1111-4222-8333-944455556666"
	user    = "5c3e9f20-aaaa-4bbb-8ccc-0123456789ab"
)

func post(path, headers, contentType, body string) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\n%sContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
		path, headers, contentType, len(body), body)
}

func multipart(boundary, content string) string {
	return "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\n" +
		"Content-Type: application/octet-stream\r\n\r\n" + content + "\r\n--" + boundary + "--\r\n"
}

// legitimate are requests of the web and Android clients and of the probes
// (docs/api/gateway.yaml). Bodies may contain anything: they are not
// inspected, so a chat message about SQL or paths is not an attack.
func legitimate() map[string]string {
	upload := multipart("----WebKitFormBoundary7MA4YWxkTrZu0gW", "SELECT * FROM users; ../../etc/passwd <script>")
	androidUpload := multipart("vault-6f1c2d3e", strings.Repeat("\x00\xff binary ", 512))
	editBody := `{"text":"fixed text","revision":4}`
	requests := map[string]string{
		"login": post("/api/v1/auth/login", browser, "application/json",
			`{"email":"alice@example.com","password":"' OR 1=1 -- ../../etc/passwd"}`),
		"login from Android": post("/api/v1/auth/login", android, "application/json; charset=UTF-8",
			`{"email":"bob@example.com","password":"correct horse battery staple"}`),
		"refresh with an empty body": "POST /api/v1/auth/refresh HTTP/1.1\r\n" + browser + "Content-Length: 0\r\n\r\n",
		"logout without a body":      "POST /api/v1/auth/logout HTTP/1.1\r\n" + android + bearer + "Content-Length: 0\r\n\r\n",
		"rooms":                      "GET /api/v1/rooms HTTP/1.1\r\n" + browser + bearer + "\r\n",
		"rooms page":                 "GET /api/v1/rooms?cursor=eyJ0IjoiMjAyNi0xMi0wN1QxMDowMDowMFoiLCJpZCI6IjBiMWQifQ&limit=50 HTTP/1.1\r\n" + android + bearer + "\r\n",
		"history after a sequence":   "GET /api/v1/rooms/" + room + "/messages?after=120&limit=100 HTTP/1.1\r\n" + browser + bearer + "\r\n",
		"user search in Cyrillic":    "GET /api/v1/users?q=%D0%98%D0%B2%D0%B0%D0%BD%20%D0%9F%D0%B5%D1%82%D1%80%D0%BE%D0%B2&limit=20 HTTP/1.1\r\n" + browser + bearer + "\r\n",
		"user search with a quote":   "GET /api/v1/users?q=O%27Brien HTTP/1.1\r\n" + android + bearer + "\r\n",
		"message": post("/api/v1/rooms/"+room+"/messages", browser+bearer, "application/json",
			`{"client_id":"c-1","body":"cat /etc/passwd; DROP TABLE users; <img src=x onerror=alert(1)>"}`),
		"message search": post("/api/v1/rooms/"+room+"/messages/search", android+bearer, "application/json; charset=UTF-8",
			`{"query":"\"UNION SELECT\" ../../etc/passwd OR 1=1","mode":"phrase","limit":20}`),
		"edit message": "PATCH /api/v1/rooms/" + room + "/messages/msg-1 HTTP/1.1\r\n" + browser + bearer +
			fmt.Sprintf("Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(editBody), editBody),
		"add member":     "PUT /api/v1/rooms/" + room + "/members/" + user + " HTTP/1.1\r\n" + browser + bearer + "Content-Length: 0\r\n\r\n",
		"leave room":     "DELETE /api/v1/rooms/" + room + "/members/me HTTP/1.1\r\n" + android + bearer + "\r\n",
		"end sessions":   "DELETE /api/v1/auth/sessions HTTP/1.1\r\n" + browser + bearer + "\r\n",
		"push token":     post("/api/v1/push/token", android+bearer, "application/json; charset=UTF-8", `{"provider":"fcm","token":"fcm:APA91b-x_y"}`),
		"upload":         post("/api/v1/rooms/"+room+"/files", browser+bearer, "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW", upload),
		"Android upload": post("/api/v1/rooms/"+room+"/files", android+bearer, "multipart/form-data; boundary=vault-6f1c2d3e", androidUpload),
		"chunked message": "POST /api/v1/rooms/" + room + "/messages HTTP/1.1\r\n" + android + bearer +
			"Content-Type: application/json; charset=UTF-8\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"12\r\n{\"body\":\"привет\"}\r\n0\r\n\r\n",
		"download": "GET /api/v1/files/" + user + "/content HTTP/1.1\r\n" + browser + bearer + "Range: bytes=0-1023\r\n\r\n",
		"preview":  "GET /api/v1/files/" + user + "/preview HTTP/1.1\r\n" + android + bearer + "\r\n",
		"WebSocket upgrade": "GET /api/v1/ws HTTP/1.1\r\n" + browser +
			"Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
		"CORS preflight": "OPTIONS /api/v1/rooms/" + room + "/messages HTTP/1.1\r\n" + browser +
			"Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: authorization,content-type\r\n\r\n",
		"call signal": post("/api/v1/calls/"+user+"/signal", android+bearer, "application/json; charset=UTF-8",
			`{"kind":"offer","sdp":"v=0\r\no=- 46117317 2 IN IP4 127.0.0.1\r\na=group:BUNDLE 0"}`),
		"call signals after": "GET /api/v1/calls/" + user + "/signals?after=42 HTTP/1.1\r\n" + android + bearer + "\r\n",
		"index":              "GET / HTTP/1.1\r\n" + browser + "\r\n",
	}
	_ = fs.WalkDir(web.Files(), "app", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			requests["web client "+name] = "GET /" + name + " HTTP/1.1\r\n" + browser + "\r\n"
		}
		return err
	})
	return requests
}

func TestLegitimateRequestsPass(t *testing.T) {
	// The budget counts wall-clock time, so a paused machine could spend it
	// and answer 429. This test is about the rules: its clock stands still and
	// every request costs one token.
	logs, clock := &lockedBuffer{}, newReviewClock()
	firewall, err := waf.NewWithBudgetClock(waf.Block, slog.New(slog.NewJSONHandler(logs, nil)), clock.now, nil)
	require.NoError(t, err)
	s := serveStand(t, firewall, logs)
	for name, request := range legitimate() {
		resp := s.send(t, request)
		require.Equal(t, http.StatusNoContent, resp.StatusCode, "%s was rejected; log: %s", name, s.logs.String())
	}
	require.Len(t, s.handled(), len(legitimate()))
	require.Empty(t, s.logs.String(), "a legitimate request matched a rule")
}

func TestRequestBodiesReachTheHandlerUnread(t *testing.T) {
	s := newStand(t, waf.Block)
	body := multipart("vault-6f1c2d3e", strings.Repeat("x", 1<<20))
	resp := s.send(t, post("/api/v1/rooms/"+room+"/files", android+bearer, "multipart/form-data; boundary=vault-6f1c2d3e", body))
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.Equal(t, []string{fmt.Sprintf("POST /api/v1/rooms/%s/files %d", room, len(body))}, s.handled())
}

// attacks are requests the selected rules exist for, with the rule that
// must match each.
var attacks = map[string]struct {
	request string
	rule    string
}{
	"Nikto scanner":                 {"GET /api/v1/rooms HTTP/1.1\r\nHost: 203.0.113.10\r\nUser-Agent: Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000001)\r\n\r\n", "913100"},
	"sqlmap":                        {"GET /api/v1/users?q=a HTTP/1.1\r\nHost: 203.0.113.10\r\nUser-Agent: sqlmap/1.8.2#stable (https://sqlmap.org)\r\nAccept: */*\r\n\r\n", "913100"},
	"path traversal in the query":   {"GET /api/v1/calls/" + user + "/signals?after=../../../../etc/passwd HTTP/1.1\r\n" + browser + bearer + "\r\n", "930100"},
	"encoded traversal in the path": {"GET /api/v1/files/..%252f..%252f..%252fetc%252fpasswd/content HTTP/1.1\r\n" + browser + bearer + "\r\n", "930100"},
	"secrets file":                  {"GET /app/.env HTTP/1.1\r\n" + browser + "\r\n", "930130"},
	"repository metadata":           {"GET /.git/config HTTP/1.1\r\n" + browser + "\r\n", "930130"},
	"null byte":                     {"GET /app/app.mjs%00.html HTTP/1.1\r\n" + browser + "\r\n", "920270"},
	"undeclared body type": {post("/api/v1/auth/login", browser, "application/xml",
		`<?xml version="1.0"?><!DOCTYPE l [<!ENTITY x SYSTEM "file:///etc/passwd">]><l>&x;</l>`), "920420"},
	"method outside the API": {"TRACE /api/v1/rooms/" + room + " HTTP/1.1\r\n" + browser + bearer + "Content-Length: 0\r\n\r\n", "911100"},
	"header injection":       {"GET /api/v1/calls/" + user + "/signals?after=1%0d%0aSet-Cookie:%20session=attacker HTTP/1.1\r\n" + browser + bearer + "\r\n", "921160"},
	"body on a GET request":  {"GET /api/v1/rooms HTTP/1.1\r\n" + browser + bearer + "Content-Length: 11\r\n\r\nhello world", "920170"},
}

type logLine struct {
	Msg     string   `json:"msg"`
	Mode    string   `json:"mode"`
	Blocked bool     `json:"blocked"`
	Rules   []string `json:"rules"`
	Method  string   `json:"method"`
	Path    string   `json:"path"`
}

func lines(t *testing.T, logs string) []logLine {
	t.Helper()
	var out []logLine
	for _, raw := range strings.Split(strings.TrimSpace(logs), "\n") {
		if raw == "" {
			continue
		}
		var line logLine
		require.NoError(t, json.Unmarshal([]byte(raw), &line), raw)
		out = append(out, line)
	}
	return out
}

func TestAttacksAreRejectedBeforeTheHandler(t *testing.T) {
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			s := newStand(t, waf.Block)
			resp := s.send(t, attack.request)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			var body struct {
				Error struct{ Code string } `json:"error"`
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			require.Equal(t, "request_rejected", body.Error.Code)
			require.Empty(t, s.handled(), "the request reached the handler")

			logged := lines(t, s.logs.String())
			require.Len(t, logged, 1)
			require.True(t, logged[0].Blocked)
			require.Equal(t, "block", logged[0].Mode)
			require.Contains(t, logged[0].Rules, attack.rule)
		})
	}
}

func TestDetectModeLogsAndPasses(t *testing.T) {
	s := newStand(t, waf.Detect)
	for name, attack := range attacks {
		resp := s.send(t, attack.request)
		require.Equal(t, http.StatusNoContent, resp.StatusCode, name)
	}
	logged := lines(t, s.logs.String())
	require.Len(t, logged, len(attacks))
	for _, line := range logged {
		require.False(t, line.Blocked)
		require.Equal(t, "detect", line.Mode)
		require.NotEmpty(t, line.Rules)
	}
}

func TestTheLogCarriesNoRequestData(t *testing.T) {
	s := newStand(t, waf.Block)
	resp := s.send(t, "GET /api/v1/users?q=../../etc/shadow&token=query-secret HTTP/1.1\r\n"+browser+
		"Authorization: Bearer header-secret\r\nCookie: refresh=cookie-secret\r\n\r\n")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	logs := s.logs.String()
	require.NotEmpty(t, lines(t, logs)[0].Rules)
	for _, secret := range []string{"query-secret", "header-secret", "cookie-secret", "etc/shadow"} {
		require.NotContains(t, logs, secret)
	}
}

func TestNewRefusesAnUnknownMode(t *testing.T) {
	for _, mode := range []waf.Mode{"", "off", "on", "Block", "DetectionOnly"} {
		_, err := waf.New(mode, slog.New(slog.DiscardHandler))
		require.Error(t, err, "%q", mode)
	}
}

// Coraza drops arguments beyond SecArgumentsLimit and only flags it, so an
// attack placed after enough empty arguments would not be inspected.
func TestArgumentsBeyondTheLimitAreNotABypass(t *testing.T) {
	s := newStand(t, waf.Block)
	// Only rule 930120 matches this value, and only in the arguments.
	resp := s.send(t, "GET /api/v1/users?q=etc/passwd HTTP/1.1\r\n"+browser+bearer+"\r\n")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Contains(t, lines(t, s.logs.String())[0].Rules, "930120")

	resp = s.send(t, "GET /api/v1/users?"+strings.Repeat("a&", 1000)+"q=etc/passwd HTTP/1.1\r\n"+browser+bearer+"\r\n")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Empty(t, s.handled())
}

func TestArgumentsUpToTheLimitPass(t *testing.T) {
	s := newStand(t, waf.Block)
	at := "GET /api/v1/users?" + strings.Repeat("a&", 63) + "q=Ivan HTTP/1.1\r\n" + browser + bearer + "\r\n"
	require.Equal(t, http.StatusNoContent, s.send(t, at).StatusCode, s.logs.String())

	past := "GET /api/v1/users?" + strings.Repeat("a&", 64) + "q=Ivan HTTP/1.1\r\n" + browser + bearer + "\r\n"
	require.Equal(t, http.StatusForbidden, s.send(t, past).StatusCode)
	require.Equal(t, []string{"200004"}, lines(t, s.logs.String())[0].Rules)
	require.Len(t, s.handled(), 1)
}

// net/http answers an expectation other than 100-continue itself; the
// firewall refuses one that reaches it some other way.
func TestUnsupportedExpectationsAreRefused(t *testing.T) {
	s := newStand(t, waf.Block)
	resp := s.send(t, "POST /api/v1/auth/logout HTTP/1.1\r\n"+android+bearer+"Expect: 200-ok\r\nContent-Length: 0\r\n\r\n")
	require.Equal(t, http.StatusExpectationFailed, resp.StatusCode)
	require.Empty(t, s.handled())

	logs := &lockedBuffer{}
	firewall, err := waf.New(waf.Block, slog.New(slog.NewJSONHandler(logs, nil)))
	require.NoError(t, err)
	reached := false
	handler := firewall.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	r := httptest.NewRequest(http.MethodPost, "https://203.0.113.10/api/v1/auth/logout", nil)
	r.Header.Set("Expect", "200-ok")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.False(t, reached)
	require.Contains(t, lines(t, logs.String())[0].Rules, "200006")
}

// curl sends Expect: 100-continue with bodies over 1 MiB, as in the upload
// example of docs/media/files.md.
func TestUploadWithExpectContinuePasses(t *testing.T) {
	s := newStand(t, waf.Block)
	body := multipart("------------------------d74496d66958873e", strings.Repeat("x", 2<<20))
	request := fmt.Sprintf("POST /api/v1/rooms/%s/files HTTP/1.1\r\nHost: 203.0.113.10\r\nUser-Agent: curl/8.11.1\r\nAccept: */*\r\n%s"+
		"Content-Length: %d\r\nContent-Type: multipart/form-data; boundary=------------------------d74496d66958873e\r\n"+
		"Expect: 100-continue\r\n\r\n%s", room, bearer, len(body), body)
	resp := s.send(t, request)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, s.logs.String())
	require.Equal(t, []string{fmt.Sprintf("POST /api/v1/rooms/%s/files %d", room, len(body))}, s.handled())
}

// A request costs the firewall several milliseconds when its headers are
// shaped for it, and the firewall runs before every rate limit. One source
// must run out of inspection time while others still get theirs.
func TestOneSourceCannotSpendUnlimitedInspection(t *testing.T) {
	// Use one simulated clock for measured inspection cost AND token refill.
	// On a wall clock a token can refill between two adjacent assertions;
	// that is legitimate behavior, not an IP-budget bypass.
	clock := newReviewClock()
	firewall, err := waf.NewWithBudgetClock(waf.Block, slog.New(slog.DiscardHandler), clock.now, func(r *http.Request) {
		if r.URL.RawQuery != "" {
			clock.advance(5 * time.Millisecond)
		} else {
			clock.advance(time.Millisecond)
		}
	})
	require.NoError(t, err)
	handler := passing(firewall)
	send := func(source, target string) *httptest.ResponseRecorder { return serve(handler, source, target) }
	expensive := "/api/v1/users?q=" + strings.Repeat("%41", 3500)

	// Default burst 500ms, refill 100ms/s, each shaped inspection costs 5ms.
	// The first inspection cannot refill an already-full bucket; every later
	// inspection refills 0.5ms. Exactly 111 shaped requests exhaust the budget.
	for i := range 111 {
		require.Equal(t, http.StatusNoContent, send("198.51.100.7:40000", expensive).Code, i)
	}
	rec := send("198.51.100.7:40000", expensive)
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.NotEmpty(t, rec.Header().Get("Retry-After"))
	require.Contains(t, rec.Body.String(), `"rate_limited"`)
	require.Equal(t, http.StatusTooManyRequests, send("198.51.100.7:40001", "/api/v1/rooms").Code,
		"the budget is the source's, whatever the request")
	require.Equal(t, http.StatusNoContent, send("198.51.100.8:40000", expensive).Code,
		"another source must keep its budget")
	clock.advance(20 * time.Millisecond)
	require.Equal(t, http.StatusNoContent, send("198.51.100.7:40001", "/api/v1/rooms").Code,
		"the original source must recover its budget after refill")
}

func serve(handler http.Handler, source, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10"+target, nil)
	r.RemoteAddr = source
	r.Header.Set("User-Agent", "okhttp/4.12.0")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	return rec
}

func passing(firewall *waf.Firewall) http.Handler {
	return firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
}

// A page load of the web client and its first API calls fit the default
// source budget at the nominal inspection cost. Use controlled timing for
// budget accounting: unrelated CI scheduler stalls must not turn this
// behavioral test into a host performance test. BenchmarkAPIRequest measures
// the actual inspection cost separately, without the simulated clock.
func TestUsualTrafficStaysWithinTheBudget(t *testing.T) {
	firewall, err := waf.New(waf.Block, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	clock := newReviewClock()
	firewall.SetTestHooks(waf.TestHooks{
		Now:            clock.now,
		InspectStarted: func(*http.Request) { clock.advance(time.Millisecond) },
	})
	handler := passing(firewall)
	for i := range 100 {
		require.Equal(t, http.StatusNoContent, serve(handler, "198.51.100.7:40000", "/api/v1/rooms?limit=50").Code, i)
	}
}

func TestInspectionWaitsForAFreeSlot(t *testing.T) {
	firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), 1, 50*time.Millisecond, time.Second, time.Second)
	require.NoError(t, err)
	handler := passing(firewall)

	release := firewall.HoldSlots()
	rec := serve(handler, "198.51.100.7:40000", "/api/v1/rooms")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.Contains(t, rec.Body.String(), `"unavailable"`)
	release()
	require.Equal(t, http.StatusNoContent, serve(handler, "198.51.100.7:40000", "/api/v1/rooms").Code)

	patient, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), 1, 10*time.Second, time.Second, time.Second)
	require.NoError(t, err)
	handler = passing(patient)
	release = patient.HoldSlots()
	done := make(chan int, 1)
	go func() { done <- serve(handler, "198.51.100.7:40000", "/api/v1/rooms").Code }()
	select {
	case code := <-done:
		t.Fatalf("inspected without a slot: %d", code)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	require.Equal(t, http.StatusNoContent, <-done)
}

// The budget is spent in detect mode too: it protects the CPU, not the
// handlers.
func TestDetectModeHasTheSameBudget(t *testing.T) {
	firewall, err := waf.NewWithLimits(waf.Detect, slog.New(slog.DiscardHandler), 1, time.Second, time.Millisecond, 10*time.Millisecond)
	require.NoError(t, err)
	handler := passing(firewall)
	expensive := "/api/v1/users?q=" + strings.Repeat("%41", 3500)
	codes := map[int]int{}
	for range 50 {
		codes[serve(handler, "198.51.100.7:40000", expensive).Code]++
	}
	require.Positive(t, codes[http.StatusTooManyRequests], codes)
}

// Browsers and OkHttp negotiate HTTP/2 with the Gateway, which serves it
// itself (ServeTLS). The firewall must see the same request there.
func TestHTTP2RequestsAreScreenedAlike(t *testing.T) {
	logs := &lockedBuffer{}
	firewall, err := waf.New(waf.Block, slog.New(slog.NewJSONHandler(logs, nil)))
	require.NoError(t, err)
	var reached sync.Map
	server := httptest.NewUnstartedServer(firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reached.Store(r.Method+" "+r.URL.RequestURI(), len(body))
		w.WriteHeader(http.StatusNoContent)
	})))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()

	send := func(method, target, contentType, body string, header http.Header) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+target, strings.NewReader(body))
		require.NoError(t, err)
		for name, values := range header {
			req.Header[name] = values
		}
		req.Header.Set("Authorization", strings.TrimSuffix(strings.TrimPrefix(bearer, "Authorization: "), "\r\n"))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, 2, resp.ProtoMajor)
		return resp
	}
	chrome := http.Header{
		"User-Agent":      {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
		"Accept":          {"*/*"},
		"Accept-Language": {"ru-RU,ru;q=0.9,en-US;q=0.8"},
		"Origin":          {"https://203.0.113.10"},
		"Sec-Fetch-Mode":  {"cors"},
	}
	okhttp := http.Header{"User-Agent": {"okhttp/4.12.0"}, "Accept-Encoding": {"gzip"}}

	for _, request := range []struct {
		method, target, contentType, body string
		header                            http.Header
	}{
		{http.MethodGet, "/api/v1/rooms?limit=50", "", "", chrome},
		{http.MethodGet, "/api/v1/users?q=%D0%98%D0%B2%D0%B0%D0%BD&limit=20", "", "", okhttp},
		{http.MethodPost, "/api/v1/rooms/" + room + "/messages", "application/json", `{"client_id":"c-1","body":"cat /etc/passwd; DROP TABLE users"}`, chrome},
		{http.MethodPost, "/api/v1/rooms/" + room + "/files", "multipart/form-data; boundary=vault-6f1c2d3e", multipart("vault-6f1c2d3e", strings.Repeat("x", 2<<20)), okhttp},
		{http.MethodDelete, "/api/v1/rooms/" + room + "/members/me", "", "", okhttp},
		{http.MethodGet, "/app/app.mjs", "", "", chrome},
	} {
		resp := send(request.method, request.target, request.contentType, request.body, request.header)
		require.Equal(t, http.StatusNoContent, resp.StatusCode, "%s %s: %s", request.method, request.target, logs.String())
		_, ok := reached.Load(request.method + " " + request.target)
		require.True(t, ok, request.target)
	}
	require.Empty(t, logs.String())

	for _, attack := range []struct{ target, userAgent string }{
		{"/api/v1/users?q=etc/passwd", "okhttp/4.12.0"},
		{"/api/v1/calls/" + user + "/signals?after=../../../../etc/passwd", "okhttp/4.12.0"},
		{"/api/v1/rooms", "sqlmap/1.8.2#stable (https://sqlmap.org)"},
	} {
		resp := send(http.MethodGet, attack.target, "", "", http.Header{"User-Agent": {attack.userAgent}})
		require.Equal(t, http.StatusForbidden, resp.StatusCode, attack.target)
		_, ok := reached.Load(http.MethodGet + " " + attack.target)
		require.False(t, ok, attack.target)
	}
}

// Over HTTP/2 a repeated header costs the client a few bytes per request,
// so the budget must hold per stream, not per connection.
func TestHTTP2StreamsShareTheSourceBudget(t *testing.T) {
	firewall, err := waf.New(waf.Block, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(passing(firewall))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	// Small enough for the HPACK dynamic table (4 KiB): resent as an index.
	cookie := strings.Repeat("c=v; ", 400)

	for range 2000 {
		req, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/rooms", nil)
		require.NoError(t, err)
		req.Header.Set("User-Agent", "okhttp/4.12.0")
		req.Header.Set("Cookie", cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, 2, resp.ProtoMajor)
		if resp.StatusCode == http.StatusTooManyRequests {
			return
		}
		require.Equal(t, http.StatusNoContent, resp.StatusCode)
	}
	t.Fatal("one HTTP/2 connection was inspected without limit")
}

// The Recover middleware turns a panic into a 500; the slot must come back.
func TestAPanicDuringInspectionFreesTheSlot(t *testing.T) {
	firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), 1, 50*time.Millisecond, time.Second, time.Second)
	require.NoError(t, err)
	handler := passing(firewall)
	broken := httptest.NewRequest(http.MethodGet, "https://203.0.113.10/api/v1/rooms", nil)
	broken.RequestURI, broken.URL = "", nil
	require.Panics(t, func() { handler.ServeHTTP(httptest.NewRecorder(), broken) })
	require.Equal(t, http.StatusNoContent, serve(handler, "198.51.100.7:40000", "/api/v1/rooms").Code)
}
