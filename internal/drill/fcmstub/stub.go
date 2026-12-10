// Package fcmstub stands in for Google's OAuth token endpoint and the FCM
// HTTP v1 API in the push failure drills (docs/failure-drills.md). Auth
// reaches it under the real host names on a network without a route to the
// internet, and trusts it through a drill CA. It checks what Auth sends
// against what FCM would accept, records every message and answers as the
// drill tells it to: accept, fail as unavailable, or accept and lose the
// answer once.
package fcmstub

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Hosts and paths Auth uses (internal/auth/push/fcm.go).
const (
	TokenHost    = "oauth2.googleapis.com"
	MessagesHost = "fcm.googleapis.com"
	tokenPath    = "/token"
	tokenURI     = "https://" + TokenHost + tokenPath
	scope        = "https://www.googleapis.com/auth/firebase.messaging"
	maxBody      = 64 << 10
	// maxRecords bounds memory: a drill sends a few dozen messages.
	maxRecords = 10000
	// holdLimit bounds how long a lost answer keeps its request open when
	// the client does not give up first.
	holdLimit = time.Minute
)

// Modes of answering a message.
const (
	// Accept answers 200, as FCM does for a message it took.
	Accept = "accept"
	// Unavailable answers 503 UNAVAILABLE without taking the message.
	Unavailable = "unavailable"
	// LoseAnswer takes the next message but never answers it, as if the
	// connection broke after FCM accepted it; then it switches to Accept.
	LoseAnswer = "lose-answer"
)

// Outcomes of a recorded message.
const (
	Accepted   = "accepted"
	Refused    = "unavailable"
	AnswerLost = "answer-lost"
)

// Record is one message Auth sent.
type Record struct {
	At         time.Time `json:"at"`
	Token      string    `json:"token"`
	RoomID     string    `json:"room_id"`
	TTLSeconds int       `json:"ttl_seconds"`
	Outcome    string    `json:"outcome"`
}

// State is what the drill reads back.
type State struct {
	Mode         string   `json:"mode"`
	AccessTokens int      `json:"access_tokens"`
	Records      []Record `json:"records"`
	// Violations are requests FCM would refuse or that carried more than a
	// room id; a drill with any fails.
	Violations []string `json:"violations"`
}

// Stub is the fake provider. The zero value is not usable; call New.
type Stub struct {
	key     *rsa.PublicKey
	project string
	email   string
	now     func() time.Time

	mu         sync.Mutex
	mode       string
	access     []string
	records    []Record
	violations []string
	// sent numbers the messages taken, records or not, for their names.
	sent int
}

// New returns a stub that accepts assertions of the service account email
// of project, signed by key.
func New(key *rsa.PublicKey, project, email string) *Stub {
	return &Stub{key: key, project: project, email: email, now: time.Now, mode: Accept}
}

// API serves the token endpoint and the FCM API, routed by host.
func (s *Stub) API() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
		switch {
		case host == TokenHost && r.URL.Path == tokenPath:
			s.token(w, r)
		case host == MessagesHost && r.URL.Path == "/v1/projects/"+s.project+"/messages:send":
			s.send(w, r)
		default:
			s.violation("unexpected request %s %s%s", r.Method, host, r.URL.Path)
			http.NotFound(w, r)
		}
	})
}

// Control serves the drill: GET /state, PUT /mode?mode=..., GET /health.
func (s *Stub) Control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.State())
	})
	mux.HandleFunc("PUT /mode", func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("mode")
		if !slices.Contains([]string{Accept, Unavailable, LoseAnswer}, mode) {
			http.Error(w, "unknown mode", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.mode = mode
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// State returns a copy of what was recorded.
func (s *Stub) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return State{Mode: s.mode, AccessTokens: len(s.access), Records: slices.Clone(s.records), Violations: slices.Clone(s.violations)}
}

func (s *Stub) violation(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.violations) < maxRecords {
		s.violations = append(s.violations, fmt.Sprintf(format, args...))
	}
}

// token checks the signed assertion of the jwt-bearer grant as Google does
// and issues an access token for an hour.
func (s *Stub) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		s.violation("token request %s with %q", r.Method, r.Header.Get("Content-Type"))
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		s.violation("token request form: %v", err)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		s.violation("token request grant %q", r.PostForm.Get("grant_type"))
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := s.checkAssertion(r.PostForm.Get("assertion")); err != nil {
		s.violation("token request assertion: %v", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	secret := make([]byte, 24)
	_, _ = rand.Read(secret)
	access := "drill-access-" + hex.EncodeToString(secret)
	s.mu.Lock()
	s.access = append(s.access, access)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "expires_in": 3600, "token_type": "Bearer"})
}

func (s *Stub) checkAssertion(assertion string) error {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return errors.New("not a JWT")
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "RS256" {
		return errors.New("header is not RS256")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(s.key, crypto.SHA256, digest[:], signature); err != nil {
		return errors.New("signature does not verify")
	}
	var claims struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}
	if err := decodeSegment(parts[1], &claims); err != nil {
		return errors.New("claims")
	}
	now := s.now().Unix()
	switch {
	case claims.Iss != s.email:
		return errors.New("issuer is not the service account")
	case claims.Aud != tokenURI || claims.Scope != scope:
		return errors.New("audience or scope")
	case claims.Iat > now+60 || claims.Exp <= now || claims.Exp-claims.Iat > 3600:
		return errors.New("lifetime")
	}
	return nil
}

func decodeSegment(segment string, v any) error {
	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// message is the FCM v1 request body as Auth may send it: a data-only
// message to one token, and nothing else.
type message struct {
	Message struct {
		Token   string            `json:"token"`
		Data    map[string]string `json:"data"`
		Android struct {
			Priority    string `json:"priority"`
			CollapseKey string `json:"collapse_key"`
			TTL         string `json:"ttl"`
		} `json:"android"`
	} `json:"message"`
}

func (s *Stub) send(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.violation("send with %s", r.Method)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	known := ok && slices.Contains(s.access, bearer)
	s.mu.Unlock()
	if !known {
		s.violation("send without an issued access token")
		writeJSON(w, http.StatusUnauthorized, fcmError("UNAUTHENTICATED"))
		return
	}
	var m message
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		s.violation("send body: %v", err)
		writeJSON(w, http.StatusBadRequest, fcmError("INVALID_ARGUMENT"))
		return
	}
	ttl, err := checkMessage(m)
	if err != nil {
		s.violation("send: %v", err)
		writeJSON(w, http.StatusBadRequest, fcmError("INVALID_ARGUMENT"))
		return
	}
	record := Record{At: s.now().UTC(), Token: m.Message.Token, RoomID: m.Message.Data["room_id"], TTLSeconds: ttl}
	s.mu.Lock()
	mode := s.mode
	switch mode {
	case Unavailable:
		record.Outcome = Refused
	case LoseAnswer:
		record.Outcome = AnswerLost
		s.mode = Accept
	default:
		record.Outcome = Accepted
	}
	if len(s.records) < maxRecords {
		s.records = append(s.records, record)
	}
	// Taken under the lock: Auth sends from several workers at once.
	s.sent++
	name := "projects/" + s.project + "/messages/" + strconv.Itoa(s.sent)
	s.mu.Unlock()
	switch mode {
	case Unavailable:
		writeJSON(w, http.StatusServiceUnavailable, fcmError("UNAVAILABLE"))
	case LoseAnswer:
		// The message counts as delivered; its answer never arrives.
		select {
		case <-r.Context().Done():
		case <-time.After(holdLimit):
		}
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	default:
		writeJSON(w, http.StatusOK, map[string]string{"name": name})
	}
}

// checkMessage enforces what docs/push.md promises the provider sees: a
// sync hint with a room id, high priority, the room's collapse key and a TTL
// of at most an hour. It returns the TTL in seconds.
func checkMessage(m message) (int, error) {
	if !validToken(m.Message.Token) {
		return 0, errors.New("device token")
	}
	data := m.Message.Data
	if len(data) != 2 || data["type"] != "sync" || !validRoom(data["room_id"]) {
		return 0, fmt.Errorf("data has keys %v, not exactly type=sync and room_id", keys(data))
	}
	android := m.Message.Android
	if android.Priority != "HIGH" || android.CollapseKey != "room:"+data["room_id"] {
		return 0, errors.New("priority or collapse key")
	}
	seconds, ok := strings.CutSuffix(android.TTL, "s")
	ttl, err := strconv.Atoi(seconds)
	if !ok || err != nil || ttl < 1 || ttl > 3600 {
		return 0, fmt.Errorf("ttl %q", android.TTL)
	}
	return ttl, nil
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func validToken(token string) bool {
	if token == "" || len(token) > 2048 {
		return false
	}
	return strings.Trim(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_:.-") == ""
}

func validRoom(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !strings.ContainsRune("0123456789abcdef", c):
			return false
		}
	}
	return true
}

func fcmError(status string) map[string]any {
	return map[string]any{"error": map[string]string{"status": status}}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
