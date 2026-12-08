package fcmstub

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	project = "drill-project"
	email   = "sender@drill-project.invalid"
	room    = "0b8a4c6e-2f1d-4e3a-9b7c-5d6e7f8a9b0c"
)

func assertion(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, err := json.Marshal(claims)
	require.NoError(t, err)
	signed := header + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func claims() map[string]any {
	now := time.Now()
	return map[string]any{"iss": email, "scope": scope, "aud": tokenURI, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
}

func exchange(t *testing.T, s *Stub, jwt string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	request := httptest.NewRequest(http.MethodPost, "https://"+TokenHost+tokenPath, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.API().ServeHTTP(response, request)
	return response
}

func send(s *Stub, access, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://"+MessagesHost+"/v1/projects/"+project+"/messages:send", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+access)
	response := httptest.NewRecorder()
	s.API().ServeHTTP(response, request)
	return response
}

func newStub(t *testing.T) (*Stub, *rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s := New(&key.PublicKey, project, email)
	response := exchange(t, s, assertion(t, key, claims()))
	require.Equal(t, http.StatusOK, response.Code)
	var token struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &token))
	return s, key, token.AccessToken
}

const valid = `{"message":{"token":"drill:bob","data":{"type":"sync","room_id":"` + room + `"},` +
	`"android":{"priority":"HIGH","collapse_key":"room:` + room + `","ttl":"3600s"}}}`

func TestStubRecordsAValidMessage(t *testing.T) {
	s, _, access := newStub(t)
	require.Equal(t, http.StatusOK, send(s, access, valid).Code)
	state := s.State()
	require.Empty(t, state.Violations)
	require.Equal(t, []Record{{At: state.Records[0].At, Token: "drill:bob", RoomID: room, TTLSeconds: 3600, Outcome: Accepted}}, state.Records)
}

func TestStubRefusesWhatFCMWouldNotTake(t *testing.T) {
	for name, body := range map[string]string{
		"message text":       strings.Replace(valid, `"type":"sync"`, `"type":"sync","text":"hello"`, 1),
		"notification block": strings.Replace(valid, `"android"`, `"notification":{"title":"x"},"android"`, 1),
		"long ttl":           strings.Replace(valid, `3600s`, `3601s`, 1),
		"other collapse key": strings.Replace(valid, `"room:`, `"user:`, 1),
		"normal priority":    strings.Replace(valid, `HIGH`, `NORMAL`, 1),
		"bad token":          strings.Replace(valid, `drill:bob`, `drill bob`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			s, _, access := newStub(t)
			require.Equal(t, http.StatusBadRequest, send(s, access, body).Code)
			state := s.State()
			require.Len(t, state.Violations, 1)
			require.Empty(t, state.Records)
		})
	}
}

func TestStubRequiresTheServiceAccount(t *testing.T) {
	s, key, _ := newStub(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrongIssuer := claims()
	wrongIssuer["iss"] = "someone@else.invalid"
	expired := claims()
	expired["exp"] = time.Now().Add(-time.Minute).Unix()
	for name, jwt := range map[string]string{
		"other key":    assertion(t, other, claims()),
		"other issuer": assertion(t, key, wrongIssuer),
		"expired":      assertion(t, key, expired),
		"not a JWT":    "x.y",
	} {
		require.Equal(t, http.StatusBadRequest, exchange(t, s, jwt).Code, name)
	}
	require.Len(t, s.State().Violations, 4)

	require.Equal(t, http.StatusUnauthorized, send(s, "drill-access-unknown", valid).Code, "only issued access tokens are accepted")
	require.Empty(t, s.State().Records)
}

func TestStubModes(t *testing.T) {
	s, _, access := newStub(t)
	control := s.Control()
	setMode := func(mode string) int {
		response := httptest.NewRecorder()
		control.ServeHTTP(response, httptest.NewRequest(http.MethodPut, "/mode?mode="+mode, nil))
		return response.Code
	}
	require.Equal(t, http.StatusBadRequest, setMode("crash"))
	require.Equal(t, http.StatusNoContent, setMode(Unavailable))
	response := send(s, access, valid)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.JSONEq(t, `{"error":{"status":"UNAVAILABLE"}}`, response.Body.String())
	require.Equal(t, http.StatusNoContent, setMode(Accept))
	require.Equal(t, http.StatusOK, send(s, access, valid).Code)

	state := s.State()
	require.Equal(t, []string{Refused, Accepted}, []string{state.Records[0].Outcome, state.Records[1].Outcome})
	got := httptest.NewRecorder()
	control.ServeHTTP(got, httptest.NewRequest(http.MethodGet, "/state", nil))
	var decoded State
	require.NoError(t, json.Unmarshal(got.Body.Bytes(), &decoded))
	require.Len(t, decoded.Records, 2)
}

// Auth's dispatcher sends from several workers at once. Under -race the
// stub must not read its records outside the lock, and every accepted
// message gets a name of its own.
func TestStubNamesConcurrentSendsApart(t *testing.T) {
	s, _, access := newStub(t)
	const senders = 32
	names := make(chan string, senders)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range senders {
		wg.Go(func() {
			<-start
			response := send(s, access, valid)
			var answer struct {
				Name string `json:"name"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &answer) != nil {
				names <- ""
				return
			}
			names <- answer.Name
		})
	}
	close(start)
	wg.Wait()
	close(names)
	seen := map[string]bool{}
	for name := range names {
		require.NotEmpty(t, name)
		require.False(t, seen[name], "name %s given twice", name)
		seen[name] = true
	}
	require.Len(t, seen, senders)
	require.Len(t, s.State().Records, senders)
}

func TestStubRefusesOtherHosts(t *testing.T) {
	s, _, access := newStub(t)
	request := httptest.NewRequest(http.MethodPost, "https://example.com/v1/projects/"+project+"/messages:send", strings.NewReader(valid))
	request.Header.Set("Authorization", "Bearer "+access)
	response := httptest.NewRecorder()
	s.API().ServeHTTP(response, request)
	require.Equal(t, http.StatusNotFound, response.Code)
	require.Len(t, s.State().Violations, 1)
}
