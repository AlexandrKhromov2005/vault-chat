package drill

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chatload"
)

// killStand plays the Gateway and the orchestrator in chat-kill. Once Chat
// is killed it is away for `away`; a send meanwhile gets `whileAway`, or
// with 0 waits and is stored once Chat is back, as when the Gateway's call
// waits for the connection to Chat. Health is reported `healthyAfter` the
// kill, later than Chat is back, as Docker's healthcheck does. The kill
// itself returns `killTakes` after Chat went away, as the orchestrator's
// one-off container takes its time.
type killStand struct {
	away, healthyAfter, killTakes time.Duration
	whileAway                     int
	neverBack                     bool

	mu     sync.Mutex
	killed time.Time
}

func (s *killStand) chatAway() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.killed.IsZero() && (s.neverBack || time.Since(s.killed) < s.away)
}

func (s *killStand) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/messages") {
		http.NotFound(w, r)
		return
	}
	for s.chatAway() {
		if s.whileAway != 0 {
			w.WriteHeader(s.whileAway)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{}`))
}

func (s *killStand) Fault(action, _ string) (Outcome, error) {
	switch action {
	case Kill:
		s.mu.Lock()
		s.killed = time.Now()
		s.mu.Unlock()
		time.Sleep(s.killTakes)
	case AwaitHealthy:
		time.Sleep(s.healthyAfter)
	}
	return Outcome{}, nil
}

func runChatKill(t *testing.T, stand *killStand) (*Runner, *Result) {
	t.Helper()
	t.Parallel()
	server := httptest.NewServer(stand)
	t.Cleanup(server.Close)
	// chat-kill reads neither the FCM stub nor the metrics; the unresolvable
	// URLs would fail any request to them.
	r, err := NewRunner(Config{GatewayURL: server.URL, StubURL: "http://fcm-stub.invalid",
		AuthMetricsURL: "http://auth.invalid/metrics", ChatMetricsURL: "http://chat.invalid/metrics",
		Control: stand, Logger: slog.New(slog.DiscardHandler),
		Invitations: []chatload.Invitation{{Email: "alice@example.com"}, {Email: "bob@example.com"}}})
	require.NoError(t, err)
	r.alice = r.newClient("alice", r.cfg.Invitations[0])
	r.room = "room"
	r.resumeBudget = 3 * time.Second
	res := &Result{Timings: map[string]float64{}}
	require.NoError(t, r.chatKill(t.Context(), res))
	return r, res
}

func checks(res *Result) map[string]Check {
	out := map[string]Check{}
	for _, c := range res.Checks {
		out[c.Name] = c
	}
	return out
}

// #240: Chat came back while sends waited, so none failed. Sending never
// stopped and the scenario must pass, not wait out the budget.
func TestChatKillPassesWhenNoSendFails(t *testing.T) {
	_, res := runChatKill(t, &killStand{away: time.Second, healthyAfter: 1500 * time.Millisecond})
	require.NotEmpty(t, res.Checks)
	for _, c := range res.Checks {
		require.True(t, c.Passed, "%s: %s", c.Name, c.Detail)
	}
	require.Zero(t, res.Counts["sent_failed"])
	require.Positive(t, res.Counts["sent_since_kill"])
	require.GreaterOrEqual(t, res.Timings["longest_send_since_kill"], 400.0, "a send waited for Chat")
	require.Less(t, res.Timings["kill_to_stored"], 1500.0)
}

func TestChatKillAcceptsSendsRefusedAsUnavailable(t *testing.T) {
	r, res := runChatKill(t, &killStand{away: time.Second, healthyAfter: 1500 * time.Millisecond, whileAway: http.StatusServiceUnavailable})
	for _, c := range res.Checks {
		require.True(t, c.Passed, "%s: %s", c.Name, c.Detail)
	}
	require.Positive(t, res.Counts["sent_failed"])
	require.Equal(t, res.Counts["sent_failed"], res.Counts["sent_since_kill_failed_http_503"])
	require.Len(t, r.pending, res.Counts["sent_failed"], "refused sends wait in the outbox")
}

func TestChatKillFailsOnOtherAnswersWhileChatIsAway(t *testing.T) {
	_, res := runChatKill(t, &killStand{away: time.Second, healthyAfter: 1500 * time.Millisecond, whileAway: http.StatusInternalServerError})
	c := checks(res)["sends around the kill are stored or refused as unavailable within the request budget"]
	require.False(t, c.Passed)
	require.Contains(t, c.Detail, "http_500")
	require.True(t, checks(res)["sending resumes without an operator"].Passed)
}

// Chat dies while the orchestrator is still killing it: the sends failing
// then count as well.
func TestChatKillChecksSendsFailingWhileTheKillRuns(t *testing.T) {
	_, res := runChatKill(t, &killStand{away: time.Second, killTakes: 1500 * time.Millisecond, healthyAfter: 500 * time.Millisecond,
		whileAway: http.StatusInternalServerError})
	require.False(t, checks(res)["sends around the kill are stored or refused as unavailable within the request budget"].Passed)
	require.Positive(t, res.Counts["sent_since_kill_failed_http_500"])
	require.True(t, checks(res)["sending resumes without an operator"].Passed)
}

func TestChatKillFailsWhenSendingDoesNotResume(t *testing.T) {
	_, res := runChatKill(t, &killStand{healthyAfter: 500 * time.Millisecond, whileAway: http.StatusServiceUnavailable, neverBack: true})
	require.False(t, checks(res)["sending resumes without an operator"].Passed)
}
