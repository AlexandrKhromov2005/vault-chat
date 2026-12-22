package drill

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chatload"
)

// Budgets of docs/failure-drills.md.
const (
	// recoverBudget bounds reconnecting and storing the outbox after a
	// service is back.
	recoverBudget = 60 * time.Second
	// refuseBudget bounds refusing a send while a backend is down. Internal
	// RPC gives up on a connection after 2 s (rpctls), so the client learns of
	// the outage well within its own request timeout.
	refuseBudget = 3 * time.Second
	// closeBudget bounds how long a WebSocket may stay open after the
	// Gateway, Auth or Redis went away.
	closeBudget = 25 * time.Second
	// healthyBudget bounds the Gateway reporting a stopped or started
	// backend in /ready.
	healthyBudget = 60 * time.Second
	// killSends is how many messages are stored before Chat is killed.
	killSends = 5
	// sendInterval paces the sends around the kill within the production
	// rate limit of 120 requests a minute per address.
	sendInterval = 500 * time.Millisecond
)

// Services whose restarts are watched; the drill touches no others.
var services = []string{"auth", "chat", "chat-postgres", "gateway", "media", "nats", "redis"}

// Config describes one drill run.
type Config struct {
	// GatewayURL is the Gateway's base URL, such as https://gateway:8080.
	GatewayURL string
	// TLS verifies the Gateway; nil uses the system roots.
	TLS *tls.Config
	// StubURL is the control API of the FCM stub, such as
	// http://fcm-stub:8081; AuthMetricsURL and ChatMetricsURL are the
	// services' Prometheus endpoints.
	StubURL, AuthMetricsURL, ChatMetricsURL string
	Invitations                             []chatload.Invitation
	Control                                 Control
	Logger                                  *slog.Logger
	// Only runs the named scenarios, in their usual order; all when empty.
	Only []string
}

// Report is the machine-readable result of a run.
type Report struct {
	Started   time.Time       `json:"started"`
	Seconds   float64         `json:"seconds"`
	Stand     json.RawMessage `json:"stand,omitempty"`
	Scenarios []*Result       `json:"scenarios"`
	Passed    bool            `json:"passed"`
}

// Result is one scenario: the fault, what was checked and how long recovery
// took.
type Result struct {
	Name      string             `json:"name"`
	Fault     string             `json:"fault"`
	Checks    []Check            `json:"checks"`
	Timings   map[string]float64 `json:"timings_ms"`
	Counts    map[string]int     `json:"counts,omitempty"`
	Integrity *Integrity         `json:"integrity,omitempty"`
	Error     string             `json:"error,omitempty"`
	Passed    bool               `json:"passed"`
}

// Check is one expectation of the scenario.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

func (r *Result) check(name string, passed bool, format string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, Passed: passed, Detail: fmt.Sprintf(format, args...)})
}

func (r *Result) timing(name string, d time.Duration) {
	r.Timings[name] = float64(d.Microseconds()) / 1000
}

func (r *Result) count(name string, n int) {
	if r.Counts == nil {
		r.Counts = map[string]int{}
	}
	r.Counts[name] = n
}

type scenario struct {
	name, fault string
	// service is started again if the scenario fails half-way.
	service string
	// restarts are the restarts the fault is expected to cause.
	restarts map[string]int
	run      func(*Runner, context.Context, *Result) error
}

var scenarios = []scenario{
	{name: "chat-stop", fault: "docker compose stop chat, then start", service: "chat", run: (*Runner).chatStop},
	{name: "chat-kill", fault: "SIGKILL to Chat while messages are sent; Docker restarts it", service: "chat",
		restarts: map[string]int{"chat": 1}, run: (*Runner).chatKill},
	{name: "chat-postgres-stop", fault: "docker compose stop chat-postgres, then start", service: "chat-postgres",
		run: (*Runner).chatDatabaseStop},
	{name: "gateway-stop", fault: "docker compose stop gateway, then start", service: "gateway", run: (*Runner).gatewayStop},
	{name: "auth-stop", fault: "docker compose stop auth, then start", service: "auth", run: (*Runner).authStop},
	{name: "redis-stop", fault: "docker compose stop redis, then start", service: "redis", run: (*Runner).redisStop},
	{name: "media-stop", fault: "docker compose stop media, then start", service: "media", run: (*Runner).mediaStop},
	{name: "push-delivery", fault: "none: a message wakes the recipient's device", service: "auth", run: (*Runner).pushDelivery},
	{name: "fcm-outage", fault: "FCM answers 503 UNAVAILABLE, then accepts", service: "auth", run: (*Runner).fcmOutage},
	{name: "push-auth-restart", fault: "docker compose stop auth with a signal waiting for a retry, then start",
		service: "auth", run: (*Runner).pushAuthRestart},
	{name: "push-auth-crash", fault: "SIGKILL to Auth after FCM took a push and before Auth got the answer",
		service: "auth", restarts: map[string]int{"auth": 1}, run: (*Runner).pushAuthCrash},
	{name: "nats-stop", fault: "docker compose stop nats, then start", service: "nats", run: (*Runner).natsStop},
}

// Names lists the scenarios in the order they run.
func Names() []string {
	names := make([]string, len(scenarios))
	for i, s := range scenarios {
		names[i] = s.name
	}
	return names
}

// Runner drives two clients, alice and bob, in one direct room. Alice sends,
// bob receives; both keep a WebSocket.
type Runner struct {
	cfg        Config
	http       *http.Client
	alice, bob *client
	room       string

	mu sync.Mutex
	// sent are the client message ids alice must end up storing; pending
	// are those without a stored answer yet, which her outbox retries.
	sent, pending []string
	restarts      map[string]int
	// resumeBudget bounds sending resuming after a killed Chat is healthy;
	// tests shorten it.
	resumeBudget time.Duration
}

// NewRunner checks the configuration.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.GatewayURL == "" || cfg.StubURL == "" || cfg.AuthMetricsURL == "" || cfg.ChatMetricsURL == "" ||
		cfg.Control == nil || cfg.Logger == nil {
		return nil, errors.New("drill: gateway, FCM stub and metrics URLs, control and logger are required")
	}
	if len(cfg.Invitations) < 2 {
		return nil, errors.New("drill: two invitations are required")
	}
	for _, name := range cfg.Only {
		if !slices.Contains(Names(), name) {
			return nil, fmt.Errorf("drill: unknown scenario %q", name)
		}
	}
	// One connection per request: a connection kept alive to a Gateway
	// that is stopping would turn its shutdown into the clients' errors.
	transport := &http.Transport{TLSClientConfig: cfg.TLS.Clone(), DisableKeepAlives: true}
	return &Runner{cfg: cfg, http: &http.Client{Transport: transport, Timeout: requestTimeout}, resumeBudget: recoverBudget}, nil
}

// Run sets up the users and runs the scenarios. A failed expectation fails
// the report; an error means the run could not be completed.
func (r *Runner) Run(ctx context.Context) (report Report, err error) {
	report.Started = time.Now().UTC()
	defer func() { report.Seconds = time.Since(report.Started).Seconds() }()
	if err = r.setup(ctx); err != nil {
		return report, err
	}
	defer r.alice.disconnect()
	defer r.bob.disconnect()
	report.Passed = true
	for _, s := range scenarios {
		if len(r.cfg.Only) > 0 && !slices.Contains(r.cfg.Only, s.name) {
			continue
		}
		res := r.scenario(ctx, s)
		report.Scenarios = append(report.Scenarios, res)
		report.Passed = report.Passed && res.Passed
		r.cfg.Logger.Info("scenario finished", "name", s.name, "passed", res.Passed, "error", res.Error)
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
	}
	return report, nil
}

func (r *Runner) scenario(ctx context.Context, s scenario) *Result {
	res := &Result{Name: s.name, Fault: s.fault, Timings: map[string]float64{}}
	r.cfg.Logger.Info("scenario started", "name", s.name)
	started := time.Now()
	if err := s.run(r, ctx, res); err != nil {
		res.Error = err.Error()
		// Leave the stand whole for the next scenario.
		if _, startErr := r.cfg.Control.Fault(Start, s.service); startErr != nil {
			res.Error += "; start again: " + startErr.Error()
		}
	}
	if res.Error == "" {
		r.converge(ctx, res)
	}
	r.checkRestarts(res, s.restarts)
	res.timing("total", time.Since(started))
	res.Passed = res.Error == ""
	for _, c := range res.Checks {
		res.Passed = res.Passed && c.Passed
	}
	return res
}

func (r *Runner) newClient(name string, invitation chatload.Invitation) *client {
	secret := make([]byte, 12)
	_, _ = rand.Read(secret)
	device := make([]byte, 16)
	_, _ = rand.Read(device)
	transport := &http.Transport{TLSClientConfig: r.cfg.TLS.Clone(), ForceAttemptHTTP2: false,
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	return &client{
		name: name, email: invitation.Email, password: "Drill1-" + hex.EncodeToString(secret),
		device: "drill-" + name + ":" + hex.EncodeToString(device),
		api:    chatload.NewAPI(r.cfg.GatewayURL, r.http),
		wsURL:  "ws" + strings.TrimPrefix(r.cfg.GatewayURL, "http") + "/api/v1/ws", wsClient: &http.Client{Transport: transport},
		seen: map[string]chatload.Message{},
	}
}

func (r *Runner) setup(ctx context.Context) error {
	readyCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := chatload.NewAPI(r.cfg.GatewayURL, r.http).Ready(readyCtx); err != nil {
		return err
	}
	r.alice, r.bob = r.newClient("alice", r.cfg.Invitations[0]), r.newClient("bob", r.cfg.Invitations[1])
	suffix := make([]byte, 3)
	_, _ = rand.Read(suffix)
	for i, c := range []*client{r.alice, r.bob} {
		username := fmt.Sprintf("drill%s%d", hex.EncodeToString(suffix), i)
		id, err := withRetry(ctx, func(ctx context.Context) (string, error) {
			return c.api.Register(ctx, c.email, username, c.password, r.cfg.Invitations[i].Token)
		})
		if err != nil {
			return fmt.Errorf("register %s: %w", c.name, err)
		}
		c.id = id
		if _, err := withRetry(ctx, func(ctx context.Context) (struct{}, error) { return struct{}{}, c.login(ctx) }); err != nil {
			return fmt.Errorf("login %s: %w", c.name, err)
		}
	}
	room, err := withRetry(ctx, func(ctx context.Context) (string, error) {
		return r.alice.api.Direct(ctx, r.alice.token(), r.bob.id)
	})
	if err != nil {
		return fmt.Errorf("open the direct room: %w", err)
	}
	r.room = room
	for _, c := range []*client{r.alice, r.bob} {
		if _, err := c.reconnect(ctx, recoverBudget); err != nil {
			return fmt.Errorf("connect %s: %w", c.name, err)
		}
	}
	r.restarts = map[string]int{}
	for _, service := range services {
		out, err := r.cfg.Control.Fault(Inspect, service)
		if err != nil {
			return err
		}
		r.restarts[service] = out.Restarts
	}
	return nil
}

// withRetry repeats a setup request refused by a rate limit or an Auth busy
// hashing passwords.
func withRetry[T any](ctx context.Context, call func(context.Context) (T, error)) (T, error) {
	for attempt := 0; ; attempt++ {
		reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		value, err := call(reqCtx)
		cancel()
		var failure *chatload.RequestError
		if err == nil || attempt >= 30 || !errors.As(err, &failure) ||
			(failure.Status != http.StatusTooManyRequests && failure.Status != http.StatusServiceUnavailable) {
			return value, err
		}
		select {
		case <-ctx.Done():
			return value, ctx.Err()
		case <-time.After(max(failure.RetryAfter, time.Second)):
		}
	}
}

// sendOnce sends a new message from alice once. A failed message goes to her
// outbox, which converge retries with the same client message id.
func (r *Runner) sendOnce(ctx context.Context) (chatload.Message, error) {
	id := newClientID()
	r.mu.Lock()
	r.sent = append(r.sent, id)
	r.mu.Unlock()
	m, err := r.alice.send(ctx, r.room, id)
	if err != nil {
		r.mu.Lock()
		r.pending = append(r.pending, id)
		r.mu.Unlock()
	}
	return m, err
}

// converge is what every client does once the stand is whole again:
// reconnect, store the outbox, catch up. Then the room must be consistent.
func (r *Runner) converge(ctx context.Context, res *Result) {
	started := time.Now()
	for _, c := range []*client{r.alice, r.bob} {
		if c.open() {
			continue
		}
		attempts, err := c.reconnect(ctx, recoverBudget)
		res.check(c.name+" reconnects", err == nil, "%d attempts; %v", attempts, err)
	}
	res.timing("reconnect", time.Since(started))
	r.mu.Lock()
	pending := r.pending
	r.pending = nil
	r.mu.Unlock()
	stored := 0
	for _, id := range pending {
		attempts, err := r.alice.sendRetrying(ctx, r.room, id, recoverBudget)
		if err != nil {
			res.check("outbox message stored", false, "%s after %d attempts: %v", id, attempts, err)
			continue
		}
		stored++
	}
	res.count("outbox_retried", len(pending))
	res.count("outbox_stored", stored)
	res.timing("outbox", time.Since(started))
	recovered, err := r.bob.catchUp(ctx, r.room)
	res.count("recovered_by_catch_up", recovered)
	res.timing("converged", time.Since(started))
	if err != nil {
		res.check("bob catches up", false, "%v", err)
		return
	}
	history, err := r.alice.history(ctx, r.room)
	if err != nil {
		res.check("history readable", false, "%v", err)
		return
	}
	r.mu.Lock()
	sent := slices.Clone(r.sent)
	r.mu.Unlock()
	integrity := Reconcile(history, sent, r.bob.seenIDs())
	res.Integrity = &integrity
	problems := integrity.Problems()
	res.check("every sent message stored once, gapless, seen by bob", len(problems) == 0, "%s", strings.Join(problems, "; "))
}

// checkRestarts compares every watched service's restart count with the
// baseline plus what the fault was expected to cause.
func (r *Runner) checkRestarts(res *Result, expected map[string]int) {
	for _, service := range services {
		out, err := r.cfg.Control.Fault(Inspect, service)
		if err != nil {
			res.check(service+" inspected", false, "%v", err)
			continue
		}
		want := r.restarts[service] + expected[service]
		res.check(service+" restarts as expected", out.Restarts == want && !out.OOMKilled,
			"restarts %d, expected %d, OOM killed %t", out.Restarts, want, out.OOMKilled)
		r.restarts[service] = out.Restarts
	}
}

// unavailable reports whether err is the Gateway's answer for a backend it
// cannot reach: 503, or 504 when the deadline passed first.
func unavailable(err error) bool {
	var request *chatload.RequestError
	return errors.As(err, &request) && (request.Status == http.StatusServiceUnavailable || request.Status == http.StatusGatewayTimeout)
}

// expectUnavailable sends one message while a backend is down.
func (r *Runner) expectUnavailable(ctx context.Context, res *Result) {
	started := time.Now()
	_, err := r.sendOnce(ctx)
	took := time.Since(started)
	res.timing("send_while_down", took)
	res.check("a send is refused as unavailable within 3 s", unavailable(err) && took < refuseBudget,
		"%v after %s", err, took.Round(time.Millisecond))
}

// awaitStored retries alice's outbox until one message is stored and
// returns how long that took.
func (r *Runner) awaitStored(ctx context.Context, res *Result, name string, since time.Time) {
	r.mu.Lock()
	pending := slices.Clone(r.pending)
	r.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	_, err := r.alice.sendRetrying(ctx, r.room, pending[0], recoverBudget)
	res.timing(name, time.Since(since))
	res.check("the outbox is stored again within the budget", err == nil, "%v", err)
	if err == nil {
		r.mu.Lock()
		r.pending = slices.DeleteFunc(r.pending, func(id string) bool { return id == pending[0] })
		r.mu.Unlock()
	}
}

// Chat is not on the WebSocket path: while it is down REST answers 503 and
// the WebSockets stay up.
func (r *Runner) chatStop(ctx context.Context, res *Result) error {
	if _, err := r.cfg.Control.Fault(Stop, "chat"); err != nil {
		return err
	}
	r.expectUnavailable(ctx, res)
	time.Sleep(2 * time.Second)
	res.check("WebSockets stay open", r.alice.open() && r.bob.open(), "alice %t, bob %t", r.alice.open(), r.bob.open())
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Start, "chat"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	r.awaitStored(ctx, res, "start_to_stored", started)
	return nil
}

// A killed Chat loses its in-memory event queue and the answers in flight;
// Docker restarts it, the outbox stores each message once and catch-up
// brings the lost events. What a send meets while Chat is away depends on
// timing: the Gateway refuses it as unavailable once it gives up reaching
// Chat, or the call waits and is stored once Chat is back. Either is
// correct, so the report counts them instead of requiring a failure (#240).
func (r *Runner) chatKill(ctx context.Context, res *Result) error {
	var (
		mu    sync.Mutex
		sends []sendRecord
		// requestedAt is when the kill was asked for and killedAt when it
		// returned, in Unix nanoseconds; 0 before. Chat dies in between,
		// while the orchestrator starts the container that kills it.
		requestedAt, killedAt atomic.Int64
		stored                atomic.Int32
	)
	// resumed receives when the first send started after the kill was
	// stored: the restarted Chat stored it, as the killed one ran no more.
	resumed := make(chan time.Time, 1)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(sendInterval):
			}
			afterKill := killedAt.Load() != 0
			started := time.Now()
			_, err := r.sendOnce(ctx)
			mu.Lock()
			sends = append(sends, sendRecord{started: started, ended: time.Now(), err: err})
			mu.Unlock()
			if err != nil {
				continue
			}
			stored.Add(1)
			if afterKill {
				select {
				case resumed <- time.Now():
				default:
				}
			}
		}
	}()
	defer func() {
		close(stop)
		<-done
		mu.Lock()
		defer mu.Unlock()
		a := assessKill(sends, time.Unix(0, requestedAt.Load()))
		res.count("sent_stored", a.stored)
		res.count("sent_failed", a.failed)
		if requestedAt.Load() == 0 {
			return
		}
		res.count("sent_since_kill", a.sinceKill)
		for kind, n := range a.failedSinceKill {
			res.count("sent_since_kill_failed_"+kind, n)
		}
		res.timing("longest_send_since_kill", a.longest)
		res.check("sends around the kill are stored or refused as unavailable within the request budget",
			len(a.unexpected) == 0, "%s", strings.Join(a.unexpected, "; "))
	}()
	deadline := time.Now().Add(30 * time.Second)
	for stored.Load() < killSends {
		if time.Now().After(deadline) {
			return fmt.Errorf("only %d messages stored before the kill", stored.Load())
		}
		time.Sleep(50 * time.Millisecond)
	}
	started := time.Now()
	requestedAt.Store(started.UnixNano())
	if _, err := r.cfg.Control.Fault(Kill, "chat"); err != nil {
		return err
	}
	killedAt.Store(time.Now().UnixNano())
	if _, err := r.cfg.Control.Fault(AwaitHealthy, "chat"); err != nil {
		return err
	}
	res.timing("kill_to_healthy", time.Since(started))
	select {
	case at := <-resumed:
		res.timing("kill_to_stored", at.Sub(started))
		res.check("sending resumes without an operator", true, "")
	case <-time.After(r.resumeBudget):
		res.check("sending resumes without an operator", false,
			"no message sent after the kill stored within %s of Chat being healthy", r.resumeBudget)
	}
	return nil
}

// sendRecord is one send of chat-kill.
type sendRecord struct {
	started, ended time.Time
	err            error
}

type killAssessment struct {
	stored, failed int
	// sinceKill are the sends still in flight when the kill was asked for
	// or started later; failedSinceKill counts their failures by kind.
	sinceKill       int
	failedSinceKill map[string]int
	longest         time.Duration
	// unexpected describes sends since the kill that failed otherwise than
	// as unavailable within the request budget.
	unexpected []string
}

func assessKill(sends []sendRecord, requested time.Time) killAssessment {
	a := killAssessment{failedSinceKill: map[string]int{}}
	for _, s := range sends {
		if s.err == nil {
			a.stored++
		} else {
			a.failed++
		}
		if s.ended.Before(requested) {
			continue
		}
		took := s.ended.Sub(s.started)
		a.sinceKill++
		a.longest = max(a.longest, took)
		if s.err == nil {
			continue
		}
		kind := "other"
		var failure *chatload.RequestError
		if errors.As(s.err, &failure) {
			kind = failure.Kind
		}
		a.failedSinceKill[kind]++
		if !unavailable(s.err) || took >= requestTimeout {
			a.unexpected = append(a.unexpected, fmt.Sprintf("%v after %s", s.err, took.Round(time.Millisecond)))
		}
	}
	return a
}

// Chat survives its database going away: REST answers 503 and works again
// once PostgreSQL is back, without a restart of Chat.
func (r *Runner) chatDatabaseStop(ctx context.Context, res *Result) error {
	if _, err := r.cfg.Control.Fault(Stop, "chat-postgres"); err != nil {
		return err
	}
	r.expectUnavailable(ctx, res)
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Start, "chat-postgres"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	r.awaitStored(ctx, res, "start_to_stored", started)
	return nil
}

// A stopping Gateway closes every WebSocket with 1001; clients reconnect
// once it is back and catch up.
func (r *Runner) gatewayStop(ctx context.Context, res *Result) error {
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Stop, "gateway"); err != nil {
		return err
	}
	res.timing("stop", time.Since(started))
	r.expectClosed(res, started, 1001)
	if _, err := r.sendOnce(ctx); err == nil {
		res.check("a send fails while the Gateway is down", false, "stored")
	}
	started = time.Now()
	if _, err := r.cfg.Control.Fault(Start, "gateway"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	return nil
}

// expectClosed checks that both WebSockets were closed with code within
// closeBudget of since.
func (r *Runner) expectClosed(res *Result, since time.Time, code int) {
	var latest time.Duration
	for _, c := range []*client{r.alice, r.bob} {
		got, at, err := c.waitClosed(closeBudget - time.Since(since))
		res.check(fmt.Sprintf("%s's WebSocket is closed with %d", c.name, code), err == nil && got == code, "code %d; %v", got, err)
		if err == nil {
			latest = max(latest, at.Sub(since))
		}
	}
	res.timing("fault_to_closed", latest)
}

// Without Auth no token can be checked: WebSockets close with 1013 within
// the session check interval, REST and sign-in answer 503.
func (r *Runner) authStop(ctx context.Context, res *Result) error {
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Stop, "auth"); err != nil {
		return err
	}
	r.expectClosed(res, started, 1013)
	r.expectUnavailable(ctx, res)
	loginStarted := time.Now()
	err := r.alice.login(ctx)
	res.check("sign-in is refused as unavailable", unavailable(err), "%v after %s", err, time.Since(loginStarted).Round(time.Millisecond))
	started = time.Now()
	if _, err := r.cfg.Control.Fault(Start, "auth"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	r.awaitStored(ctx, res, "start_to_stored", started)
	return nil
}

// Without Redis, Chat keeps storing messages but live delivery stops; new
// WebSockets and sign-in are refused. When Redis is back the Gateway closes
// the subscribed WebSockets with 1013 and catch-up brings what was missed.
func (r *Runner) redisStop(ctx context.Context, res *Result) error {
	if _, err := r.cfg.Control.Fault(Stop, "redis"); err != nil {
		return err
	}
	m, err := r.sendOnce(ctx)
	res.check("Chat stores a message without Redis", err == nil, "%v", err)
	time.Sleep(3 * time.Second)
	if err == nil {
		res.check("live delivery stops without Redis", !r.bob.seenIDs()[m.ID], "")
	}
	r.alice.disconnect()
	err = r.alice.connect(ctx)
	var closed *closeError
	res.check("a new WebSocket is refused with 1013", errors.As(err, &closed) && closed.code == 1013, "%v", err)
	if err == nil {
		r.alice.disconnect()
	}
	loginStarted := time.Now()
	err = r.alice.login(ctx)
	res.check("sign-in is refused as unavailable", unavailable(err), "%v after %s", err, time.Since(loginStarted).Round(time.Millisecond))
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Start, "redis"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	code, at, err := r.bob.waitClosed(closeBudget)
	res.check("bob's WebSocket is closed with 1013 once Redis is back", err == nil && code == 1013, "code %d; %v", code, err)
	if err == nil {
		res.timing("start_to_closed", max(0, at.Sub(started)))
	}
	return nil
}

// Media is needed for attachments only: /ready reports it, text messages
// keep working.
func (r *Runner) mediaStop(ctx context.Context, res *Result) error {
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Stop, "media"); err != nil {
		return err
	}
	took, err := r.awaitReady(ctx, http.StatusServiceUnavailable, started)
	res.check("/ready reports the stopped backend", err == nil, "%v", err)
	res.timing("stop_to_not_ready", took)
	_, err = r.sendOnce(ctx)
	res.check("text messages are stored without Media", err == nil, "%v", err)
	started = time.Now()
	if _, err := r.cfg.Control.Fault(Start, "media"); err != nil {
		return err
	}
	took, err = r.awaitReady(ctx, http.StatusOK, started)
	res.check("/ready recovers", err == nil, "%v", err)
	res.timing("start_to_ready", took)
	return nil
}

// awaitReady polls the Gateway's /ready until it answers status.
func (r *Runner) awaitReady(ctx context.Context, status int, since time.Time) (time.Duration, error) {
	last := 0
	for time.Since(since) < healthyBudget {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.GatewayURL+"/ready", nil)
		if err != nil {
			return 0, err
		}
		response, err := r.http.Do(request)
		if err == nil {
			last = response.StatusCode
			_ = response.Body.Close()
			if last == status {
				return time.Since(since), nil
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return 0, fmt.Errorf("/ready answered %d, not %d, for %s", last, status, healthyBudget)
}
