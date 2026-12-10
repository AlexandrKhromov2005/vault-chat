package drill

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/drill/fcmstub"
)

// Budgets of the push scenarios (docs/failure-drills.md).
const (
	// pushBudget bounds a wake-up of a healthy stand: the first signal of a
	// room is sent at once.
	pushBudget = 15 * time.Second
	// redeliveryBudget bounds a redelivery: 30 s of AckWait or of the second
	// retry delay, and the time to fetch and send.
	redeliveryBudget = 90 * time.Second
	// pushQuiet is how long the drill waits for pushes it does not expect:
	// longer than the 10 s collapsing window.
	pushQuiet = 12 * time.Second
	// streamRefresh is how often Auth refreshes its view of the stream
	// (cmd/auth/push.go): a reading of the stream gauges may be that old.
	streamRefresh = 15 * time.Second
	// drainBudget bounds the stream being seen empty for longer than a
	// refresh.
	drainBudget = 45 * time.Second
	// liveBudget bounds a message reaching the peer's WebSocket.
	liveBudget = 5 * time.Second
)

// pushRoom opens a channel of alice with bob for one scenario, so that its
// pushes are told apart from those of the other scenarios by room id, and
// binds both devices to the current logins.
func (r *Runner) pushRoom(ctx context.Context, name string) (string, error) {
	room, err := withRetry(ctx, func(ctx context.Context) (string, error) {
		return r.alice.api.Channel(ctx, r.alice.token(), "drill "+name)
	})
	if err != nil {
		return "", fmt.Errorf("create the room: %w", err)
	}
	if _, err := withRetry(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, r.alice.api.AddMember(ctx, r.alice.token(), room, r.bob.id)
	}); err != nil {
		return "", fmt.Errorf("add bob: %w", err)
	}
	for _, c := range []*client{r.alice, r.bob} {
		if _, err := withRetry(ctx, func(ctx context.Context) (struct{}, error) {
			return struct{}{}, c.api.RegisterPushToken(ctx, c.token(), c.device)
		}); err != nil {
			return "", fmt.Errorf("register %s's device: %w", c.name, err)
		}
	}
	return room, r.setMode(ctx, fcmstub.Accept)
}

func (r *Runner) stubState(ctx context.Context) (fcmstub.State, error) {
	var state fcmstub.State
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.StubURL+"/state", nil)
	if err != nil {
		return state, err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return state, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return state, fmt.Errorf("stub state answered %d", response.StatusCode)
	}
	return state, json.NewDecoder(response.Body).Decode(&state)
}

func (r *Runner) setMode(ctx context.Context, mode string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, r.cfg.StubURL+"/mode?mode="+mode, nil)
	if err != nil {
		return err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("stub mode %s answered %d", mode, response.StatusCode)
	}
	return nil
}

// pushes are the messages the stub recorded for device in room.
func pushes(state fcmstub.State, room, device string) []fcmstub.Record {
	var out []fcmstub.Record
	for _, record := range state.Records {
		if record.RoomID == room && record.Token == device {
			out = append(out, record)
		}
	}
	return out
}

// awaitPushes waits until bob's device has n messages with outcome in room
// and returns them.
func (r *Runner) awaitPushes(ctx context.Context, room, outcome string, n int, budget time.Duration) ([]fcmstub.Record, error) {
	deadline := time.Now().Add(budget)
	var found []fcmstub.Record
	for {
		state, err := r.stubState(ctx)
		if err == nil {
			found = slices.DeleteFunc(pushes(state, room, r.bob.device), func(record fcmstub.Record) bool { return record.Outcome != outcome })
			if len(found) >= n {
				return found, nil
			}
		}
		if time.Now().After(deadline) {
			return found, fmt.Errorf("%d of %d %s pushes within %s; last error %v", len(found), n, outcome, budget, err)
		}
		select {
		case <-ctx.Done():
			return found, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// settledPushes waits out pushQuiet and returns the outcomes of bob's
// pushes in room, in order. It checks that alice's device got nothing and
// that the stub saw nothing FCM would refuse.
func (r *Runner) settledPushes(ctx context.Context, res *Result, room string) []string {
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(pushQuiet):
	}
	state, err := r.stubState(ctx)
	if err != nil {
		res.check("the stub answers", false, "%v", err)
		return nil
	}
	var got []string
	for _, record := range pushes(state, room, r.bob.device) {
		got = append(got, record.Outcome)
	}
	res.count("pushes_to_bob", len(got))
	toAlice := pushes(state, room, r.alice.device)
	res.check("the sender's device gets no push", len(toAlice) == 0, "%d pushes", len(toAlice))
	res.check("every request is one FCM accepts, without content", len(state.Violations) == 0, "%s", strings.Join(state.Violations, "; "))
	return got
}

// expectPushes checks that bob's device got exactly outcomes, in order.
func (r *Runner) expectPushes(ctx context.Context, res *Result, room string, outcomes ...string) {
	got := r.settledPushes(ctx, res, room)
	res.check("bob's device gets exactly the expected pushes", slices.Equal(got, outcomes), "got %v, expected %v", got, outcomes)
}

// expectDrained checks that Auth acknowledged every signal: the stream has
// nothing pending or unacknowledged and Auth holds nothing in work. The
// stream gauges are refreshed in the background, so they must read zero for
// longer than a refresh: an older zero would pass a stream still in work.
func (r *Runner) expectDrained(ctx context.Context, res *Result) {
	started := time.Now()
	var last map[string]float64
	var err error
	var emptySince time.Time
	for time.Since(started) < drainBudget {
		last, err = r.metrics(ctx, r.cfg.AuthMetricsURL)
		switch {
		case err != nil || last["vault_push_stream_pending"] != 0 || last["vault_push_stream_ack_pending"] != 0 ||
			last["vault_push_signals_in_work"] != 0:
			emptySince = time.Time{}
		case emptySince.IsZero():
			emptySince = time.Now()
		case time.Since(emptySince) > streamRefresh:
			res.timing("drained", emptySince.Sub(started))
			res.check("every signal is acknowledged", true, "")
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	res.check("every signal is acknowledged", false, "pending %v, ack pending %v, in work %v; %v",
		last["vault_push_stream_pending"], last["vault_push_stream_ack_pending"], last["vault_push_signals_in_work"], err)
}

// metrics reads the unlabelled samples of a Prometheus text exposition.
func (r *Runner) metrics(ctx context.Context, url string) (map[string]float64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := r.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metrics answered %d", response.StatusCode)
	}
	return parseMetrics(bufio.NewScanner(response.Body))
}

func parseMetrics(lines *bufio.Scanner) (map[string]float64, error) {
	samples := map[string]float64{}
	for lines.Scan() {
		line := lines.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, " ")
		if !ok || strings.ContainsRune(name, '{') {
			continue
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return nil, fmt.Errorf("metric %s: %w", name, err)
		}
		samples[name] = parsed
	}
	return samples, lines.Err()
}

// sendIn stores one message of alice in room.
func (r *Runner) sendIn(ctx context.Context, res *Result, room string) (string, bool) {
	m, err := r.alice.send(ctx, room, newClientID())
	res.check("the message is stored", err == nil, "%v", err)
	return m.ID, err == nil
}

// A wake-up reaches only the recipient's device, once, with a room id and
// the signal's hour as TTL, and the signal is acknowledged.
func (r *Runner) pushDelivery(ctx context.Context, res *Result) error {
	room, err := r.pushRoom(ctx, "delivery")
	if err != nil {
		return err
	}
	started := time.Now()
	if _, ok := r.sendIn(ctx, res, room); !ok {
		return nil
	}
	found, err := r.awaitPushes(ctx, room, fcmstub.Accepted, 1, pushBudget)
	res.check("bob's device is woken", err == nil, "%v", err)
	if err == nil {
		res.timing("send_to_push", found[0].At.Sub(started))
		ttl := found[0].TTLSeconds
		res.check("the push lives for the rest of the signal's hour", ttl > 3500 && ttl <= 3600, "ttl %d s", ttl)
	}
	r.expectPushes(ctx, res, room, fcmstub.Accepted)
	r.expectDrained(ctx, res)
	return nil
}

// While FCM is unavailable the signal is retried with delays, and the push
// is sent once FCM is back. The 10 s collapsing window holds the first
// retry, due after 5 s, until the window ends; the second follows 30 s
// later.
func (r *Runner) fcmOutage(ctx context.Context, res *Result) error {
	room, err := r.pushRoom(ctx, "fcm outage")
	if err != nil {
		return err
	}
	before, err := r.metrics(ctx, r.cfg.AuthMetricsURL)
	if err != nil {
		return err
	}
	if err := r.setMode(ctx, fcmstub.Unavailable); err != nil {
		return err
	}
	defer func() { _ = r.setMode(context.WithoutCancel(ctx), fcmstub.Accept) }()
	id, ok := r.sendIn(ctx, res, room)
	if !ok {
		return nil
	}
	r.expectLive(res, id)
	refused, err := r.awaitPushes(ctx, room, fcmstub.Refused, 2, pushQuiet+pushBudget)
	if err != nil {
		res.check("Auth retries while FCM is unavailable", false, "%v", err)
		return nil
	}
	first := refused[1].At.Sub(refused[0].At)
	res.timing("first_retry", first)
	res.check("the first retry follows the collapsing window", first >= 4*time.Second && first <= 15*time.Second, "after %s", first)
	if err := r.setMode(ctx, fcmstub.Accept); err != nil {
		return err
	}
	accepted, err := r.awaitPushes(ctx, room, fcmstub.Accepted, 1, redeliveryBudget)
	res.check("the push is sent once FCM is back", err == nil, "%v", err)
	if err == nil {
		second := accepted[0].At.Sub(refused[1].At)
		res.timing("second_retry", second)
		res.check("the second retry follows its 30 s delay", second >= 25*time.Second && second <= 45*time.Second, "after %s", second)
	}
	r.expectPushes(ctx, res, room, fcmstub.Refused, fcmstub.Refused, fcmstub.Accepted)
	after, err := r.metrics(ctx, r.cfg.AuthMetricsURL)
	if err == nil {
		retried := after["vault_push_signals_retried_total"] - before["vault_push_signals_retried_total"]
		res.check("Auth counts the retries", retried >= 2, "%v retries", retried)
	}
	r.expectDrained(ctx, res)
	return nil
}

// expectLive checks that a message reaches bob's WebSocket.
func (r *Runner) expectLive(res *Result, id string) {
	deadline := time.Now().Add(liveBudget)
	for !r.bob.seenIDs()[id] && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	res.check("bob's WebSocket gets the message", r.bob.seenIDs()[id], "")
}

// A signal waiting for a retry stays in the stream while Auth is stopped,
// and the restarted Auth sends it.
func (r *Runner) pushAuthRestart(ctx context.Context, res *Result) error {
	room, err := r.pushRoom(ctx, "auth restart")
	if err != nil {
		return err
	}
	if err := r.setMode(ctx, fcmstub.Unavailable); err != nil {
		return err
	}
	defer func() { _ = r.setMode(context.WithoutCancel(ctx), fcmstub.Accept) }()
	if _, ok := r.sendIn(ctx, res, room); !ok {
		return nil
	}
	if _, err := r.awaitPushes(ctx, room, fcmstub.Refused, 1, pushBudget); err != nil {
		res.check("the first send fails", false, "%v", err)
		return nil
	}
	if _, err := r.cfg.Control.Fault(Stop, "auth"); err != nil {
		return err
	}
	if err := r.setMode(ctx, fcmstub.Accept); err != nil {
		return err
	}
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Start, "auth"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	accepted, err := r.awaitPushes(ctx, room, fcmstub.Accepted, 1, redeliveryBudget)
	res.check("the restarted Auth sends the stored signal", err == nil, "%v", err)
	if err == nil {
		res.timing("start_to_push", accepted[0].At.Sub(started))
	}
	// A retry may still be refused while Auth stops; after the start exactly
	// one push is accepted.
	got := r.settledPushes(ctx, res, room)
	refused := len(got) - 1
	res.check("refusals before the stop, then exactly one push", refused >= 1 &&
		!slices.ContainsFunc(got[:refused], func(o string) bool { return o != fcmstub.Refused }) && got[refused] == fcmstub.Accepted,
		"got %v", got)
	r.expectDrained(ctx, res)
	return nil
}

// FCM takes the message, but Auth crashes before it learns so and before it
// marks bob: the signal is redelivered after AckWait and bob's device gets
// exactly one repeat (ADR 0003, acceptance test 3).
func (r *Runner) pushAuthCrash(ctx context.Context, res *Result) error {
	room, err := r.pushRoom(ctx, "auth crash")
	if err != nil {
		return err
	}
	if err := r.setMode(ctx, fcmstub.LoseAnswer); err != nil {
		return err
	}
	defer func() { _ = r.setMode(context.WithoutCancel(ctx), fcmstub.Accept) }()
	if _, ok := r.sendIn(ctx, res, room); !ok {
		return nil
	}
	if _, err := r.awaitPushes(ctx, room, fcmstub.AnswerLost, 1, pushBudget); err != nil {
		res.check("FCM takes the first push", false, "%v", err)
		return nil
	}
	killed := time.Now()
	if _, err := r.cfg.Control.Fault(Kill, "auth"); err != nil {
		return err
	}
	if _, err := r.cfg.Control.Fault(AwaitHealthy, "auth"); err != nil {
		return err
	}
	res.timing("kill_to_healthy", time.Since(killed))
	accepted, err := r.awaitPushes(ctx, room, fcmstub.Accepted, 1, redeliveryBudget)
	res.check("the signal is redelivered after the crash", err == nil && accepted[0].At.After(killed), "%v", err)
	if err == nil {
		res.timing("kill_to_repeat", accepted[0].At.Sub(killed))
	}
	r.expectPushes(ctx, res, room, fcmstub.AnswerLost, fcmstub.Accepted)
	r.expectDrained(ctx, res)
	return nil
}

// Without NATS messages are stored and delivered live; Chat counts the
// signals it could not store and no push is sent. Once NATS is back, Chat
// and Auth reconnect and new messages wake bob's device again.
func (r *Runner) natsStop(ctx context.Context, res *Result) error {
	room, err := r.pushRoom(ctx, "nats stop")
	if err != nil {
		return err
	}
	before, err := r.metrics(ctx, r.cfg.ChatMetricsURL)
	if err != nil {
		return err
	}
	if _, err := r.cfg.Control.Fault(Stop, "nats"); err != nil {
		return err
	}
	id, ok := r.sendIn(ctx, res, room)
	if ok {
		r.expectLive(res, id)
	}
	after, err := r.metrics(ctx, r.cfg.ChatMetricsURL)
	if err == nil {
		lost := after["vault_push_signals_lost_total"] - before["vault_push_signals_lost_total"]
		res.check("Chat counts the lost signal", lost >= 1, "%v lost", lost)
	}
	started := time.Now()
	if _, err := r.cfg.Control.Fault(Start, "nats"); err != nil {
		return err
	}
	res.timing("start_healthy", time.Since(started))
	// Chat and Auth reconnect on their own; a message sent before both are
	// back loses its signal too, so alice keeps sending until one wakes bob.
	sent := 0
	for time.Since(started) < redeliveryBudget {
		if _, ok := r.sendIn(ctx, res, room); !ok {
			return nil
		}
		sent++
		if found, err := r.awaitPushes(ctx, room, fcmstub.Accepted, 1, 2*time.Second); err == nil {
			res.timing("start_to_push", found[0].At.Sub(started))
			break
		}
	}
	res.count("sent_after_start", sent)
	got := r.settledPushes(ctx, res, room)
	res.check("pushes resume once NATS is back, all accepted", len(got) >= 1 &&
		!slices.ContainsFunc(got, func(o string) bool { return o != fcmstub.Accepted }), "got %v", got)
	r.expectDrained(ctx, res)
	return nil
}
