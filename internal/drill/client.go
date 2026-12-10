package drill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chatload"
)

const (
	// requestTimeout bounds one REST request; a stopped backend must be
	// reported within it, not hang the client.
	requestTimeout = 10 * time.Second
	// readyTimeout bounds a WebSocket handshake up to `ready`.
	readyTimeout = 10 * time.Second
	backoffBase  = 500 * time.Millisecond
	backoffMax   = 5 * time.Second
)

// client is one synthetic user as a web or Android client behaves: one
// WebSocket, an outbox that retries a message with the same client message
// id, and catch-up after every reconnect.
type client struct {
	name, email, password string
	id                    string
	// device is the FCM token of the user's synthetic phone.
	device   string
	api      *chatload.API
	wsURL    string
	wsClient *http.Client

	mu     sync.Mutex
	access string
	seen   map[string]chatload.Message
	socket *socket
}

// socket is one authenticated WebSocket and how it ended.
type socket struct {
	conn   *websocket.Conn
	closed chan struct{}
	// code and at are set before closed is closed: the close code, or -1
	// for a connection lost without a close frame.
	code int
	at   time.Time
}

func (c *client) token() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.access
}

// login signs in and keeps the access token.
func (c *client) login(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	tokens, err := c.api.Login(ctx, c.email, c.password)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.access = tokens.AccessToken
	c.mu.Unlock()
	return nil
}

// connect opens a WebSocket, authenticates and waits for `ready`. A close
// before `ready` is returned as a *closeError.
func (c *client) connect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	conn, response, err := websocket.Dial(ctx, c.wsURL, &websocket.DialOptions{HTTPClient: c.wsClient})
	if err != nil {
		if response != nil {
			return &chatload.RequestError{Kind: "http_" + strconv.Itoa(response.StatusCode), Status: response.StatusCode,
				RetryAfter: retryAfter(response.Header.Get("Retry-After"))}
		}
		return fmt.Errorf("dial: %w", err)
	}
	conn.SetReadLimit(64 << 10)
	auth, _ := json.Marshal(map[string]string{"type": "auth", "token": c.token()})
	if err := conn.Write(ctx, websocket.MessageText, auth); err != nil {
		_ = conn.CloseNow()
		return fmt.Errorf("authenticate: %w", err)
	}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			_ = conn.CloseNow()
			return &closeError{code: int(websocket.CloseStatus(err)), err: err}
		}
		var f frame
		if json.Unmarshal(data, &f) == nil && f.Type == "ready" {
			break
		}
	}
	s := &socket{conn: conn, closed: make(chan struct{})}
	c.mu.Lock()
	c.socket = s
	c.mu.Unlock()
	go c.read(s)
	return nil
}

type frame struct {
	Type    string            `json:"type"`
	Message *chatload.Message `json:"message"`
}

// closeError is a WebSocket closed by the server before `ready`.
type closeError struct {
	code int
	err  error
}

func (e *closeError) Error() string {
	return fmt.Sprintf("closed with %d before ready: %v", e.code, e.err)
}

func retryAfter(header string) time.Duration {
	if seconds, err := strconv.Atoi(header); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return 0
}

func (c *client) read(s *socket) {
	for {
		_, data, err := s.conn.Read(context.Background())
		if err != nil {
			s.code, s.at = int(websocket.CloseStatus(err)), time.Now()
			close(s.closed)
			return
		}
		var f frame
		if json.Unmarshal(data, &f) == nil && f.Type == "message.created" && f.Message != nil {
			c.mu.Lock()
			c.seen[f.Message.ID] = *f.Message
			c.mu.Unlock()
		}
	}
}

func (c *client) current() *socket {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.socket
}

// open reports whether the current WebSocket is still up.
func (c *client) open() bool {
	s := c.current()
	if s == nil {
		return false
	}
	select {
	case <-s.closed:
		return false
	default:
		return true
	}
}

// waitClosed waits up to within for the server to close the WebSocket and
// returns the close code and when it happened.
func (c *client) waitClosed(within time.Duration) (int, time.Time, error) {
	s := c.current()
	if s == nil {
		return 0, time.Time{}, errors.New("no WebSocket")
	}
	select {
	case <-s.closed:
		return s.code, s.at, nil
	case <-time.After(within):
		return 0, time.Time{}, fmt.Errorf("still open after %s", within)
	}
}

// disconnect closes the WebSocket as a leaving client does.
func (c *client) disconnect() {
	s := c.current()
	if s == nil {
		return
	}
	_ = s.conn.Close(websocket.StatusNormalClosure, "")
	<-s.closed
}

// reconnect connects with exponential backoff, honouring Retry-After, until
// `ready` or until budget is spent. After 4001 it signs in again, as a client
// whose refresh token is gone would.
func (c *client) reconnect(ctx context.Context, budget time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	delay := backoffBase
	for attempt := 1; ; attempt++ {
		err := c.connect(ctx)
		if err == nil {
			return attempt, nil
		}
		var closed *closeError
		if errors.As(err, &closed) && closed.code == 4001 {
			_ = c.login(ctx)
		}
		wait := delay
		var request *chatload.RequestError
		if errors.As(err, &request) && request.RetryAfter > wait {
			wait = request.RetryAfter
		}
		select {
		case <-ctx.Done():
			return attempt, fmt.Errorf("not reconnected within %s: %w", budget, err)
		case <-time.After(wait):
		}
		delay = min(2*delay, backoffMax)
	}
}

// send posts one message once.
func (c *client) send(ctx context.Context, room, clientID string) (chatload.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	return c.api.Send(ctx, c.token(), room, clientID, "drill "+clientID)
}

// sendRetrying retries a message with the same client message id until it
// is stored or budget is spent. Only answers that a retry can change are
// retried.
func (c *client) sendRetrying(ctx context.Context, room, clientID string, budget time.Duration) (int, error) {
	deadline := time.Now().Add(budget)
	delay := backoffBase
	for attempt := 1; ; attempt++ {
		_, err := c.send(ctx, room, clientID)
		if err == nil {
			return attempt, nil
		}
		var request *chatload.RequestError
		if errors.As(err, &request) && request.Status == http.StatusUnauthorized {
			_ = c.login(ctx)
		} else if !retryable(err) {
			return attempt, err
		}
		wait := delay
		if errors.As(err, &request) && request.RetryAfter > wait {
			wait = request.RetryAfter
		}
		if time.Now().Add(wait).After(deadline) {
			return attempt, fmt.Errorf("not stored within %s: %w", budget, err)
		}
		select {
		case <-ctx.Done():
			return attempt, ctx.Err()
		case <-time.After(wait):
		}
		delay = min(2*delay, backoffMax)
	}
}

// retryable reports whether a failed request may succeed when repeated:
// no answer, 429, or a 5xx from an unavailable backend.
func retryable(err error) bool {
	var request *chatload.RequestError
	if !errors.As(err, &request) {
		return true
	}
	switch {
	case request.Status == 0, request.Status == http.StatusTooManyRequests, request.Status >= 500:
		return true
	}
	return false
}

// known is the highest sequence up to which the client has every message of
// the room.
func (c *client) known(room string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	have := map[int64]bool{}
	for _, m := range c.seen {
		if m.RoomID == room {
			have[m.Sequence] = true
		}
	}
	var n int64
	for have[n+1] {
		n++
	}
	return n
}

// catchUp reads the room after the known sequence, as docs/chat/realtime.md
// prescribes after `ready`, and returns how many messages it recovered.
func (c *client) catchUp(ctx context.Context, room string) (int, error) {
	page, err := c.pages(ctx, room, c.known(room))
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	recovered := 0
	for _, m := range page {
		if _, ok := c.seen[m.ID]; !ok {
			recovered++
			c.seen[m.ID] = m
		}
	}
	return recovered, nil
}

// history reads the whole room, oldest first.
func (c *client) history(ctx context.Context, room string) ([]chatload.Message, error) {
	return c.pages(ctx, room, 0)
}

func (c *client) pages(ctx context.Context, room string, after int64) ([]chatload.Message, error) {
	var all []chatload.Message
	for {
		reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		page, next, err := c.api.History(reqCtx, c.token(), room, after, 100)
		cancel()
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if next == "" || len(page) == 0 {
			return all, nil
		}
		after = page[len(page)-1].Sequence
	}
}

func (c *client) seenIDs() map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make(map[string]bool, len(c.seen))
	for id := range c.seen {
		ids[id] = true
	}
	return ids
}

func newClientID() string { return uuid.NewString() }
