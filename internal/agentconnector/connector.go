package agentconnector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/coder/websocket"
)

const (
	queueSize            = 8
	maxCatchUpBatch      = 500
	postAttempts         = 3
	pendingRetryInterval = 5 * time.Second
)

// Gateway is the authenticated Chat surface used by the realtime connector.
type Gateway interface {
	Poster
	ListRooms(ctx context.Context) ([]Room, error)
	LatestMessage(ctx context.Context, roomID string) (Message, bool, error)
	MessagesAfter(ctx context.Context, roomID, after string) ([]Message, string, error)
	AccessToken() string
	Refresh(ctx context.Context) error
}

// Stream is an authenticated WebSocket event stream.
type Stream interface {
	Read(ctx context.Context) (Event, error)
	Close(code websocket.StatusCode, reason string) error
}

// DialFunc opens and authenticates an event stream.
type DialFunc func(ctx context.Context, rawURL, accessToken string) (Stream, error)

// Connector reconciles room sequences and executes mentions on one worker.
type Connector struct {
	websocketURL  string
	agentID       string
	gateway       Gateway
	processor     *Processor
	dial          DialFunc
	logger        *slog.Logger
	queue         chan Message
	retryPending  chan struct{}
	positions     map[string]int64
	connectedOnce bool
	minBackoff    time.Duration
	maxBackoff    time.Duration
}

// NewConnector constructs a connector with bounded queues and reconnects.
func NewConnector(websocketURL, agentID string, gateway Gateway, processor *Processor, dial DialFunc) *Connector {
	if dial == nil {
		dial = func(ctx context.Context, rawURL, accessToken string) (Stream, error) {
			return connectWebSocket(ctx, rawURL, accessToken, agentID)
		}
	}
	return &Connector{
		websocketURL: websocketURL, agentID: agentID, gateway: gateway, processor: processor, dial: dial,
		logger: slog.Default(), queue: make(chan Message, queueSize), retryPending: make(chan struct{}, 1), positions: make(map[string]int64),
		minBackoff: time.Second, maxBackoff: 30 * time.Second,
	}
}

// Run maintains the realtime connection until cancellation or a fatal refresh failure.
func (c *Connector) Run(ctx context.Context) error {
	workerCtx, stopWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		c.worker(workerCtx)
	}()
	defer func() {
		stopWorker()
		<-workerDone
	}()
	initial := true
	backoff := c.minBackoff
	for {
		if initial {
			if err := c.syncRooms(ctx, true); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				c.logger.Warn("failed to establish agent baseline", "error", err)
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				backoff *= 2
				if backoff > c.maxBackoff {
					backoff = c.maxBackoff
				}
				continue
			}
			initial = false
			backoff = c.minBackoff
		}
		err := c.runConnection(ctx, false)
		if ctx.Err() != nil {
			return nil
		}
		var closeErr websocket.CloseError
		if errors.As(err, &closeErr) && closeErr.Code == 4001 {
			if refreshErr := c.gateway.Refresh(ctx); refreshErr != nil {
				return fmt.Errorf("refresh WebSocket credentials: %w", refreshErr)
			}
			backoff = 0
		}
		if err != nil {
			c.logger.Warn("agent realtime disconnected", "error", err)
		}
		if backoff > 0 {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		if backoff == 0 {
			backoff = c.minBackoff
			continue
		}
		backoff *= 2
		if backoff > c.maxBackoff {
			backoff = c.maxBackoff
		}
	}
}

func (c *Connector) runConnection(ctx context.Context, initial bool) error {
	stream, err := c.dial(ctx, c.websocketURL, c.gateway.AccessToken())
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close(websocket.StatusNormalClosure, "connector stopped") }()
	if err := c.syncRooms(ctx, initial); err != nil {
		return fmt.Errorf("synchronize rooms: %w", err)
	}
	if c.connectedOnce {
		c.requestPendingRetry()
	}
	c.connectedOnce = true
	c.logger.Info("agent realtime connected", "initial", initial)
	for {
		event, err := stream.Read(ctx)
		if err != nil {
			return err
		}
		if event.Type != "message.created" || event.Message.Sequence <= 0 || event.Message.RoomID != event.RoomID {
			continue
		}
		message := event.Message
		position, known := c.positions[message.RoomID]
		if !known {
			position = message.Sequence - 1
			c.positions[message.RoomID] = position
		}
		if message.Sequence <= position {
			continue
		}
		if message.Sequence > position+1 {
			if err := c.catchUpRoom(ctx, message.RoomID, position); err != nil {
				return err
			}
			position = c.positions[message.RoomID]
			if message.Sequence <= position {
				continue
			}
		}
		c.dispatch(ctx, message)
		c.positions[message.RoomID] = message.Sequence
	}
}

func (c *Connector) syncRooms(ctx context.Context, initial bool) error {
	rooms, err := c.gateway.ListRooms(ctx)
	if err != nil {
		return err
	}
	active := make(map[string]struct{}, len(rooms))
	for _, room := range rooms {
		active[room.ID] = struct{}{}
		position, known := c.positions[room.ID]
		if initial || !known {
			latest, exists, err := c.gateway.LatestMessage(ctx, room.ID)
			if err != nil {
				return err
			}
			if exists {
				c.positions[room.ID] = latest.Sequence
			} else {
				c.positions[room.ID] = 0
			}
			continue
		}
		if err := c.catchUpRoom(ctx, room.ID, position); err != nil {
			return err
		}
	}
	for roomID := range c.positions {
		if _, ok := active[roomID]; !ok {
			delete(c.positions, roomID)
		}
	}
	return nil
}

func (c *Connector) catchUpRoom(ctx context.Context, roomID string, position int64) error {
	after := SequenceCursor(position)
	processed := 0
	for {
		messages, next, err := c.gateway.MessagesAfter(ctx, roomID, after)
		if err != nil {
			return err
		}
		for _, message := range messages {
			if message.RoomID != roomID || message.Sequence <= position {
				continue
			}
			if message.Sequence != position+1 {
				return fmt.Errorf("non-consecutive catch-up sequence in room %s", roomID)
			}
			c.dispatch(ctx, message)
			position = message.Sequence
			c.positions[roomID] = position
			processed++
			if processed == maxCatchUpBatch && next != "" {
				latest, exists, err := c.gateway.LatestMessage(ctx, roomID)
				if err != nil {
					return err
				}
				if exists {
					c.positions[roomID] = latest.Sequence
				}
				c.logger.Warn("agent skipped excess reconnect backlog", "room_id", roomID, "limit", maxCatchUpBatch)
				return nil
			}
		}
		if next == "" {
			return nil
		}
		if len(messages) == 0 || next == after {
			return fmt.Errorf("non-advancing catch-up cursor in room %s", roomID)
		}
		after = next
	}
}

func (c *Connector) dispatch(ctx context.Context, message Message) {
	if !c.processor.Eligible(message) {
		return
	}
	select {
	case c.queue <- message:
	default:
		if err := c.processor.ReportOverload(ctx, message); err != nil {
			c.logger.Warn("failed to report agent overload", "room_id", message.RoomID, "message_id", message.ID, "error", err)
		}
	}
}

func (c *Connector) requestPendingRetry() {
	select {
	case c.retryPending <- struct{}{}:
	default:
	}
}

func (c *Connector) worker(ctx context.Context) {
	ticker := time.NewTicker(pendingRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.retryPending:
			c.retryPendingNow(ctx)
		case <-ticker.C:
			c.retryPendingNow(ctx)
		case message := <-c.queue:
			c.handleWithRetry(ctx, message)
		}
	}
}

func (c *Connector) retryPendingNow(ctx context.Context) {
	for _, message := range c.processor.pendingMessages() {
		if !c.handleWithRetry(ctx, message) {
			break
		}
	}
}

func (c *Connector) handleWithRetry(ctx context.Context, message Message) bool {
	for attempt := 0; attempt < postAttempts; attempt++ {
		err := c.processor.Handle(ctx, message)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 &&
			apiErr.Status != 401 && apiErr.Status != 408 && apiErr.Status != 429 {
			c.processor.deletePending(message.ID)
			c.processor.remember(message.ID)
			c.logger.Warn("dropping permanently rejected agent response", "room_id", message.RoomID, "message_id", message.ID, "status", apiErr.Status)
			return true
		}
		c.logger.Warn("failed to publish agent response", "room_id", message.RoomID, "message_id", message.ID, "attempt", attempt+1, "error", err)
		if attempt+1 < postAttempts {
			timer := time.NewTimer(time.Duration(attempt+1) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
		}
	}
	return false
}
