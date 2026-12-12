package agentconnector

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const (
	webSocketAuthTimeout = 5 * time.Second
	maxWebSocketFrame    = 64 << 10
)

// Event is a Gateway realtime frame.
type Event struct {
	Type    string  `json:"type"`
	RoomID  string  `json:"room_id"`
	Message Message `json:"message"`
}

type webSocketStream struct {
	connection *websocket.Conn
}

func (s *webSocketStream) Read(ctx context.Context) (Event, error) {
	var event Event
	err := wsjson.Read(ctx, s.connection, &event)
	return event, err
}

func (s *webSocketStream) Close(code websocket.StatusCode, reason string) error {
	return s.connection.Close(code, reason)
}

func webSocketURL(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("Gateway URL must be an origin without path, query or fragment")
	}
	switch parsed.Scheme {
	case "http":
		parsed.Scheme = "ws"
	case "https":
		parsed.Scheme = "wss"
	default:
		return "", errors.New("Gateway URL must use HTTP(S)")
	}
	parsed.Path = "/api/v1/ws"
	return parsed.String(), nil
}

func connectWebSocket(ctx context.Context, rawGatewayURL, accessToken, agentID string) (Stream, error) {
	rawURL, err := webSocketURL(rawGatewayURL)
	if err != nil {
		return nil, err
	}
	connection, _, err := websocket.Dial(ctx, rawURL, nil)
	if err != nil {
		return nil, err
	}
	connection.SetReadLimit(maxWebSocketFrame)
	authCtx, cancel := context.WithTimeout(ctx, webSocketAuthTimeout)
	defer cancel()
	failed := true
	defer func() {
		if failed {
			_ = connection.Close(websocket.StatusPolicyViolation, "authentication failed")
		}
	}()
	if err := wsjson.Write(authCtx, connection, map[string]string{"type": "auth", "token": accessToken}); err != nil {
		return nil, err
	}
	var ready struct {
		Type      string    `json:"type"`
		UserID    string    `json:"user_id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := wsjson.Read(authCtx, connection, &ready); err != nil {
		return nil, err
	}
	if ready.Type != "ready" || ready.UserID != agentID || ready.ExpiresAt.IsZero() {
		return nil, errors.New("Gateway returned an invalid WebSocket ready frame")
	}
	failed = false
	return &webSocketStream{connection: connection}, nil
}
