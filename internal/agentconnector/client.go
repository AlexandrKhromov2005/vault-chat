package agentconnector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	maxHTTPResponse    = 1 << 20
	messagePageSize    = 25
	maxRooms           = 1000
)

// Room identifies a Chat room without exposing unrelated metadata.
type Room struct {
	ID             string     `json:"room_id"`
	Kind           string     `json:"kind"`
	Name           string     `json:"name,omitempty"`
	ParticipantIDs []string   `json:"participant_ids,omitempty"`
	LastMessageAt  *time.Time `json:"last_message_at,omitempty"`
}

// UserProfile is the public sender projection returned to an interactive agent.
type UserProfile struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
}

// APIError is a bounded Gateway error without response message contents.
type APIError struct {
	Status int
	Code   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("gateway returned status %d (%s)", e.Status, safeGatewayErrorCode(e.Code))
}

// Only documented Gateway codes may cross the agent/log boundary. An upstream
// error body is untrusted even when the response uses a machine-readable field.
func safeGatewayErrorCode(code string) string {
	switch code {
	case "already_exists", "body_too_large", "conflict", "cors_forbidden",
		"email_verification_required", "failed_precondition", "internal", "invalid_argument",
		"invalid_email_action", "invalid_json", "ip_acl_denied", "not_found",
		"origin_forbidden", "permission_denied", "rate_limited", "request_rejected",
		"request_timeout", "timeout", "too_large", "unauthenticated", "unavailable",
		"unsupported_media_type":
		return code
	default:
		return "unknown"
	}
}

// Client is a concurrent Auth and Chat REST client with serialized refresh rotation.
type Client struct {
	baseURL  string
	http     *http.Client
	email    string
	password string
	mu       sync.Mutex
	tokens   tokenPair
	userID   string
	username string
}

type tokenPair struct {
	UserID           string    `json:"user_id"`
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

// NewClient validates a Gateway URL. Plain HTTP is restricted to loopback.
func NewClient(rawURL, email, password string, httpClient *http.Client) (*Client, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse Gateway URL: %w", err)
	}
	if parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("Gateway URL must be an HTTP(S) origin without userinfo, path, query or fragment")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, errors.New("plain HTTP Gateway is allowed only on loopback")
	}
	if email == "" || password == "" {
		return nil, errors.New("agent email and password are required")
	}
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	clientCopy := *httpClient
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if clientCopy.Timeout == 0 {
		clientCopy.Timeout = defaultHTTPTimeout
	}
	return &Client{
		baseURL: strings.TrimRight(rawURL, "/"), http: &clientCopy, email: email, password: password,
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Login authenticates the separate agent account and resolves its username.
func (c *Client) Login(ctx context.Context) error {
	var tokens tokenPair
	if err := c.publicJSON(ctx, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email": c.email, "password": c.password,
	}, &tokens); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if err := validateTokens(tokens, ""); err != nil {
		return err
	}
	c.mu.Lock()
	c.tokens = tokens
	c.userID = tokens.UserID
	c.mu.Unlock()
	var me struct {
		UserID   string `json:"user_id"`
		Username string `json:"username"`
	}
	if err := c.authenticatedJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, &me); err != nil {
		return fmt.Errorf("resolve agent profile: %w", err)
	}
	if me.UserID != c.userID || !validUsername.MatchString(me.Username) {
		return errors.New("Gateway returned an invalid agent profile")
	}
	c.mu.Lock()
	c.username = me.Username
	c.mu.Unlock()
	return nil
}

func validateTokens(tokens tokenPair, expectedUserID string) error {
	if tokens.UserID == "" || tokens.AccessToken == "" || tokens.RefreshToken == "" ||
		tokens.AccessExpiresAt.IsZero() || tokens.RefreshExpiresAt.IsZero() ||
		(expectedUserID != "" && tokens.UserID != expectedUserID) {
		return errors.New("Gateway returned an invalid token pair")
	}
	return nil
}

// UserID returns the authenticated agent identity.
func (c *Client) UserID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.userID
}

// Username returns the mention name of the authenticated agent.
func (c *Client) Username() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.username
}

// AccessToken returns the current token for in-band WebSocket authentication.
func (c *Client) AccessToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tokens.AccessToken
}

// Refresh rotates the refresh token once under the same lock as API requests.
func (c *Client) Refresh(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refreshLocked(ctx)
}

func (c *Client) refreshLocked(ctx context.Context) error {
	var tokens tokenPair
	if err := c.publicJSON(ctx, http.MethodPost, "/api/v1/auth/refresh", map[string]string{
		"refresh_token": c.tokens.RefreshToken,
	}, &tokens); err != nil {
		return fmt.Errorf("refresh token: %w", err)
	}
	if err := validateTokens(tokens, c.userID); err != nil {
		return err
	}
	c.tokens = tokens
	return nil
}

// PostMessage preserves the autonomous connector's retry semantics.
func (c *Client) PostMessage(ctx context.Context, roomID, clientID, text string) error {
	err := c.authenticatedJSON(ctx, http.MethodPost, "/api/v1/rooms/"+url.PathEscape(roomID)+"/messages", map[string]string{
		"client_message_id": clientID, "text": text,
	}, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict && apiErr.Code == "already_exists" {
		return nil
	}
	return err
}

// SendMessage returns the stored Chat message and rejects a conflicting key.
func (c *Client) SendMessage(ctx context.Context, roomID, clientID, text string) (Message, error) {
	var message Message
	err := c.authenticatedJSON(ctx, http.MethodPost, "/api/v1/rooms/"+url.PathEscape(roomID)+"/messages", map[string]string{
		"client_message_id": clientID, "text": text,
	}, &message)
	if err != nil {
		return Message{}, err
	}
	if message.ID == "" || message.RoomID != roomID || message.SenderID != c.userID || message.ClientID != clientID || message.Text != text || message.Sequence <= 0 {
		return Message{}, errors.New("Gateway returned an invalid stored message")
	}
	return message, nil
}

// User returns the public profile of a message sender.
func (c *Client) User(ctx context.Context, userID string) (UserProfile, error) {
	var profile UserProfile
	if err := c.authenticatedJSON(ctx, http.MethodGet, "/api/v1/users/"+url.PathEscape(userID), nil, &profile); err != nil {
		return UserProfile{}, err
	}
	if profile.UserID != userID || !validUsername.MatchString(profile.Username) {
		return UserProfile{}, errors.New("Gateway returned an invalid user profile")
	}
	return profile, nil
}

// ListRooms returns all rooms up to the documented connector budget.
func (c *Client) ListRooms(ctx context.Context) ([]Room, error) {
	rooms := make([]Room, 0)
	cursor := ""
	for {
		query := url.Values{"limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		var page struct {
			Rooms      []Room `json:"rooms"`
			NextCursor string `json:"next_cursor"`
		}
		if err := c.authenticatedJSON(ctx, http.MethodGet, "/api/v1/rooms?"+query.Encode(), nil, &page); err != nil {
			return nil, err
		}
		rooms = append(rooms, page.Rooms...)
		if len(rooms) > maxRooms {
			return nil, errors.New("agent room limit exceeded")
		}
		if page.NextCursor == "" {
			return rooms, nil
		}
		if len(page.Rooms) == 0 || page.NextCursor == cursor {
			return nil, errors.New("Gateway returned a non-advancing room cursor")
		}
		cursor = page.NextCursor
	}
}

// Messages returns one newest-first history page for interactive reading.
func (c *Client) Messages(ctx context.Context, roomID, cursor string, limit int) ([]Message, string, error) {
	limit = min(limit, messagePageSize)
	query := url.Values{"limit": {strconv.Itoa(limit)}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	return c.messages(ctx, roomID, query)
}

// MessagesAfter returns one oldest-first catch-up page.
func (c *Client) MessagesAfter(ctx context.Context, roomID, after string) ([]Message, string, error) {
	query := url.Values{"after": {after}, "limit": {strconv.Itoa(messagePageSize)}}
	return c.messages(ctx, roomID, query)
}

// LatestMessage returns the current room position without executing history.
func (c *Client) LatestMessage(ctx context.Context, roomID string) (Message, bool, error) {
	messages, _, err := c.messages(ctx, roomID, url.Values{"limit": {"1"}})
	if err != nil || len(messages) == 0 {
		return Message{}, false, err
	}
	return messages[0], true, nil
}

func (c *Client) messages(ctx context.Context, roomID string, query url.Values) ([]Message, string, error) {
	var page struct {
		Messages   []Message `json:"messages"`
		NextCursor string    `json:"next_cursor"`
	}
	path := "/api/v1/rooms/" + url.PathEscape(roomID) + "/messages?" + query.Encode()
	if err := c.authenticatedJSON(ctx, http.MethodGet, path, nil, &page); err != nil {
		return nil, "", err
	}
	return page.Messages, page.NextCursor, nil
}

func (c *Client) authenticatedJSON(ctx context.Context, method, path string, body, result any) error {
	c.mu.Lock()
	accessToken := c.tokens.AccessToken
	c.mu.Unlock()
	err := c.requestJSON(ctx, method, path, body, result, accessToken)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		return err
	}
	c.mu.Lock()
	var refreshErr error
	if c.tokens.AccessToken == accessToken {
		refreshErr = c.refreshLocked(ctx)
	}
	refreshedToken := c.tokens.AccessToken
	c.mu.Unlock()
	if refreshErr != nil {
		return refreshErr
	}
	return c.requestJSON(ctx, method, path, body, result, refreshedToken)
}

func (c *Client) publicJSON(ctx context.Context, method, path string, body, result any) error {
	return c.requestJSON(ctx, method, path, body, result, "")
}

func (c *Client) requestJSON(ctx context.Context, method, path string, body, result any, accessToken string) error {
	var input io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		input = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, input)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Gateway request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	limited := io.LimitReader(resp.Body, maxHTTPResponse+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read Gateway response: %w", err)
	}
	if len(payload) > maxHTTPResponse {
		return errors.New("Gateway response exceeds 1 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		code := "unknown"
		if json.Unmarshal(payload, &body) == nil {
			code = safeGatewayErrorCode(body.Error.Code)
		}
		return &APIError{Status: resp.StatusCode, Code: code}
	}
	if result != nil {
		if err := json.Unmarshal(payload, result); err != nil {
			return fmt.Errorf("decode Gateway response: %w", err)
		}
	}
	return nil
}

// SequenceCursor converts a room position to the Chat catch-up query form.
func SequenceCursor(sequence int64) string {
	return strconv.FormatInt(sequence, 10)
}
