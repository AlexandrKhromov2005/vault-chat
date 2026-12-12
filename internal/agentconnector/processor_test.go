package agentconnector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	chatvalidator "github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

type modelCall struct {
	answer string
	err    error
	calls  []string
}

func (m *modelCall) Reply(_ context.Context, prompt string) (string, error) {
	m.calls = append(m.calls, prompt)
	return m.answer, m.err
}

type postedMessage struct {
	roomID   string
	clientID string
	text     string
}

type posterCall struct {
	messages     []postedMessage
	err          error
	failures     int
	validateText bool
	onPost       func()
}

func (p *posterCall) PostMessage(_ context.Context, roomID, clientID, text string) error {
	if p.validateText && chatvalidator.MessageText(text) != nil {
		return errors.New("invalid message text")
	}
	p.messages = append(p.messages, postedMessage{roomID: roomID, clientID: clientID, text: text})
	if p.onPost != nil {
		p.onPost()
	}
	if p.failures > 0 {
		p.failures--
		return p.err
	}
	return nil
}

func TestProcessorAnswersOnlyExplicitMention(t *testing.T) {
	t.Parallel()
	model := &modelCall{answer: "answer"}
	poster := &posterCall{}
	processor := NewProcessor("agent-id", "kimi-alex", []string{"peer-agent"}, model, poster)
	message := Message{ID: "message-1", RoomID: "room-1", SenderID: "human", Text: "@kimi-alex hello"}
	require.True(t, processor.Eligible(message))
	require.NoError(t, processor.Handle(context.Background(), message))
	require.Equal(t, []string{"@kimi-alex hello"}, model.calls)
	require.Equal(t, []postedMessage{{
		roomID: "room-1", clientID: ResponseClientID("agent-id", "message-1"), text: "answer",
	}}, poster.messages)
}

func TestProcessorSkipsSelfPeersOtherMentionsAndDuplicates(t *testing.T) {
	t.Parallel()
	model := &modelCall{answer: "answer"}
	poster := &posterCall{}
	processor := NewProcessor("agent-id", "kimi-alex", []string{"peer-agent"}, model, poster)
	messages := []Message{
		{ID: "self", RoomID: "room", SenderID: "agent-id", Text: "@kimi-alex self"},
		{ID: "peer", RoomID: "room", SenderID: "peer-agent", Text: "@kimi-alex peer"},
		{ID: "other", RoomID: "room", SenderID: "human", Text: "@other hello"},
	}
	for _, message := range messages {
		require.False(t, processor.Eligible(message))
		require.NoError(t, processor.Handle(context.Background(), message))
	}
	message := Message{ID: "message-1", RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
	require.NoError(t, processor.Handle(context.Background(), message))
	require.NoError(t, processor.Handle(context.Background(), message))
	require.Len(t, model.calls, 1)
	require.Len(t, poster.messages, 1)
}

func TestProcessorPublishesBoundedFailureWithoutSensitiveDetails(t *testing.T) {
	t.Parallel()
	model := &modelCall{err: errors.New("provider saw synthetic-secret")}
	poster := &posterCall{}
	processor := NewProcessor("agent-id", "kimi-alex", nil, model, poster)
	message := Message{ID: "message-1", RoomID: "room", SenderID: "human", Text: "@kimi-alex synthetic-secret"}
	require.NoError(t, processor.Handle(context.Background(), message))
	require.Len(t, poster.messages, 1)
	require.Equal(t, modelFailureText, poster.messages[0].text)
	require.NotContains(t, poster.messages[0].text, "synthetic-secret")
}

func TestProcessorReplacesInvalidModelResponseWithFailure(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		answer string
	}{
		{name: "CRLF", answer: "first\r\nsecond"},
		{name: "escape", answer: "first\x1bsecond"},
		{name: "next line", answer: "first\u0085second"},
		{name: "empty", answer: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			model := &modelCall{answer: test.answer}
			poster := &posterCall{validateText: true}
			processor := NewProcessor("agent-id", "kimi-alex", nil, model, poster)
			message := Message{ID: "message-1", RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
			require.NoError(t, processor.Handle(context.Background(), message))
			require.Equal(t, []postedMessage{{
				roomID: "room", clientID: ResponseClientID("agent-id", "message-1"), text: modelFailureText,
			}}, poster.messages)
		})
	}
}

func TestProcessorReturnsPostErrorForReconnectRetry(t *testing.T) {
	t.Parallel()
	model := &modelCall{answer: "answer"}
	poster := &posterCall{err: errors.New("chat unavailable"), failures: 1}
	processor := NewProcessor("agent-id", "kimi-alex", nil, model, poster)
	message := Message{ID: "message-1", RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
	require.Error(t, processor.Handle(context.Background(), message))
	require.NoError(t, processor.Handle(context.Background(), message))
	require.Len(t, model.calls, 1)
	require.Len(t, poster.messages, 2)
	require.Equal(t, poster.messages[0].text, poster.messages[1].text)
}

func TestProcessorBoundsModelResponse(t *testing.T) {
	t.Parallel()
	model := &modelCall{answer: strings.Repeat("я", 5000)}
	poster := &posterCall{}
	processor := NewProcessor("agent-id", "kimi-alex", nil, model, poster)
	message := Message{ID: "message-1", RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
	require.NoError(t, processor.Handle(context.Background(), message))
	require.Len(t, []rune(poster.messages[0].text), maxResponseRunes)
}

func TestProcessorBoundsPendingResults(t *testing.T) {
	t.Parallel()
	model := &modelCall{answer: "answer"}
	poster := &posterCall{err: errors.New("chat unavailable"), failures: 32}
	processor := NewProcessor("agent-id", "kimi-alex", nil, model, poster)
	for index := range 20 {
		message := Message{ID: fmt.Sprintf("message-%d", index), RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
		require.Error(t, processor.Handle(context.Background(), message))
	}
	require.LessOrEqual(t, len(processor.pending), maxPendingIDs)
}

func TestProcessorLogsPendingEviction(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	model := &modelCall{answer: "answer"}
	poster := &posterCall{err: errors.New("chat unavailable"), failures: maxPendingIDs + 1}
	processor := NewProcessor("agent", "kimi-alex", nil, model, poster)
	for index := range maxPendingIDs + 1 {
		message := Message{ID: fmt.Sprintf("message-%d", index), RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
		require.Error(t, processor.Handle(context.Background(), message))
	}
	require.Contains(t, logs.String(), "pending response evicted")
	require.Contains(t, logs.String(), "message-0")
	require.NotContains(t, logs.String(), "@kimi-alex hello")
}

func TestProcessorReportsOverloadWithoutCallingModel(t *testing.T) {
	t.Parallel()
	model := &modelCall{answer: "answer"}
	poster := &posterCall{}
	processor := NewProcessor("agent-id", "kimi-alex", nil, model, poster)
	message := Message{ID: "message-1", RoomID: "room", SenderID: "human", Text: "@kimi-alex hello"}
	require.NoError(t, processor.ReportOverload(context.Background(), message))
	require.Empty(t, model.calls)
	require.Equal(t, overloadText, poster.messages[0].text)
}
