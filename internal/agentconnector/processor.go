package agentconnector

import (
	"context"
	"log/slog"
	"time"

	chatvalidator "github.com/AlexandrKhromov2005/vault-chat/internal/chat/validator"
)

const (
	modelFailureText = "Не удалось получить ответ AI-агента. Попробуйте повторить запрос позже."
	overloadText     = "AI-агент занят: очередь запросов переполнена. Попробуйте повторить запрос позже."
	maxHandledIDs    = 4096
	maxPendingIDs    = 16
)

// Message is the Chat projection needed by the connector.
type Message struct {
	ID        string    `json:"message_id"`
	RoomID    string    `json:"room_id"`
	SenderID  string    `json:"sender_id"`
	ClientID  string    `json:"client_message_id"`
	Text      string    `json:"text"`
	Sequence  int64     `json:"sequence"`
	CreatedAt time.Time `json:"created_at"`
}

// Model answers one bounded prompt without receiving connector credentials.
type Model interface {
	Reply(ctx context.Context, prompt string) (string, error)
}

// Poster publishes an idempotent Chat message.
type Poster interface {
	PostMessage(ctx context.Context, roomID, clientID, text string) error
}

// Processor filters Chat messages and turns eligible ones into model replies.
type Processor struct {
	agentID       string
	username      string
	ignore        map[string]struct{}
	model         Model
	poster        Poster
	logger        *slog.Logger
	handled       map[string]struct{}
	pending       map[string]string
	pendingInputs map[string]Message
	pendingOrder  []string
	order         []string
}

// NewProcessor constructs a sequential message processor.
func NewProcessor(agentID, username string, ignoredUserIDs []string, model Model, poster Poster) *Processor {
	ignore := make(map[string]struct{}, len(ignoredUserIDs))
	for _, userID := range ignoredUserIDs {
		ignore[userID] = struct{}{}
	}
	return &Processor{
		agentID: agentID, username: username, ignore: ignore, model: model, poster: poster, logger: slog.Default(),
		handled: make(map[string]struct{}), pending: make(map[string]string), pendingInputs: make(map[string]Message),
		order: make([]string, 0, maxHandledIDs),
	}
}

// Eligible reports whether a message explicitly addresses this agent.
func (p *Processor) Eligible(message Message) bool {
	if message.ID == "" || message.RoomID == "" || message.SenderID == "" || message.SenderID == p.agentID {
		return false
	}
	if _, ignored := p.ignore[message.SenderID]; ignored {
		return false
	}
	return Mentioned(message.Text, p.username)
}

// Handle answers an eligible message once within this process lifetime.
func (p *Processor) Handle(ctx context.Context, message Message) error {
	if !p.Eligible(message) {
		return nil
	}
	if _, exists := p.handled[message.ID]; exists {
		return nil
	}
	answer, pending := p.pending[message.ID]
	if !pending {
		var err error
		answer, err = p.model.Reply(ctx, message.Text)
		if err != nil {
			answer = modelFailureText
		}
		answer = limitResponse(answer)
		if chatvalidator.MessageText(answer) != nil {
			answer = modelFailureText
		}
		if len(p.pendingOrder) == maxPendingIDs {
			oldest := p.pendingOrder[0]
			p.logger.Warn("pending response evicted", "room_id", p.pendingInputs[oldest].RoomID, "message_id", oldest)
			delete(p.pending, oldest)
			delete(p.pendingInputs, oldest)
			copy(p.pendingOrder, p.pendingOrder[1:])
			p.pendingOrder = p.pendingOrder[:maxPendingIDs-1]
		}
		p.pending[message.ID] = answer
		p.pendingInputs[message.ID] = message
		p.pendingOrder = append(p.pendingOrder, message.ID)
	}
	if err := p.poster.PostMessage(ctx, message.RoomID, ResponseClientID(p.agentID, message.ID), answer); err != nil {
		return err
	}
	p.deletePending(message.ID)
	p.remember(message.ID)
	return nil
}

func (p *Processor) pendingMessages() []Message {
	messages := make([]Message, 0, len(p.pendingOrder))
	for _, messageID := range p.pendingOrder {
		messages = append(messages, p.pendingInputs[messageID])
	}
	return messages
}

func (p *Processor) deletePending(messageID string) {
	if _, exists := p.pending[messageID]; !exists {
		return
	}
	delete(p.pending, messageID)
	delete(p.pendingInputs, messageID)
	for index, pendingID := range p.pendingOrder {
		if pendingID == messageID {
			p.pendingOrder = append(p.pendingOrder[:index], p.pendingOrder[index+1:]...)
			return
		}
	}
}

// ReportOverload refuses a message without invoking the model.
func (p *Processor) ReportOverload(ctx context.Context, message Message) error {
	return p.poster.PostMessage(ctx, message.RoomID, ResponseClientID(p.agentID, message.ID), overloadText)
}

func (p *Processor) remember(messageID string) {
	if len(p.order) == maxHandledIDs {
		delete(p.handled, p.order[0])
		copy(p.order, p.order[1:])
		p.order = p.order[:maxHandledIDs-1]
	}
	p.handled[messageID] = struct{}{}
	p.order = append(p.order, messageID)
}
