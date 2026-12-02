package drill

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chatload"
)

// Fault actions the orchestrator applies to one Compose service.
const (
	// Stop is `docker compose stop`: SIGTERM, then SIGKILL after the
	// service's stop grace period. The restart policy does not bring it back.
	Stop = "stop"
	// Start starts a stopped service and waits until it is healthy.
	Start = "start"
	// Kill sends SIGKILL; the restart policy brings the service back.
	Kill = "kill"
	// AwaitHealthy waits until the service is running and healthy again.
	AwaitHealthy = "await-healthy"
	// Inspect only reports the service's state.
	Inspect = "inspect"
)

// Outcome is the state of a service after a fault action.
type Outcome struct {
	// Restarts is Docker's restart count of the service's container.
	Restarts  int  `json:"restarts"`
	OOMKilled bool `json:"oom_killed"`
}

// Control is the orchestrator, which alone may touch the stand's containers.
type Control interface {
	Fault(action, service string) (Outcome, error)
}

// Init is the first line the orchestrator writes: invitations for the
// drill's users and a description of the stand for the report.
type Init struct {
	Invitations []chatload.Invitation `json:"invitations"`
	Stand       json.RawMessage       `json:"stand"`
}

// StdioControl talks to tests/ops/failure_drills.py over line-delimited
// JSON: the drill writes {"event":"fault","action":...,"service":...} and
// waits for {"outcome":{...}} or {"error":"..."}.
type StdioControl struct {
	mu  sync.Mutex
	in  *bufio.Scanner
	out io.Writer
}

// NewStdioControl reads replies from in and writes requests to out.
func NewStdioControl(in io.Reader, out io.Writer) *StdioControl {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	return &StdioControl{in: scanner, out: out}
}

// ReadInit reads the first line.
func (c *StdioControl) ReadInit() (Init, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var init Init
	if !c.in.Scan() {
		return init, fmt.Errorf("read init: %w", eof(c.in.Err()))
	}
	if err := json.Unmarshal(c.in.Bytes(), &init); err != nil {
		return init, fmt.Errorf("decode init: %w", err)
	}
	return init, nil
}

// Fault asks for one action and waits for its outcome.
func (c *StdioControl) Fault(action, service string) (Outcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.write(map[string]string{"event": "fault", "action": action, "service": service}); err != nil {
		return Outcome{}, err
	}
	if !c.in.Scan() {
		return Outcome{}, fmt.Errorf("read outcome: %w", eof(c.in.Err()))
	}
	var reply struct {
		Outcome *Outcome `json:"outcome"`
		Error   string   `json:"error"`
	}
	if err := json.Unmarshal(c.in.Bytes(), &reply); err != nil {
		return Outcome{}, fmt.Errorf("decode outcome: %w", err)
	}
	if reply.Error != "" {
		return Outcome{}, fmt.Errorf("orchestrator: %s %s: %s", action, service, reply.Error)
	}
	if reply.Outcome == nil {
		return Outcome{}, fmt.Errorf("orchestrator: %s %s: no outcome", action, service)
	}
	return *reply.Outcome, nil
}

// Emit writes one event line, such as the final report.
func (c *StdioControl) Emit(event map[string]any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.write(event)
}

func (c *StdioControl) write(v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.out.Write(append(line, '\n'))
	return err
}

func eof(err error) error {
	if err == nil {
		return io.ErrUnexpectedEOF
	}
	return err
}
