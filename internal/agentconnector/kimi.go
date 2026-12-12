package agentconnector

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultKimiTimeout = 120 * time.Second
	maxKimiStdout      = 1 << 20
	maxKimiStderr      = 64 << 10
	maxKimiEventBytes  = 64 << 10
	maxResponseRunes   = 4096
)

var (
	//go:embed kimi_agent.md
	readOnlyKimiProfile []byte
	errOutputLimit      = errors.New("agent output limit exceeded")
)

// Kimi invokes the non-interactive Kimi Code CLI with no model tools.
type Kimi struct {
	Executable string
	Timeout    time.Duration
}

// Reply returns the final assistant message from Kimi's stream-json output.
func (k Kimi) Reply(ctx context.Context, prompt string) (string, error) {
	timeout := k.Timeout
	if timeout == 0 {
		timeout = defaultKimiTimeout
	}
	executable := k.Executable
	if executable == "" {
		executable = "kimi"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tempDir, err := os.MkdirTemp("", "vault-agent-kimi-")
	if err != nil {
		return "", fmt.Errorf("create private Kimi workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	profile := filepath.Join(tempDir, "agent.md")
	if err := os.WriteFile(profile, readOnlyKimiProfile, 0o600); err != nil {
		return "", fmt.Errorf("write read-only Kimi profile: %w", err)
	}
	workDir := filepath.Join(tempDir, "work")
	if err := os.Mkdir(workDir, 0o700); err != nil {
		return "", fmt.Errorf("create empty Kimi workdir: %w", err)
	}
	cmd := exec.CommandContext(ctx, executable,
		"--agent-file", profile,
		"--output-format", "stream-json",
		"--prompt", prompt,
	)
	cmd.Dir = workDir
	cmd.Env = filteredEnvironment(os.Environ())
	configureProcessCancellation(cmd)
	cmd.WaitDelay = 5 * time.Second
	stdout := &limitedBuffer{limit: maxKimiStdout}
	stderr := &limitedBuffer{limit: maxKimiStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("run Kimi: %w", err)
	}
	answer, err := parseKimiStream(bytes.NewReader(stdout.Bytes()))
	if err != nil {
		return "", fmt.Errorf("parse Kimi output: %w", err)
	}
	return answer, nil
}

func filteredEnvironment(environment []string) []string {
	filtered := make([]string, 0, len(environment))
	for _, entry := range environment {
		if strings.HasPrefix(entry, "VAULT_AGENT_") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func parseKimiStream(reader io.Reader) (string, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), maxKimiEventBytes)
	var answer string
	for scanner.Scan() {
		var event struct {
			Role      string          `json:"role"`
			Content   json.RawMessage `json:"content"`
			ToolCalls json.RawMessage `json:"tool_calls"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return "", fmt.Errorf("invalid JSON event: %w", err)
		}
		if event.Role != "assistant" || len(event.Content) == 0 || bytes.Equal(event.Content, []byte("null")) {
			continue
		}
		if len(event.ToolCalls) != 0 && !bytes.Equal(event.ToolCalls, []byte("null")) {
			continue
		}
		var content string
		if err := json.Unmarshal(event.Content, &content); err != nil {
			return "", fmt.Errorf("invalid assistant content: %w", err)
		}
		if strings.TrimSpace(content) != "" {
			answer = content
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("read JSON events: %w", err)
	}
	if strings.TrimSpace(answer) == "" {
		return "", errors.New("assistant response is missing")
	}
	return limitResponse(strings.TrimSpace(answer)), nil
}

func limitResponse(text string) string {
	runes := []rune(text)
	if len(runes) <= maxResponseRunes {
		return text
	}
	return string(runes[:maxResponseRunes-1]) + "…"
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		return 0, errOutputLimit
	}
	if len(p) > remaining {
		_, _ = b.Buffer.Write(p[:remaining])
		return 0, errOutputLimit
	}
	return b.Buffer.Write(p)
}
