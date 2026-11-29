package agentconnector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseKimiStreamSelectsFinalAssistantText(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		`{"type":"progress","text":"working"}`,
		`{"role":"assistant","content":"not final","tool_calls":[{"name":"Read"}]}`,
		`{"role":"assistant","content":"first"}`,
		`{"type":"session.resume_hint","session_id":"session-1"}`,
		`{"role":"assistant","content":"final answer","tool_calls":null}`,
	}, "\n")
	got, err := parseKimiStream(strings.NewReader(input))
	require.NoError(t, err)
	require.Equal(t, "final answer", got)
}

func TestParseKimiStreamRejectsInvalidOutput(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		`{"type":"progress"}`,
		`not-json`,
		`{"role":"assistant","content":42}`,
		`{"role":"assistant","content":"  "}`,
	} {
		_, err := parseKimiStream(strings.NewReader(input))
		require.Error(t, err, input)
	}
}

func TestKimiReplyUsesReadOnlyProfileAndFiltersCredentials(t *testing.T) {
	t.Setenv("VAULT_AGENT_PASSWORD", "synthetic-secret")
	t.Setenv("TEST_KIMI_ARGS_FILE", filepath.Join(t.TempDir(), "args"))
	dir := t.TempDir()
	executable := filepath.Join(dir, "kimi")
	script := `#!/bin/sh
[ -z "${VAULT_AGENT_PASSWORD:-}" ] || exit 9
printf '%s\n' "$@" > "$TEST_KIMI_ARGS_FILE"
printf '%s\n' '{"role":"assistant","content":"ok"}'
`
	require.NoError(t, os.WriteFile(executable, []byte(script), 0o700))
	kimi := Kimi{Executable: executable, Timeout: time.Second}
	got, err := kimi.Reply(context.Background(), "hello")
	require.NoError(t, err)
	require.Equal(t, "ok", got)
	args, err := os.ReadFile(os.Getenv("TEST_KIMI_ARGS_FILE"))
	require.NoError(t, err)
	require.Contains(t, string(args), "--agent-file\n")
	require.Contains(t, string(args), "--output-format\nstream-json\n")
	require.Contains(t, string(args), "--prompt\nhello")
}

func TestKimiReplyRejectsCommandFailure(t *testing.T) {
	t.Setenv("TEST_KIMI_ARGS_FILE", filepath.Join(t.TempDir(), "args"))
	dir := t.TempDir()
	executable := filepath.Join(dir, "kimi")
	require.NoError(t, os.WriteFile(executable, []byte("#!/bin/sh\nexit 1\n"), 0o700))
	kimi := Kimi{Executable: executable, Timeout: time.Second}
	_, err := kimi.Reply(context.Background(), "hello")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "hello")
}

func TestKimiReplyHonoursTimeout(t *testing.T) {
	t.Setenv("TEST_KIMI_ARGS_FILE", filepath.Join(t.TempDir(), "args"))
	dir := t.TempDir()
	executable := filepath.Join(dir, "kimi")
	require.NoError(t, os.WriteFile(executable, []byte("#!/bin/sh\nsleep 5\n"), 0o700))
	kimi := Kimi{Executable: executable, Timeout: 30 * time.Millisecond}
	start := time.Now()
	_, err := kimi.Reply(context.Background(), "hello")
	require.Error(t, err)
	require.Less(t, time.Since(start), 2*time.Second)
}

func TestLimitResponseCountsUnicodeCodePoints(t *testing.T) {
	t.Parallel()
	got := limitResponse(strings.Repeat("ё", 5000))
	require.Equal(t, 4096, len([]rune(got)))
	require.True(t, strings.HasSuffix(got, "…"))
}

func TestLimitedBufferRejectsExcess(t *testing.T) {
	t.Parallel()
	var b limitedBuffer
	b.limit = 4
	n, err := b.Write([]byte("12345"))
	require.ErrorIs(t, err, errOutputLimit)
	require.Equal(t, 0, n)
	require.Equal(t, "1234", b.String())
}
