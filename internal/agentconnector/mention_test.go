package agentconnector

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMentioned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		text     string
		username string
		want     bool
	}{
		{name: "start", text: "@kimi-alex explain this", username: "kimi-alex", want: true},
		{name: "case insensitive", text: "please ask @KiMi-AlEx, then stop", username: "kimi-alex", want: true},
		{name: "newline", text: "hello\n@kimi-alex\nplease answer", username: "kimi-alex", want: true},
		{name: "not an email", text: "mail user@kimi-alex now", username: "kimi-alex"},
		{name: "not a prefix", text: "@kimi-alexander explain this", username: "kimi-alex"},
		{name: "not a suffix", text: "@@kimi-alex explain this", username: "kimi-alex"},
		{name: "other user", text: "@other explain this", username: "kimi-alex"},
		{name: "invalid configured username", text: "@bad.name", username: "bad.name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Mentioned(tt.text, tt.username))
		})
	}
}

func FuzzMentioned(f *testing.F) {
	for _, seed := range []string{"@kimi-alex", "user@kimi-alex", "\x00@kimi-alex\xff", strings.Repeat("a", 4096)} {
		f.Add(seed, "kimi-alex")
	}
	f.Fuzz(func(t *testing.T, text, username string) {
		if len(text) > 8192 || len(username) > 128 {
			t.Skip()
		}
		_ = Mentioned(text, username)
	})
}

func TestResponseClientIDIsStableAndDistinct(t *testing.T) {
	t.Parallel()
	first := ResponseClientID("agent-1", "message-1")
	require.Equal(t, first, ResponseClientID("agent-1", "message-1"))
	require.NotEqual(t, first, ResponseClientID("agent-1", "message-2"))
	require.NotEqual(t, first, ResponseClientID("agent-2", "message-1"))
	_, err := uuid.Parse(first)
	require.NoError(t, err)
}
