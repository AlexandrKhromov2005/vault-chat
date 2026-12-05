package drill

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStdioControlAsksForAFaultAndReadsItsOutcome(t *testing.T) {
	in := strings.NewReader(`{"invitations":[{"email":"a@example.com","invitation_token":"t"}],"stand":{"cpus":8}}` + "\n" +
		`{"outcome":{"restarts":2,"oom_killed":false}}` + "\n" +
		`{"error":"refused to touch \"postgres\""}` + "\n")
	var out bytes.Buffer
	control := NewStdioControl(in, &out)

	init, err := control.ReadInit()
	require.NoError(t, err)
	require.Equal(t, "a@example.com", init.Invitations[0].Email)
	require.JSONEq(t, `{"cpus":8}`, string(init.Stand))

	outcome, err := control.Fault(Kill, "chat")
	require.NoError(t, err)
	require.Equal(t, Outcome{Restarts: 2}, outcome)

	_, err = control.Fault(Stop, "postgres")
	require.ErrorContains(t, err, `refused to touch "postgres"`)

	_, err = control.Fault(Inspect, "chat")
	require.Error(t, err, "the orchestrator went away")

	require.Equal(t, `{"action":"kill","event":"fault","service":"chat"}`+"\n"+
		`{"action":"stop","event":"fault","service":"postgres"}`+"\n"+
		`{"action":"inspect","event":"fault","service":"chat"}`+"\n", out.String())
}
