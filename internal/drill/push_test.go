package drill

import (
	"bufio"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/drill/fcmstub"
)

func TestParseMetricsKeepsUnlabelledSamples(t *testing.T) {
	samples, err := parseMetrics(bufio.NewScanner(strings.NewReader(`# HELP vault_push_stream_pending Push signals stored.
# TYPE vault_push_stream_pending gauge
vault_push_stream_pending -1
vault_push_signals_retried_total 3
vault_http_requests_total{kind="api",method="GET",code="200"} 7
go_memstats_alloc_bytes 1.234e+06
`)))
	require.NoError(t, err)
	require.Equal(t, map[string]float64{
		"vault_push_stream_pending": -1, "vault_push_signals_retried_total": 3, "go_memstats_alloc_bytes": 1.234e6,
	}, samples)

	_, err = parseMetrics(bufio.NewScanner(strings.NewReader("vault_push_pending lots\n")))
	require.Error(t, err)
}

func TestPushesSelectsOneDeviceInOneRoom(t *testing.T) {
	state := fcmstub.State{Records: []fcmstub.Record{
		{Token: "bob", RoomID: "a", Outcome: fcmstub.Refused},
		{Token: "alice", RoomID: "a", Outcome: fcmstub.Accepted},
		{Token: "bob", RoomID: "b", Outcome: fcmstub.Accepted},
		{Token: "bob", RoomID: "a", Outcome: fcmstub.Accepted},
	}}
	got := pushes(state, "a", "bob")
	require.Len(t, got, 2)
	require.Equal(t, []string{fcmstub.Refused, fcmstub.Accepted}, []string{got[0].Outcome, got[1].Outcome})
}
