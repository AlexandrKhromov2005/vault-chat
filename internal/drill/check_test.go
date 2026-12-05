package drill

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chatload"
)

func message(id, client string, sequence int64) chatload.Message {
	return chatload.Message{ID: id, ClientID: client, Sequence: sequence}
}

func TestReconcileAcceptsAHistoryThatMatchesWhatWasSentAndSeen(t *testing.T) {
	history := []chatload.Message{message("m1", "c1", 1), message("m2", "c2", 2), message("m3", "c3", 3)}
	got := Reconcile(history, []string{"c1", "c2", "c3"}, map[string]bool{"m1": true, "m2": true, "m3": true})
	require.Empty(t, got.Problems())
	require.Equal(t, 3, got.Messages)
}

func TestReconcileFindsAClientIDStoredTwice(t *testing.T) {
	history := []chatload.Message{message("m1", "c1", 1), message("m2", "c1", 2)}
	got := Reconcile(history, []string{"c1"}, map[string]bool{"m1": true, "m2": true})
	require.Equal(t, []string{"c1"}, got.Duplicates)
	require.NotEmpty(t, got.Problems())
}

func TestReconcileFindsAGapInTheSequence(t *testing.T) {
	history := []chatload.Message{message("m1", "c1", 1), message("m3", "c3", 3), message("m5", "c5", 5)}
	got := Reconcile(history, []string{"c1", "c3", "c5"}, map[string]bool{"m1": true, "m3": true, "m5": true})
	require.Equal(t, []int64{2, 4}, got.Gaps)
	require.NotEmpty(t, got.Problems())
}

func TestReconcileFindsASentMessageThatWasNotStored(t *testing.T) {
	history := []chatload.Message{message("m1", "c1", 1)}
	got := Reconcile(history, []string{"c1", "c2"}, map[string]bool{"m1": true})
	require.Equal(t, []string{"c2"}, got.Missing)
	require.NotEmpty(t, got.Problems())
}

func TestReconcileFindsAStoredMessageThatWasNeverSent(t *testing.T) {
	history := []chatload.Message{message("m1", "c1", 1), message("m2", "stray", 2)}
	got := Reconcile(history, []string{"c1"}, map[string]bool{"m1": true, "m2": true})
	require.Equal(t, []string{"stray"}, got.Unexpected)
	require.NotEmpty(t, got.Problems())
}

func TestReconcileFindsAMessageThePeerNeverGot(t *testing.T) {
	history := []chatload.Message{message("m1", "c1", 1), message("m2", "c2", 2)}
	got := Reconcile(history, []string{"c1", "c2"}, map[string]bool{"m1": true})
	require.Equal(t, []string{"m2"}, got.Unseen)
	require.NotEmpty(t, got.Problems())
}
