package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chat/events"
)

type fakeShutdownPublisher struct {
	stats events.Stats
	err   error
}

func (f fakeShutdownPublisher) Close(context.Context) error { return f.err }
func (f fakeShutdownPublisher) Stats() events.Stats         { return f.stats }

func TestShutdownReceiptCountersAndGrace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rpc     bool
		pending int
		err     error
		want    string
	}{
		{"clean", true, 0, nil, "chat events drained"},
		{"forced rpc", false, 0, nil, "chat events not drained"},
		{"pending", true, 1, nil, "chat events not drained"},
		{"timeout", true, 0, context.DeadlineExceeded, "chat events not drained"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))
			closePublisher(fakeShutdownPublisher{stats: events.Stats{Pending: tc.pending, Dropped: 2, Failed: 3, EncodingFailures: 4, SignalsStored: 5, SignalsLost: 6, SignalEncodingFailures: 7}, err: tc.err}, time.Second, tc.rpc, logger)
			var got map[string]any
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got["msg"] != tc.want || got["grpc_graceful"] != tc.rpc || got["queue_drained"] != (tc.err == nil && tc.pending == 0) || got["receipt_version"] != float64(1) {
				t.Fatalf("unexpected receipt: %v", got)
			}
			for key, want := range map[string]float64{"queue_pending": float64(tc.pending), "dropped_total": 2, "events_failed_total": 3, "event_encoding_failures_total": 4, "signals_stored_total": 5, "signals_lost_total": 6, "signal_encoding_failures_total": 7} {
				if got[key] != want {
					t.Errorf("%s missing or unexpected", key)
				}
			}
		})
	}
}
