package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/AlexandrKhromov2005/vault-chat/internal/auth/push"
	"github.com/AlexandrKhromov2005/vault-chat/internal/shared/pushbus"
)

func TestAuthPushShutdownReceiptStrict(t *testing.T) {
	good := jetstream.ConsumerInfo{Stream: pushbus.StreamName, Name: pushbus.ConsumerName}
	d := push.Stats{Failed: 2, Sent: 4}
	c := push.ConsumerStats{Received: 5, Acked: 5}
	for _, tc := range []struct {
		name                      string
		requested, workers, flush bool
		d                         push.Stats
		c                         push.ConsumerStats
		info                      *jetstream.ConsumerInfo
		clean                     bool
	}{
		{"verified", true, true, true, d, c, &good, true},
		{"not shutdown", false, true, true, d, c, &good, false},
		{"worker timeout", true, false, true, d, c, &good, false},
		{"flush failed", true, true, false, d, c, &good, false},
		{"unknown info", true, true, true, d, c, nil, false},
		{"wrong identity", true, true, true, d, c, &jetstream.ConsumerInfo{Stream: "wrong", Name: pushbus.ConsumerName}, false},
		{"broker pending", true, true, true, d, c, &jetstream.ConsumerInfo{Stream: pushbus.StreamName, Name: pushbus.ConsumerName, NumPending: 1}, false},
		{"broker ack pending", true, true, true, d, c, &jetstream.ConsumerInfo{Stream: pushbus.StreamName, Name: pushbus.ConsumerName, NumAckPending: 1}, false},
		{"redelivery", true, true, true, d, c, &jetstream.ConsumerInfo{Stream: pushbus.StreamName, Name: pushbus.ConsumerName, NumRedelivered: 1}, false},
		{"dispatcher pending", true, true, true, push.Stats{Pending: 1}, c, &good, false},
		{"consumer pending", true, true, true, d, push.ConsumerStats{InWork: 1}, &good, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&out, nil))
			provider := push.ProviderHealth{LastSuccess: time.Unix(1_700_000_000, 123_456_789)}
			emitAuthPushShutdown(logger, tc.requested, tc.workers, tc.flush, tc.d, tc.c, tc.info, provider)
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := "auth push workers not drained"
			level := "WARN"
			if tc.clean {
				want = "auth push workers drained"
				level = "INFO"
			}
			if got["msg"] != want || got["level"] != level || got["receipt_version"] != float64(2) || got["sent_total"] != float64(tc.d.Sent) || got["provider_last_success_unix_nanos"] != float64(provider.LastSuccess.UnixNano()) || got["failed_total"] != float64(tc.d.Failed) || got["acked_total"] != float64(tc.c.Acked) {
				t.Fatalf("unexpected receipt fields: %v", got)
			}
			if tc.info == nil && (got["broker_info_verified"] != false || got["stream_pending"] != float64(-1)) {
				t.Fatal("unknown broker evidence looked clean")
			}
		})
	}
}
