package waf_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AlexandrKhromov2005/vault-chat/internal/gateway/waf"
)

// unlimited measures inspection alone: the benchmarks send from one address.
func unlimited(b *testing.B) *waf.Firewall {
	firewall, err := waf.NewWithLimits(waf.Block, slog.New(slog.DiscardHandler), 64, time.Second, time.Hour, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	return firewall
}

func benchmark(b *testing.B, build func() *http.Request) {
	firewall := unlimited(b)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := firewall.Middleware(next)
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, build())
		if rec.Code != http.StatusNoContent {
			b.Fatalf("status %d", rec.Code)
		}
	}
}

// BenchmarkAPIRequest is a typical authenticated API call.
func BenchmarkAPIRequest(b *testing.B) {
	benchmark(b, func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10/api/v1/rooms/"+room+"/messages?after=120&limit=100", nil)
		r.Header.Set("User-Agent", "okhttp/4.12.0")
		r.Header.Set("Accept-Encoding", "gzip")
		r.Header.Set("Authorization", "Bearer eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwYjFkN2E0ZSJ9.c2lnbmF0dXJl")
		return r
	})
}

// BenchmarkHeaders: the cost grows with the header bytes a client sends,
// which the server bounds (docs/gateway/waf.md).
func BenchmarkHeaders(b *testing.B) {
	for _, shape := range []struct{ count, size int }{{2, 8 << 10}, {16, 1 << 10}, {64, 256}, {4, 8 << 10}, {128, 8 << 10}} {
		b.Run(fmt.Sprintf("%dx%d", shape.count, shape.size), func(b *testing.B) {
			value := strings.Repeat("a", shape.size)
			benchmark(b, func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10/api/v1/rooms", nil)
				r.Header.Set("User-Agent", "okhttp/4.12.0")
				for i := range shape.count {
					r.Header.Set(fmt.Sprintf("X-Filler-%d", i), value)
				}
				return r
			})
		})
	}
}

// benchmarkAny accepts any status: some shapes are rejected.
func benchmarkAny(b *testing.B, build func() *http.Request) {
	firewall := unlimited(b)
	status := 0
	handler := firewall.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, build())
		status = rec.Code
	}
	b.ReportMetric(float64(status), "status")
}
