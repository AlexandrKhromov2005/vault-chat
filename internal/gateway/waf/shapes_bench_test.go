package waf_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fill repeats unit until the result is about budget bytes.
func fill(unit func(i int) string) string {
	var b strings.Builder
	for i := 0; b.Len() < budget; i++ {
		b.WriteString(unit(i))
	}
	return b.String()
}

const budget = 11 << 10

var shapes = map[string]func() *http.Request{
	"baseline": func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10/api/v1/rooms", nil)
		r.Header.Set("User-Agent", "okhttp/4.12.0")
		return r
	},
	"one header": func() *http.Request {
		r := shapesBase("/api/v1/rooms")
		r.Header.Set("X-Filler", strings.Repeat("a", budget))
		return r
	},
	"empty args": func() *http.Request {
		return shapesBase("/api/v1/users?" + fill(func(int) string { return "a&" }))
	},
	"named args": func() *http.Request {
		return shapesBase("/api/v1/users?" + fill(func(i int) string { return fmt.Sprintf("a%d=b&", i) }))
	},
	"64 long args": func() *http.Request {
		return shapesBase("/api/v1/users?" + fill(func(i int) string { return fmt.Sprintf("a%d=%s&", i, strings.Repeat("b", budget/64-8)) }))
	},
	"cookies": func() *http.Request {
		r := shapesBase("/api/v1/rooms")
		r.Header.Set("Cookie", fill(func(i int) string { return fmt.Sprintf("c%d=v; ", i) }))
		return r
	},
	"small headers": func() *http.Request {
		r := shapesBase("/api/v1/rooms")
		for i := range budget / 8 {
			r.Header.Set(fmt.Sprintf("X%d", i), "a")
		}
		return r
	},
	"encoded query": func() *http.Request {
		return shapesBase("/api/v1/users?q=" + strings.Repeat("%41", budget/3))
	},
	"double encoded query": func() *http.Request {
		return shapesBase("/api/v1/users?q=" + strings.Repeat("%2541", budget/5))
	},
	"encoded path": func() *http.Request {
		return shapesBase("/api/v1/" + strings.Repeat("%41", budget/3))
	},
}

func shapesBase(target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://203.0.113.10"+target, nil)
	r.Header.Set("User-Agent", "okhttp/4.12.0")
	return r
}

func BenchmarkShapes(b *testing.B) {
	for name, build := range shapes {
		b.Run(strings.ReplaceAll(name, " ", "_"), func(b *testing.B) {
			benchmarkAny(b, build)
		})
	}
}
