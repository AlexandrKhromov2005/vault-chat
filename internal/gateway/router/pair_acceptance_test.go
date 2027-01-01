package router_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRouter_PrivatePairAcceptancePathsAreNotMounted(t *testing.T) {
	f := newFixture(t)
	for _, operation := range []string{"take", "publish", "read", "ack", "owner-manifest-status"} {
		for _, suffix := range []string{"", "/challenge"} {
			path := "/pair-delivery/" + operation + suffix
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer synthetic-test-token")
			rec := f.serve(req)
			require.Equal(t, http.StatusNotFound, rec.Code, path)
			require.JSONEq(t, `{"error":{"code":"not_found","message":"route not found"}}`, rec.Body.String())
		}
	}
}
