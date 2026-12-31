package ownerreview

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestOwnerReviewRPCErrorRedaction(t *testing.T) {
	const private = "synthetic backend detail must not leave the Gateway"
	cases := []struct {
		code, expected codes.Code
		httpStatus     int
		httpCategory   string
	}{
		{codes.Unauthenticated, codes.Unauthenticated, http.StatusUnauthorized, "unauthenticated"},
		{codes.PermissionDenied, codes.PermissionDenied, http.StatusForbidden, "review_denied"},
		{codes.InvalidArgument, codes.PermissionDenied, http.StatusForbidden, "review_denied"},
		{codes.ResourceExhausted, codes.ResourceExhausted, http.StatusTooManyRequests, "rate_limited"},
		{codes.Internal, codes.Unavailable, http.StatusServiceUnavailable, "review_unavailable"},
		{codes.Unavailable, codes.Unavailable, http.StatusServiceUnavailable, "review_unavailable"},
		{codes.DeadlineExceeded, codes.Unavailable, http.StatusServiceUnavailable, "review_unavailable"},
		{codes.Canceled, codes.Unavailable, http.StatusServiceUnavailable, "review_unavailable"},
		{codes.NotFound, codes.Unavailable, http.StatusServiceUnavailable, "review_unavailable"},
		{codes.Unknown, codes.Unavailable, http.StatusServiceUnavailable, "review_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.code.String(), func(t *testing.T) {
			remote, err := status.New(tc.code, private).WithDetails(wrapperspb.String(private))
			require.NoError(t, err)
			for _, input := range []error{remote.Err(), fmt.Errorf("%s: %w", private, remote.Err())} {
				mapped := rpcError(input)
				require.Equal(t, tc.expected, status.Code(mapped))
				require.NotContains(t, mapped.Error(), private)
				require.Empty(t, status.Convert(mapped).Details())
				// The HTTP adapter is also safe even if a future private backend returns
				// a wrapped remote error rather than the sanitized RPC client result.
				for _, backendErr := range []error{input, mapped} {
					recorder := httptest.NewRecorder()
					backendError(recorder, backendErr)
					require.Equal(t, tc.httpStatus, recorder.Code)
					require.Contains(t, recorder.Body.String(), tc.httpCategory)
					require.NotContains(t, recorder.Body.String(), private)
				}
			}
		})
	}
	recorder := httptest.NewRecorder()
	backendError(recorder, errors.New(private))
	require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	require.Contains(t, recorder.Body.String(), "review_unavailable")
	require.NotContains(t, recorder.Body.String(), private)
	require.Equal(t, codes.PermissionDenied, status.Code(rpcDenied()))
	require.Equal(t, codes.Unavailable, status.Code(rpcUnavailable()))
}
