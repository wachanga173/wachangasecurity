package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// This file covers doJSON's HTTP layer error classification.
//
// Why separate test: each channel adapter only handles its own platform business
// error codes (DingTalk errcode, Feishu code, Telegram ok field), while the
// **HTTP layer** classification is done uniformly by doJSON. These are two
// independent lines of defense. Without this layer, a 503 from a transit gateway
// would be treated as permanent failure and retry abandoned; while a 403 would
// be treated as retryable, wasting three backoff rounds.

func replyServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDoJSONClassifiesHTTPStatus(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		permanent bool
	}{
		{"200 success not error", 200, false},
		{"429 rate limit retryable", 429, false},
		{"408 request timeout retryable", 408, false},
		{"500 server error retryable", 500, false},
		{"502 bad gateway retryable", 502, false},
		{"503 service unavailable retryable", 503, false},
		{"400 bad request permanent failure", 400, true},
		{"401 auth failure permanent failure", 401, true},
		{"403 forbidden permanent failure", 403, true},
		{"404 not found permanent failure", 404, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, tc.status, `{"detail":"upstream says no"}`)
			_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
			if tc.status < 300 {
				if err != nil {
					t.Fatalf("2xx should not error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("non-2xx should error")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("HTTP %d permanent classification wrong: expected %v got %v (%v)",
					tc.status, tc.permanent, got, err)
			}
			// Status code must appear in error, else user can't tell if misconfig or peer down.
			// Assert number not Go's English StatusText: this package's messages are
			// in English (consistent with rest of project), number is language-
			// independent, stably assertable.
			if !strings.Contains(err.Error(), strconv.Itoa(tc.status)) {
				t.Errorf("error should include HTTP status code %d, got %v", tc.status, err)
			}
		})
	}
}

// TestDoJSONIncludesResponseSnippet covers snippet: peer's error description
// must come back, else user only knows "failed" not WHY peer rejected.
func TestDoJSONIncludesResponseSnippet(t *testing.T) {
	srv := replyServer(t, 400, `{"error":"invalid webhook token"}`)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("should error")
	}
	if !strings.Contains(err.Error(), "invalid webhook token") {
		t.Errorf("error should include peer's description, got %v", err)
	}
}

// TestDoJSONSnippetIsSingleLineAndBounded constrains snippet shape: peer
// response goes raw into last_error column and frontend table; multiline/overlong
// breaks layout and payload.
func TestDoJSONSnippetIsSingleLineAndBounded(t *testing.T) {
	// Response with newlines, tabs, and 5000-char overlong content.
	long := strings.Repeat("x", 5000)
	srv := replyServer(t, 500, "line1\nline2\r\n\tline3 "+long)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("should error")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\r\n\t") {
		t.Errorf("error should be compressed to single line, got %q", msg)
	}
	// snippet cap 200 chars + fixed prefix, total must be far less than raw response.
	if len(msg) > 400 {
		t.Errorf("error too long (%d bytes), should be truncated by snippet: %q", len(msg), msg)
	}
}

// TestDoJSONRejectsOversizedResponse confirms read has upper bound: peer
// returning huge content on error must not read entire response into memory
// (every delivery stores a last_error in history).
func TestDoJSONRejectsOversizedResponse(t *testing.T) {
	huge := strings.Repeat("A", 1<<20) // 1 MiB
	srv := replyServer(t, 400, huge)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("should error")
	}
	if len(err.Error()) > 400 {
		t.Errorf("oversized response should be length-limited read and truncated, error length %d", len(err.Error()))
	}
}