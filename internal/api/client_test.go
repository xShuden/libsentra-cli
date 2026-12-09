package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateBaseURL(t *testing.T) {
	if u, err := ValidateBaseURL(""); err != nil || u != DefaultBaseURL {
		t.Fatalf("empty base URL = (%q, %v), want %q", u, err, DefaultBaseURL)
	}
	if u, err := ValidateBaseURL("https://libsentra.com/"); err != nil || u != "https://libsentra.com" {
		t.Fatalf("https base URL = (%q, %v)", u, err)
	}
	for _, local := range []string{"http://localhost:8080", "http://127.0.0.1:9000", "http://[::1]:8080"} {
		if _, err := ValidateBaseURL(local); err != nil {
			t.Fatalf("expected loopback %q allowed, got %v", local, err)
		}
	}
	for _, bad := range []string{"http://libsentra.com", "http://example.org", "ftp://libsentra.com", "not-a-url"} {
		if _, err := ValidateBaseURL(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestClientAuthHeadersRateLimitAndRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer ls_live_secret_token" {
			t.Fatalf("Authorization = %q, want Bearer token", got)
		}
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "libsentra-cli/1.2.3") {
			t.Fatalf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporary overload"}`))
			return
		}
		w.Header().Set("X-RateLimit-Limit", "50")
		w.Header().Set("X-RateLimit-Remaining", "49")
		w.Header().Set("X-RateLimit-Reset", "1796803200")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"analyzed","purl":"pkg:npm/lodash@4.17.21","report":{"verdict":"NO_MALWARE_DETECTED","policy_decision":"ALLOW"}}`))
	}))
	defer srv.Close()

	cli, err := NewClient(srv.URL, "ls_live_secret_token", "1.2.3", WithBackoff(func(int) time.Duration {
		return 0
	}))
	if err != nil {
		t.Fatal(err)
	}

	res, meta, err := cli.Lookup(context.Background(), "pkg:npm/lodash@4.17.21")
	if err != nil {
		t.Fatalf("Lookup failed: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 (1 retry after 503)", calls.Load())
	}
	if res.Status != "analyzed" || res.Report == nil || res.Report.Verdict != "NO_MALWARE_DETECTED" {
		t.Fatalf("unexpected LookupResult: %+v", res)
	}
	if !meta.RateLimit.Present || meta.RateLimit.Limit != 50 || meta.RateLimit.Remaining != 49 {
		t.Fatalf("unexpected RateLimit: %+v", meta.RateLimit)
	}
}

func TestClientDoesNotRetryAuthOrQuotaErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-RateLimit-Limit", "50")
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"daily quota exceeded"}`))
	}))
	defer srv.Close()

	cli, err := NewClient(srv.URL, "ls_live_key", "1.0.0", WithBackoff(func(int) time.Duration {
		return 0
	}))
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = cli.Lookup(context.Background(), "pkg:npm/lodash@4.17.21")
	if err == nil {
		t.Fatal("expected 429 error")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !apiErr.IsAuthOrQuota() || apiErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("429 should not be retried, calls = %d", calls.Load())
	}
	if strings.Contains(err.Error(), "ls_live_key") {
		t.Fatal("API key must never appear in error output")
	}
}
