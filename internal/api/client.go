// Package api provides a pure-stdlib HTTPS client for the public LibSentra HTTP API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the production LibSentra API origin.
	DefaultBaseURL = "https://libsentra.com"

	// MaxManifestBytes matches the server's 4 MiB manifest upload limit.
	MaxManifestBytes int64 = 4 << 20

	// MaxArchiveBytes matches the server's 100 MiB private archive upload limit.
	MaxArchiveBytes int64 = 100 << 20

	maxResponseBytes int64 = 16 << 20
	maxRetries             = 2
)

// RateLimit holds quota metadata parsed from X-RateLimit-* response headers.
type RateLimit struct {
	Limit     int   `json:"limit,omitempty"`
	Remaining int   `json:"remaining,omitempty"`
	ResetUnix int64 `json:"reset_unix,omitempty"`
	Present   bool  `json:"present,omitempty"`
}

// APIError represents an HTTP error returned by the LibSentra API.
type APIError struct {
	StatusCode int
	Message    string
	RateLimit  RateLimit
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// IsAuthOrQuota reports whether the error reflects authentication, plan permission,
// or daily quota rejection (HTTP 401, 403, or 429).
func (e *APIError) IsAuthOrQuota() bool {
	return e.StatusCode == http.StatusUnauthorized ||
		e.StatusCode == http.StatusForbidden ||
		e.StatusCode == http.StatusTooManyRequests
}

// Client is a concurrency-safe HTTPS client for the LibSentra API.
type Client struct {
	baseURL    string
	apiKey     string
	userAgent  string
	httpClient *http.Client
	backoff    func(attempt int) time.Duration
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient injects a custom *http.Client (primarily for tests).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithUserAgent overrides the User-Agent string.
func WithUserAgent(ua string) Option {
	return func(c *Client) {
		if strings.TrimSpace(ua) != "" {
			c.userAgent = strings.TrimSpace(ua)
		}
	}
}

// WithBackoff overrides retry sleep duration (primarily for tests).
func WithBackoff(fn func(attempt int) time.Duration) Option {
	return func(c *Client) {
		if fn != nil {
			c.backoff = fn
		}
	}
}

// ValidateBaseURL verifies that baseURL uses HTTPS (or HTTP solely for loopback testing).
func ValidateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return DefaultBaseURL, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid API URL %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	switch scheme {
	case "https":
		return trimmed, nil
	case "http":
		if isLoopbackHost(host) {
			return trimmed, nil
		}
		return "", fmt.Errorf("insecure http:// API URL is only allowed for localhost/127.0.0.1, got %q", u.Host)
	default:
		return "", fmt.Errorf("unsupported API URL scheme %q (expected https)", u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// NewClient constructs a validated LibSentra API client.
func NewClient(baseURL, apiKey, version string, opts ...Option) (*Client, error) {
	cleanURL, err := ValidateBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}
	c := &Client{
		baseURL:   cleanURL,
		apiKey:    strings.TrimSpace(apiKey),
		userAgent: fmt.Sprintf("libsentra-cli/%s (%s/%s)", v, runtime.GOOS, runtime.GOARCH),
		httpClient: &http.Client{
			Timeout: 190 * time.Second,
		},
		backoff: func(attempt int) time.Duration {
			switch attempt {
			case 0:
				return 250 * time.Millisecond
			default:
				return 750 * time.Millisecond
			}
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// Response carries raw JSON alongside parsed headers for a successful API call.
type Response struct {
	StatusCode int
	Body       json.RawMessage
	RateLimit  RateLimit
}

// AccountProfile models GET /api/v1/auth/me.
type AccountProfile struct {
	AccountID     string     `json:"account_id"`
	Email         string     `json:"email"`
	Plan          string     `json:"plan"`
	DailyQuota    int        `json:"daily_quota"`
	EmailVerified bool       `json:"email_verified"`
	CreatedAt     *time.Time `json:"created_at,omitempty"`
}

// ReportFinding models an individual sanitized finding in a package report.
type ReportFinding struct {
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Source      *struct {
		Engine string `json:"engine,omitempty"`
	} `json:"source,omitempty"`
	Scope *struct {
		VirtualPath string `json:"virtual_path,omitempty"`
		Line        int    `json:"line,omitempty"`
	} `json:"scope,omitempty"`
}

// PackageReport models a package analysis report payload.
type PackageReport struct {
	ReportID       string          `json:"report_id,omitempty"`
	PURL           string          `json:"purl,omitempty"`
	Ecosystem      string          `json:"ecosystem,omitempty"`
	Verdict        string          `json:"verdict"`
	Coverage       string          `json:"coverage,omitempty"`
	ConfidenceBand string          `json:"confidence_band,omitempty"`
	PolicyDecision string          `json:"policy_decision,omitempty"`
	ArchiveSHA256  string          `json:"archive_sha256,omitempty"`
	Evidence       []ReportFinding `json:"evidence,omitempty"`
}

// LookupResult models GET /api/v1/lookup and POST /api/v1/scans.
type LookupResult struct {
	Status           string         `json:"status"`
	PURL             string         `json:"purl"`
	QueuedForBacklog bool           `json:"queued_for_backlog,omitempty"`
	Report           *PackageReport `json:"report,omitempty"`
}

// DependencyFinding models a finding summary within a batch manifest report.
type DependencyFinding struct {
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Location    string `json:"location,omitempty"`
}

// DependencyResult models one dependency row returned by POST /api/v1/batch/manifest.
type DependencyResult struct {
	PURL             string              `json:"purl"`
	Ecosystem        string              `json:"ecosystem"`
	Status           string              `json:"status"`
	QueuedForBacklog bool                `json:"queued_for_backlog,omitempty"`
	ReportID         string              `json:"report_id,omitempty"`
	Verdict          string              `json:"verdict,omitempty"`
	Coverage         string              `json:"coverage,omitempty"`
	ConfidenceBand   string              `json:"confidence_band,omitempty"`
	PolicyDecision   string              `json:"policy_decision,omitempty"`
	EvidenceCount    int                 `json:"evidence_count"`
	Findings         []DependencyFinding `json:"findings,omitempty"`
}

// BatchSummary models the summary object returned by POST /api/v1/batch/manifest.
type BatchSummary struct {
	TotalDependencies int    `json:"total_dependencies"`
	Analyzed          int    `json:"analyzed"`
	NotAnalyzed       int    `json:"not_analyzed"`
	QueuedForBacklog  int    `json:"queued_for_backlog"`
	Clean             int    `json:"clean"`
	Suspicious        int    `json:"suspicious"`
	Malicious         int    `json:"malicious"`
	Inconclusive      int    `json:"inconclusive"`
	Error             int    `json:"error"`
	HighestVerdict    string `json:"highest_verdict,omitempty"`
	OverallPolicy     string `json:"overall_policy"`
}

// BatchScanResult models POST /api/v1/batch/manifest?format=json.
type BatchScanResult struct {
	SchemaVersion string             `json:"schema_version"`
	GeneratedAt   time.Time          `json:"generated_at"`
	Filename      string             `json:"filename"`
	ManifestType  string             `json:"manifest_type"`
	Authenticated bool               `json:"authenticated"`
	SkippedLines  int                `json:"skipped_lines,omitempty"`
	Truncated     bool               `json:"truncated,omitempty"`
	Summary       BatchSummary       `json:"summary"`
	Dependencies  []DependencyResult `json:"dependencies"`
}

// DiffFinding models an added or removed finding in GET /api/v1/diff.
type DiffFinding struct {
	CheckLayer  string `json:"check_layer"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description"`
}

// DiffResult models GET /api/v1/diff.
type DiffResult struct {
	Status             string        `json:"status"`
	PackageKey         string        `json:"package_key"`
	FromPURL           string        `json:"from_purl"`
	ToPURL             string        `json:"to_purl"`
	FromAnalyzed       bool          `json:"from_analyzed"`
	ToAnalyzed         bool          `json:"to_analyzed"`
	FromQueued         bool          `json:"from_queued,omitempty"`
	ToQueued           bool          `json:"to_queued,omitempty"`
	FromVerdict        string        `json:"from_verdict,omitempty"`
	ToVerdict          string        `json:"to_verdict,omitempty"`
	FromPolicy         string        `json:"from_policy,omitempty"`
	ToPolicy           string        `json:"to_policy,omitempty"`
	FileCountDelta     int           `json:"file_count_delta,omitempty"`
	ExpandedBytesDelta int64         `json:"expanded_bytes_delta,omitempty"`
	VerdictEscalated   bool          `json:"verdict_escalated,omitempty"`
	RiskChanged        bool          `json:"risk_changed,omitempty"`
	Summary            string        `json:"summary,omitempty"`
	AddedFindings      []DiffFinding `json:"added_findings,omitempty"`
	RemovedFindings    []DiffFinding `json:"removed_findings,omitempty"`
}

// Me calls GET /api/v1/auth/me.
func (c *Client) Me(ctx context.Context) (AccountProfile, Response, error) {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/auth/me", "", nil)
	if err != nil {
		return AccountProfile{}, Response{}, err
	}
	var prof AccountProfile
	if err := json.Unmarshal(resp.Body, &prof); err != nil {
		return AccountProfile{}, resp, fmt.Errorf("decode account profile: %w", err)
	}
	return prof, resp, nil
}

// Lookup calls GET /api/v1/lookup?purl=...
func (c *Client) Lookup(ctx context.Context, purl string) (LookupResult, Response, error) {
	path := "/api/v1/lookup?purl=" + url.QueryEscape(strings.TrimSpace(purl))
	resp, err := c.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return LookupResult{}, Response{}, err
	}
	var out LookupResult
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return LookupResult{}, resp, fmt.Errorf("decode lookup response: %w", err)
	}
	return out, resp, nil
}

// Scan calls POST /api/v1/scans for a single PURL.
func (c *Client) Scan(ctx context.Context, purl string) (PackageReport, Response, error) {
	payload, err := json.Marshal(map[string]string{"purl": strings.TrimSpace(purl)})
	if err != nil {
		return PackageReport{}, Response{}, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/api/v1/scans", "application/json", bytes.NewReader(payload))
	if err != nil {
		return PackageReport{}, Response{}, err
	}
	// /api/v1/scans may return either a direct report object or a lookup-style wrapper.
	var wrapper struct {
		Status string         `json:"status"`
		Report *PackageReport `json:"report"`
	}
	if err := json.Unmarshal(resp.Body, &wrapper); err == nil && wrapper.Report != nil {
		return *wrapper.Report, resp, nil
	}
	var rep PackageReport
	if err := json.Unmarshal(resp.Body, &rep); err != nil {
		return PackageReport{}, resp, fmt.Errorf("decode scan response: %w", err)
	}
	return rep, resp, nil
}

// ScanManifest calls POST /api/v1/batch/manifest?filename=...&format=json|sarif.
func (c *Client) ScanManifest(ctx context.Context, filename string, format string, body []byte) (Response, error) {
	if int64(len(body)) > MaxManifestBytes {
		return Response{}, fmt.Errorf("manifest %q exceeds %d MiB limit", filename, MaxManifestBytes>>20)
	}
	fmtParam := strings.ToLower(strings.TrimSpace(format))
	if fmtParam != "sarif" {
		fmtParam = "json"
	}
	path := fmt.Sprintf("/api/v1/batch/manifest?filename=%s&format=%s",
		url.QueryEscape(filename), url.QueryEscape(fmtParam),
	)
	return c.do(ctx, http.MethodPost, path, "application/octet-stream", bytes.NewReader(body))
}

// Diff calls GET /api/v1/diff?from=...&to=...
func (c *Client) Diff(ctx context.Context, fromPURL, toPURL string) (DiffResult, Response, error) {
	path := "/api/v1/diff?from=" + url.QueryEscape(strings.TrimSpace(fromPURL)) +
		"&to=" + url.QueryEscape(strings.TrimSpace(toPURL))
	resp, err := c.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return DiffResult{}, Response{}, err
	}
	var out DiffResult
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return DiffResult{}, resp, fmt.Errorf("decode diff response: %w", err)
	}
	return out, resp, nil
}

// UploadArchive calls POST /api/v1/uploads/analyze for a private package archive.
func (c *Client) UploadArchive(ctx context.Context, eco, name, version, filename string, r io.ReadSeeker) (PackageReport, Response, error) {
	path := fmt.Sprintf("/api/v1/uploads/analyze?ecosystem=%s&name=%s&version=%s&filename=%s",
		url.QueryEscape(eco), url.QueryEscape(name), url.QueryEscape(version), url.QueryEscape(filename),
	)
	resp, err := c.do(ctx, http.MethodPost, path, "application/octet-stream", r)
	if err != nil {
		return PackageReport{}, Response{}, err
	}
	var rep PackageReport
	if err := json.Unmarshal(resp.Body, &rep); err != nil {
		return PackageReport{}, resp, fmt.Errorf("decode upload report: %w", err)
	}
	return rep, resp, nil
}

// WatchlistsList calls GET /api/v1/watchlists.
func (c *Client) WatchlistsList(ctx context.Context) (Response, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/watchlists", "", nil)
}

// WatchlistAdd calls POST /api/v1/watchlists.
func (c *Client) WatchlistAdd(ctx context.Context, eco, pkgName, webhookURL string) (Response, error) {
	payload, err := json.Marshal(map[string]string{
		"ecosystem":    strings.TrimSpace(eco),
		"package_name": strings.TrimSpace(pkgName),
		"webhook_url":  strings.TrimSpace(webhookURL),
	})
	if err != nil {
		return Response{}, err
	}
	return c.do(ctx, http.MethodPost, "/api/v1/watchlists", "application/json", bytes.NewReader(payload))
}

// WatchlistDelete calls DELETE /api/v1/watchlists?watchlist_id=...
func (c *Client) WatchlistDelete(ctx context.Context, id string) (Response, error) {
	path := "/api/v1/watchlists?watchlist_id=" + url.QueryEscape(strings.TrimSpace(id))
	return c.do(ctx, http.MethodDelete, path, "", nil)
}

// WatchlistAlerts calls GET /api/v1/watchlists/alerts.
func (c *Client) WatchlistAlerts(ctx context.Context) (Response, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/watchlists/alerts", "", nil)
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body io.ReadSeeker) (Response, error) {
	target := c.baseURL + path

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if body != nil {
			if _, err := body.Seek(0, io.SeekStart); err != nil {
				return Response{}, fmt.Errorf("rewind request body: %w", err)
			}
		}

		var bodyReader io.Reader
		if body != nil {
			bodyReader = body
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
		if err != nil {
			return Response{}, fmt.Errorf("build request: %w", err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt < maxRetries && isTransientTransportError(err) && ctx.Err() == nil {
				if sleepErr := sleepCtx(ctx, c.backoff(attempt)); sleepErr != nil {
					return Response{}, sleepErr
				}
				continue
			}
			return Response{}, fmt.Errorf("request failed: %w", err)
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return Response{}, fmt.Errorf("read response: %w", readErr)
		}

		rl := parseRateLimit(resp.Header)
		if attempt < maxRetries && isRetryableStatus(resp.StatusCode) && ctx.Err() == nil {
			if sleepErr := sleepCtx(ctx, c.backoff(attempt)); sleepErr != nil {
				return Response{}, sleepErr
			}
			continue
		}

		if resp.StatusCode >= 400 {
			return Response{}, &APIError{
				StatusCode: resp.StatusCode,
				Message:    extractErrorMessage(raw),
				RateLimit:  rl,
			}
		}

		return Response{
			StatusCode: resp.StatusCode,
			Body:       json.RawMessage(raw),
			RateLimit:  rl,
		}, nil
	}

	return Response{}, errors.New("request failed after retries")
}

func isRetryableStatus(code int) bool {
	return code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func isTransientTransportError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func parseRateLimit(h http.Header) RateLimit {
	var rl RateLimit
	if v, err := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Limit"))); err == nil {
		rl.Limit = v
		rl.Present = true
	}
	if v, err := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Remaining"))); err == nil {
		rl.Remaining = v
		rl.Present = true
	}
	if v, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
		rl.ResetUnix = v
		rl.Present = true
	}
	return rl
}

func extractErrorMessage(raw []byte) string {
	var doc struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		if msg := strings.TrimSpace(doc.Error); msg != "" {
			return msg
		}
		if msg := strings.TrimSpace(doc.Message); msg != "" {
			return msg
		}
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) > 200 {
		trimmed = trimmed[:200] + "..."
	}
	return trimmed
}
