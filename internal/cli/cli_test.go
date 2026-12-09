package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func testFactory(u string) clientFactory {
	return func(baseURL, apiKey, version string) (*api.Client, error) {
		return api.NewClient(u, apiKey, version)
	}
}

func TestScanDirectoryAndPolicyExitCodes(t *testing.T) {
	work := t.TempDir()
	lockPath := filepath.Join(work, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(`{"name":"demo","lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/batch/manifest" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ls_live_test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("format") == "sarif" {
			_, _ = w.Write([]byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[{"ruleId":"libsentra/malicious-package","level":"error","properties":{"purl":"pkg:npm/evil@1.0.0","verdict":"MALICIOUS"}}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"filename":"package-lock.json","summary":{"total_dependencies":1,"analyzed":1,"malicious":1,"highest_verdict":"MALICIOUS","overall_policy":"BLOCK"},"dependencies":[{"purl":"pkg:npm/evil@1.0.0","ecosystem":"npm","status":"analyzed","verdict":"MALICIOUS","policy_decision":"BLOCK"}]}`))
	}))
	defer srv.Close()

	// Unauthenticated / invalid token returns ExitAuthOrQuota (4).
	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"--key", "bad", "scan", work}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitAuthOrQuota {
		t.Fatalf("unauth scan code = %d, want %d (stderr=%s)", code, ExitAuthOrQuota, errBuf.String())
	}

	// Malicious finding with SARIF file output returns ExitPolicyFailed (3) and writes SARIF.
	sarifOut := filepath.Join(t.TempDir(), "libsentra.sarif")
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "scan", "--format", "sarif", "--out", sarifOut, work}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("malicious scan code = %d, want %d (stderr=%s)", code, ExitPolicyFailed, errBuf.String())
	}
	rawSarif, err := os.ReadFile(sarifOut)
	if err != nil || !strings.Contains(string(rawSarif), "libsentra/malicious-package") {
		t.Fatalf("expected SARIF output written to %s, err=%v", sarifOut, err)
	}

	// Config ignore_purls suppresses malicious exit code -> returns ExitOK (0).
	cfgPath := filepath.Join(work, ".libsentra.json")
	cfgRaw, _ := json.Marshal(projectConfig{IgnorePURLs: []string{"pkg:npm/evil@1.0.0"}})
	if err := os.WriteFile(cfgPath, cfgRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--config", cfgPath, "--key", "ls_live_test", "scan", "--format", "markdown", work}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK {
		t.Fatalf("ignored PURL scan code = %d, want %d (stderr=%s)", code, ExitOK, errBuf.String())
	}
	if !strings.Contains(out.String(), "LibSentra Supply-Chain Scan Summary") {
		t.Fatalf("expected markdown output, got:\n%s", out.String())
	}
}

func TestDiffEscalationAndWatchlistComposer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/diff":
			_, _ = w.Write([]byte(`{"status":"compared","from_purl":"pkg:npm/foo@1.0.0","to_purl":"pkg:npm/foo@1.0.1","from_verdict":"NO_MALWARE_DETECTED","to_verdict":"SUSPICIOUS","verdict_escalated":true,"summary":"Escalated"}`))
		case "/api/v1/watchlists":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["ecosystem"] != "composer" {
				t.Fatalf("watchlist ecosystem = %q, want composer", body["ecosystem"])
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"created"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"--key", "ls_live_test", "diff", "--fail-on-escalation", "pkg:npm/foo@1.0.0", "pkg:npm/foo@1.0.1"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("diff escalation code = %d, want %d (stderr=%s)", code, ExitPolicyFailed, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "watchlist", "add", "php", "symfony/console", "https://hooks.example/wl"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK {
		t.Fatalf("watchlist add php code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
}
