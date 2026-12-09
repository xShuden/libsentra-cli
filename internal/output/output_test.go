package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func TestRenderBatchTableAndMarkdown(t *testing.T) {
	items := []BatchReportItem{
		{
			Path: "package-lock.json",
			Result: api.BatchScanResult{
				Summary: api.BatchSummary{
					TotalDependencies: 2,
					Analyzed:          2,
					Clean:             1,
					Malicious:         1,
					OverallPolicy:     "BLOCK",
				},
				Dependencies: []api.DependencyResult{
					{PURL: "pkg:npm/lodash@4.17.21", Verdict: "NO_MALWARE_DETECTED", PolicyDecision: "ALLOW"},
					{
						PURL:           "pkg:npm/evil-pkg@1.0.0",
						Verdict:        "MALICIOUS",
						PolicyDecision: "BLOCK",
						Findings:       []api.DependencyFinding{{Severity: "critical", Description: "Exfiltrates credentials on install"}},
					},
				},
			},
		},
	}

	var tb bytes.Buffer
	if err := RenderBatchReports(&tb, items, FormatTable, api.RateLimit{Limit: 50, Remaining: 48, Present: true}); err != nil {
		t.Fatalf("RenderBatchReports(table) failed: %v", err)
	}
	if !strings.Contains(tb.String(), "package-lock.json") || !strings.Contains(tb.String(), "[Malicious] pkg:npm/evil-pkg@1.0.0") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}

	var md bytes.Buffer
	if err := RenderBatchReports(&md, items, FormatMarkdown, api.RateLimit{}); err != nil {
		t.Fatalf("RenderBatchReports(markdown) failed: %v", err)
	}
	if !strings.Contains(md.String(), "| `package-lock.json` | 2 | 1 | 0 | 1 | 0 | BLOCK |") {
		t.Fatalf("unexpected markdown output:\n%s", md.String())
	}
}

func TestMergeSARIF(t *testing.T) {
	a := []byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[{"ruleId":"libsentra/malicious-package"}]}]}`)
	b := []byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[]}]}`)
	merged, err := MergeSARIF([][]byte{a, b})
	if err != nil {
		t.Fatalf("MergeSARIF failed: %v", err)
	}
	var doc struct {
		Runs []json.RawMessage `json:"runs"`
	}
	if err := json.Unmarshal(merged, &doc); err != nil {
		t.Fatalf("invalid merged SARIF JSON: %v", err)
	}
	if len(doc.Runs) != 2 {
		t.Fatalf("merged runs = %d, want 2", len(doc.Runs))
	}
}
