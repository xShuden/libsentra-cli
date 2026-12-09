package policy

import (
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func TestCheckBatchWithIgnoreAndThresholds(t *testing.T) {
	batch := api.BatchScanResult{
		Summary: api.BatchSummary{Suspicious: 1, HighestVerdict: "SUSPICIOUS"},
		Dependencies: []api.DependencyResult{
			{PURL: "pkg:npm/safe@1.0.0", Verdict: "NO_MALWARE_DETECTED"},
			{PURL: "pkg:pypi/noisy@2.0.0", Verdict: "SUSPICIOUS"},
		},
	}

	if CheckBatch(batch, ThresholdMalicious, nil) {
		t.Fatal("malicious threshold must allow suspicious-only batch")
	}
	if !CheckBatch(batch, ThresholdSuspicious, nil) {
		t.Fatal("suspicious threshold must fail suspicious batch")
	}
	if CheckBatch(batch, ThresholdSuspicious, NewIgnoreSet([]string{"pkg:pypi/noisy@2.0.0"})) {
		t.Fatal("ignored PURL must allow batch")
	}
	if CheckBatch(batch, ThresholdNone, nil) {
		t.Fatal("none threshold must always pass")
	}
}

func TestCheckDiffAndSARIF(t *testing.T) {
	d := api.DiffResult{
		ToPURL:           "pkg:npm/foo@1.1.0",
		ToVerdict:        "SUSPICIOUS",
		VerdictEscalated: true,
	}
	if !CheckDiff(d, true, ThresholdMalicious, nil) {
		t.Fatal("expected CheckDiff to fail when failOnEscalation=true")
	}
	if CheckDiff(d, false, ThresholdMalicious, nil) {
		t.Fatal("expected CheckDiff to pass when failOnEscalation=false and verdict is SUSPICIOUS")
	}

	sarif := []byte(`{"runs":[{"results":[{"ruleId":"libsentra/malicious-package","level":"error","properties":{"purl":"pkg:npm/evil@1.0.0","verdict":"MALICIOUS"}}]}]}`)
	if !CheckSARIF(sarif, ThresholdMalicious, nil) {
		t.Fatal("expected CheckSARIF to fail on malicious SARIF result")
	}
	if CheckSARIF(sarif, ThresholdMalicious, NewIgnoreSet([]string{"pkg:npm/evil@1.0.0"})) {
		t.Fatal("expected ignored SARIF result to pass")
	}
}
