package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zricethezav/gitleaks/v8/audit"
)

func TestOverrideAndBaselineExport(t *testing.T) {
	srv := NewServer("")
	handler := srv.Handler()

	// 1. Override a finding verdict
	body := `{"fingerprint":"fp-123","file":"terraform/main.tf","rule_id":"generic-api-key","verdict":"likely_false_positive"}`
	req := httptest.NewRequest(http.MethodPost, "/api/findings/override", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Export baseline
	reqBase := httptest.NewRequest(http.MethodGet, "/api/baseline", nil)
	recBase := httptest.NewRecorder()
	handler.ServeHTTP(recBase, reqBase)

	if recBase.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recBase.Code)
	}
	var baseline BaselineFile
	if err := json.Unmarshal(recBase.Body.Bytes(), &baseline); err != nil {
		t.Fatalf("unmarshal baseline: %v", err)
	}
	if len(baseline.Overrides) != 1 || baseline.Overrides[0].Verdict != "likely_false_positive" {
		t.Fatalf("unexpected baseline overrides: %+v", baseline.Overrides)
	}
}

func TestMaskedExports_SARIFAndPlaybook(t *testing.T) {
	srv := NewServer("")
	handler := srv.Handler()

	rawFake := "RAW_SECRET_DO_NOT_LEAK_999"
	payload := exportRequest{
		Format:   "sarif",
		RepoName: "Pradnyadange/AIgit",
		Findings: []audit.EnrichedFinding{
			{
				Fingerprint:  "fp-1",
				RuleID:       "generic-api-key",
				File:         "terraform/main.tf",
				StartLine:    201,
				MaskedSecret: "fsap****71",
				RawSecret:    rawFake,
				RiskScore:    60,
				RiskLevel:    "high",
				RiskImpact:   "Exposure of sensitive credentials",
				Triage:       &audit.Triage{Verdict: "needs_review", Source: "heuristic"},
			},
		},
	}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/export", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	out := rec.Body.String()
	if strings.Contains(out, rawFake) {
		t.Fatal("raw secret leaked in SARIF export")
	}
	if !strings.Contains(out, "fsap****71") || !strings.Contains(out, "2.1.0") {
		t.Fatalf("expected masked secret and SARIF 2.1.0 in output, got: %s", out)
	}
}
