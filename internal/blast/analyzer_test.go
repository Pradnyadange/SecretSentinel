package blast

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zricethezav/gitleaks/v8/audit"
)

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestBlastAnalyzer_MultiFileAndMultiBranch(t *testing.T) {
	tmpDir := t.TempDir()

	// Synthetic fake token clearly marked as a test fixture.
	fakeSecret := "TEST_FIXTURE_FAKE_TOKEN_9988776655"
	masked := audit.MaskSecret(fakeSecret)

	// Initialize temporary git repository.
	runTestGit(t, tmpDir, "init")
	runTestGit(t, tmpDir, "config", "user.name", "Test User")
	runTestGit(t, tmpDir, "config", "user.email", "test@example.com")

	// Create files referencing the derived env var (GITHUB_PAT).
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("GITHUB_PAT="+fakeSecret+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "Dockerfile"), []byte("FROM alpine:3.19\nENV GITHUB_PAT=placeholder\n"), 0644); err != nil {
		t.Fatal(err)
	}
	wfDir := filepath.Join(tmpDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("env:\n  GITHUB_PAT: ${{ secrets.GITHUB_PAT }}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "main.go"), []byte("package main\nimport \"os\"\nvar _ = os.Getenv(\"GITHUB_PAT\")\n"), 0644); err != nil {
		t.Fatal(err)
	}

	runTestGit(t, tmpDir, "add", ".")
	runTestGit(t, tmpDir, "commit", "-m", "initial commit with test fixture")

	// Create a second branch and a tag to simulate multi-branch/tagged exposure.
	runTestGit(t, tmpDir, "checkout", "-b", "release/v1")
	runTestGit(t, tmpDir, "tag", "v1.0.0")

	finding := audit.EnrichedFinding{
		Fingerprint:  "fp-test-1",
		RuleID:       "github-pat",
		File:         ".env",
		StartLine:    1,
		EndLine:      1,
		MaskedSecret: masked,
		SecretLength: len(fakeSecret),
		RawSecret:    fakeSecret,
		RiskScore:    60,
	}

	res, err := AnalyzeFinding(tmpDir, finding)
	if err != nil {
		t.Fatalf("AnalyzeFinding failed: %v", err)
	}

	if res.GitLineage.ExposureScope != ScopeMultiBranch {
		t.Errorf("expected ExposureScope %q, got %q", ScopeMultiBranch, res.GitLineage.ExposureScope)
	}
	if res.GitLineage.CommitCount < 1 {
		t.Errorf("expected CommitCount >= 1, got %d", res.GitLineage.CommitCount)
	}
	if len(res.DownstreamRefs) < 3 {
		t.Errorf("expected at least 3 downstream refs, got %d", len(res.DownstreamRefs))
	}
	if res.BlastMultiplier <= 1.0 {
		t.Errorf("expected BlastMultiplier > 1.0, got %f", res.BlastMultiplier)
	}

	// Verify zero raw secret leakage in JSON and Markdown/Mermaid outputs.
	jsonBytes, err := RenderJSON([]BlastResult{res})
	if err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	if strings.Contains(string(jsonBytes), fakeSecret) {
		t.Fatal("raw fake secret leaked into JSON output")
	}

	md := RenderMarkdownSection([]BlastResult{res})
	if strings.Contains(md, fakeSecret) {
		t.Fatal("raw fake secret leaked into Markdown/Mermaid output")
	}
	if !strings.Contains(md, "```mermaid") {
		t.Error("expected Mermaid diagram in Markdown output")
	}
}
