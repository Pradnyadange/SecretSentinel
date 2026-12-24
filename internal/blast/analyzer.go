package blast

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zricethezav/gitleaks/v8/audit"
)

// ExposureScope classifies how widely a secret has propagated in git history.
type ExposureScope string

const (
	ScopeLocalOnly       ExposureScope = "local-only"
	ScopeBranchContained ExposureScope = "branch-contained"
	ScopeMultiBranch     ExposureScope = "multi-branch/tagged"
)

// ReferenceKind categorizes where a downstream reference was found.
type ReferenceKind string

const (
	RefEnvVar    ReferenceKind = "env_var"
	RefConfig    ReferenceKind = "config"
	RefDocker    ReferenceKind = "dockerfile"
	RefWorkflow  ReferenceKind = "workflow"
	RefCode      ReferenceKind = "code_import"
)

// DownstreamRef represents a single reference to a secret's derived identifier in the working tree.
type DownstreamRef struct {
	File       string        `json:"file"`
	Line       int           `json:"line"`
	Kind       ReferenceKind `json:"kind"`
	Identifier string        `json:"identifier"`
}

// GitLineage captures git history exposure for a finding without exposing raw secrets.
type GitLineage struct {
	FirstCommitSHA    string        `json:"first_commit_sha,omitempty"`
	FirstCommitAuthor string        `json:"first_commit_author,omitempty"`
	FirstCommitDate   string        `json:"first_commit_date,omitempty"`
	CommitCount       int           `json:"commit_count"`
	Branches          []string      `json:"branches,omitempty"`
	Tags              []string      `json:"tags,omitempty"`
	ExposureScope     ExposureScope `json:"exposure_scope"`
}

// BlastResult holds the complete blast-radius analysis for a single finding.
type BlastResult struct {
	Fingerprint     string          `json:"fingerprint"`
	RuleID          string          `json:"rule_id"`
	MaskedSecret    string          `json:"masked_secret"`
	File            string          `json:"file"`
	DerivedEnvVar   string          `json:"derived_env_var"`
	DownstreamRefs  []DownstreamRef `json:"downstream_refs"`
	GitLineage      GitLineage      `json:"git_lineage"`
	BlastMultiplier float64         `json:"blast_multiplier"`
	AdjustedRisk    int             `json:"adjusted_risk_score"`
	AdjustedLevel   string          `json:"adjusted_risk_level"`
}

// AnalyzeFinding performs offline-first blast-radius analysis for a single EnrichedFinding.
// RawSecret is never written to logs, errors, or returned fields.
func AnalyzeFinding(repoDir string, f audit.EnrichedFinding) (BlastResult, error) {
	derivedEnv := deriveEnvVarName(f)
	refs, err := traceDownstreamRefs(repoDir, f.File, derivedEnv)
	if err != nil {
		return BlastResult{}, fmt.Errorf("trace downstream refs: %w", err)
	}

	lineage := traceGitLineage(repoDir, f)
	multiplier := computeBlastMultiplier(lineage.ExposureScope, len(refs))

	adjusted := int(float64(f.RiskScore) * multiplier)
	if adjusted > 100 {
		adjusted = 100
	}
	if adjusted < 0 {
		adjusted = 0
	}

	return BlastResult{
		Fingerprint:     f.Fingerprint,
		RuleID:          f.RuleID,
		MaskedSecret:    f.MaskedSecret,
		File:            f.File,
		DerivedEnvVar:   derivedEnv,
		DownstreamRefs:  refs,
		GitLineage:      lineage,
		BlastMultiplier: multiplier,
		AdjustedRisk:    adjusted,
		AdjustedLevel:   riskLevelFromScore(adjusted),
	}, nil
}

func deriveEnvVarName(f audit.EnrichedFinding) string {
	rule := strings.ToUpper(strings.ReplaceAll(f.RuleID, "-", "_"))
	if rule == "" {
		return "SECRET_TOKEN"
	}
	return rule
}

func computeBlastMultiplier(scope ExposureScope, refCount int) float64 {
	mult := 1.0
	switch scope {
	case ScopeBranchContained:
		mult = 1.15
	case ScopeMultiBranch:
		mult = 1.35
	}
	if refCount >= 5 {
		mult += 0.15
	} else if refCount >= 2 {
		mult += 0.05
	}
	return mult
}

func riskLevelFromScore(score int) string {
	switch {
	case score >= 80:
		return audit.RiskCritical
	case score >= 60:
		return audit.RiskHigh
	case score >= 40:
		return audit.RiskMedium
	case score >= 20:
		return audit.RiskLow
	default:
		return audit.RiskInfo
	}
}

func traceDownstreamRefs(repoDir, originFile, envVar string) ([]DownstreamRef, error) {
	var refs []DownstreamRef
	pattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(envVar) + `\b`)

	err := filepath.WalkDir(repoDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(repoDir, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		kind := classifyFileKind(relSlash)
		if kind == "" {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		lines := strings.Split(string(data), "\n")
		for idx, line := range lines {
			if pattern.MatchString(line) {
				refs = append(refs, DownstreamRef{
					File:       relSlash,
					Line:       idx + 1,
					Kind:       kind,
					Identifier: envVar,
				})
			}
		}
		return nil
	})
	return refs, err
}

func classifyFileKind(relSlash string) ReferenceKind {
	lower := strings.ToLower(relSlash)
	base := filepath.Base(lower)
	switch {
	case strings.HasPrefix(base, "dockerfile") || strings.Contains(base, "docker-compose"):
		return RefDocker
	case strings.HasPrefix(lower, ".github/workflows/") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")):
		return RefWorkflow
	case strings.HasSuffix(lower, ".env") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".toml") || strings.HasSuffix(lower, ".json"):
		return RefConfig
	case strings.HasSuffix(lower, ".go") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".sh"):
		return RefCode
	default:
		return ""
	}
}

func traceGitLineage(repoDir string, f audit.EnrichedFinding) GitLineage {
	lineage := GitLineage{
		ExposureScope: ScopeLocalOnly,
	}

	if !isGitRepo(repoDir) {
		return lineage
	}

	var commits []string
	if f.RawSecret != "" {
		// -S searches commit diffs without printing the secret itself.
		out, err := runGit(repoDir, "log", "--all", "--format=%H|%an|%aI", "-S", f.RawSecret)
		if err == nil && out != "" {
			lines := strings.Split(out, "\n")
			// git log outputs newest-first; oldest is the first-introduced commit.
			for _, l := range lines {
				if strings.TrimSpace(l) != "" {
					commits = append(commits, l)
				}
			}
		}
	}

	if len(commits) == 0 && f.File != "" {
		out, err := runGit(repoDir, "log", "--all", "--format=%H|%an|%aI", "--", f.File)
		if err == nil && out != "" {
			for _, l := range strings.Split(out, "\n") {
				if strings.TrimSpace(l) != "" {
					commits = append(commits, l)
				}
			}
		}
	}

	if len(commits) == 0 {
		return lineage
	}

	lineage.CommitCount = len(commits)
	oldest := strings.SplitN(commits[len(commits)-1], "|", 3)
	if len(oldest) == 3 {
		lineage.FirstCommitSHA = oldest[0]
		if len(lineage.FirstCommitSHA) > 12 {
			lineage.FirstCommitSHA = lineage.FirstCommitSHA[:12]
		}
		lineage.FirstCommitAuthor = oldest[1]
		lineage.FirstCommitDate = oldest[2]
	}

	// Determine branches and tags containing the first-introduced commit.
	if lineage.FirstCommitSHA != "" {
		if brOut, err := runGit(repoDir, "branch", "--all", "--contains", oldest[0]); err == nil && brOut != "" {
			for _, b := range strings.Split(brOut, "\n") {
				b = strings.TrimSpace(strings.TrimPrefix(b, "*"))
				b = strings.TrimSpace(b)
				if b != "" {
					lineage.Branches = append(lineage.Branches, b)
				}
			}
		}
		if tagOut, err := runGit(repoDir, "tag", "--contains", oldest[0]); err == nil && tagOut != "" {
			for _, t := range strings.Split(tagOut, "\n") {
				t = strings.TrimSpace(t)
				if t != "" {
					lineage.Tags = append(lineage.Tags, t)
				}
			}
		}
	}

	switch {
	case len(lineage.Branches) > 1 || len(lineage.Tags) > 0:
		lineage.ExposureScope = ScopeMultiBranch
	case len(lineage.Branches) == 1 || lineage.CommitCount > 0:
		lineage.ExposureScope = ScopeBranchContained
	default:
		lineage.ExposureScope = ScopeLocalOnly
	}

	return lineage
}

func isGitRepo(dir string) bool {
	_, err := runGit(dir, "rev-parse", "--is-inside-work-tree")
	return err == nil
}

func runGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSpace(stdout.String()), nil
}
