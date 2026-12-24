package blast

import (
	"encoding/json"
	"fmt"
	"strings"
)

// BlastSummary aggregates blast-radius results for all analyzed findings.
type BlastSummary struct {
	TotalAnalyzed int           `json:"total_analyzed"`
	Results       []BlastResult `json:"results"`
}

// RenderJSON serializes a BlastSummary as indented JSON.
func RenderJSON(results []BlastResult) ([]byte, error) {
	summary := BlastSummary{
		TotalAnalyzed: len(results),
		Results:       results,
	}
	return json.MarshalIndent(summary, "", "  ")
}

// RenderMarkdownSection builds a "Blast Radius & Lineage" Markdown section
// including a Mermaid dependency/propagation diagram using masked identifiers only.
func RenderMarkdownSection(results []BlastResult) string {
	if len(results) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("\n## Blast Radius & Lineage\n\n")

	for i, r := range results {
		sb.WriteString(fmt.Sprintf("### %d. `%s` (`%s`)\n\n", i+1, r.RuleID, r.MaskedSecret))
		sb.WriteString(fmt.Sprintf("- **Origin File:** `%s`\n", r.File))
		sb.WriteString(fmt.Sprintf("- **Derived Env Var:** `%s`\n", r.DerivedEnvVar))
		sb.WriteString(fmt.Sprintf("- **Exposure Scope:** `%s` (multiplier `%.2fx`)\n", r.GitLineage.ExposureScope, r.BlastMultiplier))
		sb.WriteString(fmt.Sprintf("- **Adjusted Risk:** `%d` (`%s`)\n", r.AdjustedRisk, r.AdjustedLevel))

		if r.GitLineage.FirstCommitSHA != "" {
			sb.WriteString(fmt.Sprintf("- **First Introduced:** `%s` by %s (%s)\n",
				r.GitLineage.FirstCommitSHA, r.GitLineage.FirstCommitAuthor, r.GitLineage.FirstCommitDate))
			sb.WriteString(fmt.Sprintf("- **Git Spread:** %d commit(s), %d branch(es), %d tag(s)\n",
				r.GitLineage.CommitCount, len(r.GitLineage.Branches), len(r.GitLineage.Tags)))
		}

		if len(r.DownstreamRefs) > 0 {
			sb.WriteString(fmt.Sprintf("- **Downstream References (%d):**\n", len(r.DownstreamRefs)))
			for _, ref := range r.DownstreamRefs {
				sb.WriteString(fmt.Sprintf("  - `%s:%d` (%s — `%s`)\n", ref.File, ref.Line, ref.Kind, ref.Identifier))
			}
		} else {
			sb.WriteString("- **Downstream References:** None detected\n")
		}

		sb.WriteString("\n```mermaid\nflowchart LR\n")
		originNode := "OriginCommit[\"Origin: local-only\"]"
		if r.GitLineage.FirstCommitSHA != "" {
			originNode = fmt.Sprintf("OriginCommit[\"Commit %s\"]", r.GitLineage.FirstCommitSHA)
		}
		fileNode := fmt.Sprintf("AffectedFile[\"%s (%s)\"]", r.File, r.MaskedSecret)
		sb.WriteString(fmt.Sprintf("  %s --> %s\n", originNode, fileNode))

		seen := make(map[string]bool)
		for idx, ref := range r.DownstreamRefs {
			key := fmt.Sprintf("%s:%s", ref.Kind, ref.File)
			if seen[key] {
				continue
			}
			seen[key] = true
			nodeID := fmt.Sprintf("Ref%d[\"%s: %s\"]", idx, ref.Kind, ref.File)
			sb.WriteString(fmt.Sprintf("  %s --> %s\n", fileNode, nodeID))
		}
		sb.WriteString("```\n\n")
	}

	return sb.String()
}
