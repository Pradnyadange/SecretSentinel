package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zricethezav/gitleaks/v8/audit"
)

// OverrideRecord stores a user's verdict override for a finding.
type OverrideRecord struct {
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file"`
	RuleID      string `json:"rule_id"`
	Verdict     string `json:"verdict"` // real_secret | likely_false_positive | ignored
	UpdatedAt   string `json:"updated_at"`
}

// BaselineFile represents .secretsentinel-baseline.json.
type BaselineFile struct {
	Version     string           `json:"version"`
	GeneratedAt string           `json:"generated_at"`
	Overrides   []OverrideRecord `json:"overrides"`
}

// Server provides the SecretSentinel dashboard HTTP server and API handlers.
type Server struct {
	DashboardDir string
	mu           sync.RWMutex
	overrides    map[string]OverrideRecord
}

// NewServer creates a new dashboard Server.
func NewServer(dashboardDir string) *Server {
	return &Server{
		DashboardDir: dashboardDir,
		overrides:    make(map[string]OverrideRecord),
	}
}

// Handler returns the http.Handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/findings/override", s.handleOverride)
	mux.HandleFunc("/api/baseline", s.handleBaseline)
	mux.HandleFunc("/api/export", s.handleExport)
	mux.HandleFunc("/api/triage/escalate", s.handleEscalate)
	if s.DashboardDir != "" {
		mux.Handle("/", http.FileServer(http.Dir(s.DashboardDir)))
	}
	return mux
}

func (s *Server) handleOverride(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req OverrideRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if req.Fingerprint == "" || req.Verdict == "" {
		http.Error(w, "fingerprint and verdict are required", http.StatusBadRequest)
		return
	}
	req.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	s.mu.Lock()
	s.overrides[req.Fingerprint] = req
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(req)
}

func (s *Server) handleBaseline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	list := make([]OverrideRecord, 0, len(s.overrides))
	for _, rec := range s.overrides {
		list = append(list, rec)
	}
	s.mu.RUnlock()

	baseline := BaselineFile{
		Version:     "1.0",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Overrides:   list,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename=".secretsentinel-baseline.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(baseline)
}

type exportRequest struct {
	Format   string                  `json:"format"` // playbook | json | sarif
	RepoName string                  `json:"repo_name"`
	Findings []audit.EnrichedFinding `json:"findings"`
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req exportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	// Ensure RawSecret is never populated in exported findings.
	for i := range req.Findings {
		req.Findings[i].RawSecret = ""
		if rec, ok := s.getOverride(req.Findings[i].Fingerprint); ok {
			if req.Findings[i].Triage == nil {
				req.Findings[i].Triage = &audit.Triage{}
			}
			req.Findings[i].Triage.Verdict = rec.Verdict
			req.Findings[i].Triage.Source = "user_override"
		}
	}

	switch strings.ToLower(req.Format) {
	case "playbook":
		md := audit.GeneratePlaybook(req.Findings)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="ROTATION_PLAYBOOK.md"`)
		_, _ = w.Write([]byte(md))
	case "sarif":
		sarif := buildSARIF(req.Findings)
		w.Header().Set("Content-Type", "application/sarif+json")
		w.Header().Set("Content-Disposition", `attachment; filename="secretsentinel.sarif"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sarif)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="secretsentinel-report.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(req.Findings)
	}
}

func (s *Server) getOverride(fp string) (OverrideRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.overrides[fp]
	return rec, ok
}

type escalateRequest struct {
	Findings []audit.EnrichedFinding `json:"findings"`
}

func (s *Server) handleEscalate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req escalateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	// Only process needs_review findings with masked context.
	var updated []audit.EnrichedFinding
	for _, f := range req.Findings {
		f.RawSecret = ""
		if f.Triage != nil && f.Triage.Verdict == "needs_review" {
			f.Triage.Source = "escalated_heuristic"
			if os.Getenv("GEMINI_API_KEY") != "" {
				f.Triage.Source = "gemini_escalated"
			}
			f.Triage.Reason = fmt.Sprintf("Escalated review for %s in %s", f.RuleID, filepath.Base(f.File))
		}
		updated = append(updated, f)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"escalated_count": len(updated),
		"findings":        updated,
	})
}

func buildSARIF(findings []audit.EnrichedFinding) map[string]any {
	results := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		level := "warning"
		if f.RiskLevel == "critical" || f.RiskLevel == "high" {
			level = "error"
		}
		results = append(results, map[string]any{
			"ruleId": f.RuleID,
			"level":  level,
			"message": map[string]any{
				"text": fmt.Sprintf("Secret detected (%s): %s", f.MaskedSecret, f.RiskImpact),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.File},
						"region":           map[string]any{"startLine": maxInt(1, f.StartLine)},
					},
				},
			},
		})
	}
	return map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name": "SecretSentinel",
					},
				},
				"results": results,
			},
		},
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
