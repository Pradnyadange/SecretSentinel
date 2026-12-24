package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/zricethezav/gitleaks/v8/audit"
	"github.com/zricethezav/gitleaks/v8/cmd/scm"
	"github.com/zricethezav/gitleaks/v8/internal/blast"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

var (
	auditOutput        string
	auditMode          string
	auditContextLines  int
	auditIncludeRaw    bool
	triageEnabled      bool
	triageOffline      bool
	triageDryRun       bool
	geminiModel        string
	triageConcurrency  int
	maxFindings        int
	triageContextLines int
	triageRPM          int
	generateAllowlist  bool
	allowlistOutput    string
	allowlistMinConf   float64
	allowlistDryRun    bool
	generateReport     bool
	reportType         string
	reportOutput       string
	fixEnabled         bool
	applyFix           bool
	fixBranch          string
	fixIncludeReview   bool
	playbookOutput     string
	prDescOutput       string
	withBlast          bool
	verifyCmd          string
)

var auditCmd = &cobra.Command{
	Use:   "audit [path]",
	Short: "Audit repository or directory and generate enriched findings JSON with optional AI triage",
	Run: func(cmd *cobra.Command, args []string) {
		targetPath := "."
		if len(args) > 0 {
			targetPath = args[0]
		}

		if fixEnabled || applyFix {
			git := audit.NewGitRepo(targetPath)
			if !git.IsGitRepo() {
				log.Fatal().Msgf("target %s is not a valid git repository; auto-fix requires a git repo", targetPath)
			}
		}

		if triageEnabled && !triageOffline && !triageDryRun {
			if geminiModel == "" {
				geminiModel = os.Getenv("GEMINI_MODEL")
			}
			if geminiModel == "" {
				geminiModel = "gemini-2.5-flash"
			}
		}

		initConfig(targetPath)
		initDiagnostics()

		cfg := Config(cmd)
		detector := Detector(cmd, cfg, targetPath)

		followSymlinks, _ := cmd.Flags().GetBool("follow-symlinks")
		detector.FollowSymlinks = followSymlinks

		var (
			findings []report.Finding
			err      error
		)

		ctx := cmd.Context()
		switch auditMode {
		case "git":
			logOpts := mustGetStringFlag(cmd, "log-opts")
			staged := mustGetBoolFlag(cmd, "staged")
			preCommit := mustGetBoolFlag(cmd, "pre-commit")

			var gitCmd *sources.GitCmd
			var scmPlatform scm.Platform

			if preCommit || staged {
				if gitCmd, err = sources.NewGitDiffCmdContext(ctx, targetPath, staged); err != nil {
					log.Fatal().Err(err).Msg("could not create Git diff cmd")
				}
				scmPlatform = scm.NoPlatform
			} else {
				if gitCmd, err = sources.NewGitLogCmdContext(ctx, targetPath, logOpts); err != nil {
					log.Fatal().Err(err).Msg("could not create Git log cmd")
				}
				if scmPlatform, err = scm.PlatformFromString(mustGetStringFlag(cmd, "platform")); err != nil {
					log.Fatal().Err(err).Send()
				}
			}

			findings, err = detector.DetectSource(
				ctx,
				&sources.Git{
					Cmd:             gitCmd,
					Config:          &detector.Config,
					Remote:          sources.NewRemoteInfoContext(ctx, scmPlatform, targetPath),
					Sema:            detector.Sema,
					MaxArchiveDepth: detector.MaxArchiveDepth,
				},
			)
		case "dir":
			findings, err = detector.DetectSource(
				ctx,
				&sources.Files{
					Config:          &cfg,
					FollowSymlinks:  detector.FollowSymlinks,
					MaxFileSize:     detector.MaxTargetMegaBytes * 1_000_000,
					Path:            targetPath,
					Sema:            detector.Sema,
					MaxArchiveDepth: detector.MaxArchiveDepth,
				},
			)
		default:
			log.Fatal().Msgf("invalid mode %q: expected 'git' or 'dir'", auditMode)
		}

		if err != nil {
			log.Error().Err(err).Msg("scan encountered errors")
		}
		var enriched []audit.EnrichedFinding

		// Build map of file -> finding references for neighbor secret redaction
		fileFindingMap := make(map[string][]audit.FileFindingRef)
		for _, f := range findings {
			fileFindingMap[f.File] = append(fileFindingMap[f.File], audit.FileFindingRef{
				StartLine:    f.StartLine,
				EndLine:      f.EndLine,
				Secret:       f.Secret,
				MaskedSecret: audit.MaskSecret(f.Secret),
				RuleID:       f.RuleID,
			})
		}

		for _, f := range findings {
			masked := audit.MaskSecret(f.Secret)
			secLen := len(f.Secret)

			ctxLines := auditContextLines
			if triageEnabled && triageContextLines > 0 && triageContextLines < auditContextLines {
				ctxLines = triageContextLines
			}

			neighbors := fileFindingMap[f.File]

			codeCtx := audit.ExtractContextWithNeighbors(
				targetPath,
				auditMode,
				f.Commit,
				f.File,
				f.StartLine,
				ctxLines,
				f.Secret,
				masked,
				auditIncludeRaw,
				neighbors,
				f.RuleID,
			)
			pathType := audit.DetectPathType(f.File)
			inHistory := audit.IsInHistoryOnly(targetPath, f.File)

			enrichedFinding := audit.EnrichedFinding{
				Fingerprint:   f.Fingerprint,
				RuleID:        f.RuleID,
				Description:   f.Description,
				File:          f.File,
				StartLine:     f.StartLine,
				EndLine:       f.EndLine,
				Commit:        f.Commit,
				Author:        f.Author,
				Date:          f.Date,
				Entropy:       float64(f.Entropy),
				Tags:          f.Tags,
				MaskedSecret:  masked,
				SecretLength:  secLen,
				CodeContext:   codeCtx,
				PathType:      pathType,
				InHistoryOnly: inHistory,
				RawSecret:     f.Secret,
			}
			enriched = append(enriched, enrichedFinding)
		}

		var stats audit.TriageStats
		if triageEnabled {
			var client audit.LLMClient
			if !triageOffline {
				client = audit.NewGeminiClient(geminiModel, os.Getenv("GEMINI_API_KEY"))
			}
			enriched, stats = audit.TriageFindings(ctx, enriched, client, audit.TriageOptions{
				Offline:     triageOffline,
				DryRun:      triageDryRun,
				Concurrency: triageConcurrency,
				MaxFindings: maxFindings,
				Model:       geminiModel,
				RPM:         triageRPM,
			})
		}

		for i := range enriched {
			enriched[i].RiskScore, enriched[i].RiskLevel, enriched[i].RiskFactors, enriched[i].RiskImpact = audit.CalculateRisk(enriched[i])
		}

		audit.SortFindingsByScore(enriched)

		if generateAllowlist {
			sum, err := audit.WriteSuggestedAllowlist(enriched, audit.AllowlistOptions{
				OutputPath:    allowlistOutput,
				MinConfidence: allowlistMinConf,
				DryRun:        allowlistDryRun,
			})
			if err != nil {
				log.Error().Err(err).Msg("failed to generate allowlist")
			} else {
				fmt.Print(sum.String())
			}
		}

		if generateReport {
			if rf, err := cmd.Flags().GetString("report-format"); err == nil && rf != "" {
				reportType = rf
			}
			if reportType != "markdown" && reportType != "html" {
				log.Fatal().Msgf("invalid report type %q: expected 'markdown' or 'html'", reportType)
			}
			if reportType == "html" && reportOutput == "audit-report.md" {
				reportOutput = "audit-report.html"
			}
			reportData := audit.GenerateReport(enriched, reportType)
			if err := os.WriteFile(reportOutput, []byte(reportData), 0644); err != nil {
				log.Error().Err(err).Msg("failed to write report")
			} else {
				log.Info().Str("output", reportOutput).Msg("audit report generated successfully")
			}
		}

		var fixSum *audit.FixSummary
		if fixEnabled || applyFix {
			var err error
			fixSum, err = audit.AutoFix(enriched, audit.FixOptions{
				RepoDir:       targetPath,
				Apply:         applyFix,
				BranchName:    fixBranch,
				IncludeReview: fixIncludeReview,
			})
			if err != nil {
				log.Error().Err(err).Msg(audit.SanitizeOutput("auto-fix failed: "+err.Error(), enriched))
			} else {
				fmt.Print(audit.SanitizeOutput(fixSum.String(), enriched))
			}
		}

		var blastMD string
		if withBlast && len(enriched) > 0 {
			var blastResults []blast.BlastResult
			for _, ef := range enriched {
				res, bErr := blast.AnalyzeFinding(targetPath, ef)
				if bErr != nil {
					log.Warn().Err(bErr).Str("file", ef.File).Msg("blast analysis failed for finding")
					continue
				}
				blastResults = append(blastResults, res)
			}
			blastMD = blast.RenderMarkdownSection(blastResults)
		}

		var verifyStatus audit.VerificationStatus
		if applyFix {
			verifyStatus, _ = audit.VerifyWorktreeFix(targetPath, verifyCmd)
		}

		if playbookOutput != "" {
			opts := audit.PlaybookOptions{
				FixSummary:         fixSum,
				BlastMarkdown:      blastMD,
				VerificationStatus: verifyStatus,
			}
			if err := audit.WritePlaybookFile(enriched, playbookOutput, opts); err != nil {
				log.Error().Err(err).Msg("failed to write rotation playbook")
			} else {
				log.Info().Str("output", playbookOutput).Msg("rotation playbook generated successfully")
			}
		}

		if prDescOutput != "" {
			opts := audit.PlaybookOptions{FixSummary: fixSum}
			if err := audit.WritePRDescriptionFile(enriched, prDescOutput, opts); err != nil {
				log.Error().Err(err).Msg("failed to write PR description")
			} else {
				log.Info().Str("output", prDescOutput).Msg("PR description generated successfully")
			}
		}

		fileData, err := json.MarshalIndent(enriched, "", "  ")
		if err != nil {
			log.Fatal().Err(err).Msg("failed to marshal enriched findings")
		}

		err = os.WriteFile(auditOutput, fileData, 0644)
		if err != nil {
			log.Fatal().Err(err).Msgf("failed to write audit output file %s", auditOutput)
		}

		log.Info().Int("count", len(enriched)).Str("output", auditOutput).Msg("audit findings generated successfully")

		if triageEnabled {
			fmt.Println("\n=== SECRET SENTINEL TRIAGE SUMMARY ===")
			fmt.Printf("Total Findings Processed: %d\n", len(enriched))
			fmt.Println("Verdicts:")
			for v, count := range stats.Verdicts {
				fmt.Printf("  - %s: %d\n", v, count)
			}
			fmt.Println("Sources:")
			for s, count := range stats.Sources {
				fmt.Printf("  - %s: %d\n", s, count)
			}
			fmt.Printf("API Calls Made: %d\n", stats.APICalls)
			fmt.Printf("Cache Hits: %d\n", stats.CacheHits)
			fmt.Printf("LLM Successes: %d\n", stats.LLMSuccesses)
			fmt.Printf("LLM Failures: %d\n", stats.LLMFailures)
			fmt.Printf("Retries after 429: %d\n", stats.RetriesAfter429)
			fmt.Println("======================================")
		}

		if len(enriched) > 0 {
			os.Exit(1)
		}
	},
}

func init() {
	rootCmd.AddCommand(auditCmd)
	auditCmd.Flags().StringVar(&auditMode, "mode", "git", "scan mode: git or dir")
	auditCmd.Flags().StringVar(&auditOutput, "audit-output", "audit-findings.json", "output JSON file path for enriched findings")
	auditCmd.Flags().IntVar(&auditContextLines, "context-lines", 20, "number of context lines before and after finding")
	auditCmd.Flags().BoolVar(&auditIncludeRaw, "include-raw-secret", false, "include raw secret in context (default false)")
	auditCmd.Flags().String("platform", "", "the target platform used to generate links (github, gitlab)")
	auditCmd.Flags().Bool("staged", false, "scan staged commits (good for pre-commit)")
	auditCmd.Flags().Bool("pre-commit", false, "scan using git diff")
	auditCmd.Flags().String("log-opts", "", "git log options")
	auditCmd.Flags().Bool("follow-symlinks", false, "scan files that are symlinks to other files")

	auditCmd.Flags().BoolVar(&triageEnabled, "triage", false, "enable AI/heuristic triage of findings")
	auditCmd.Flags().BoolVar(&triageOffline, "offline", false, "run triage using heuristics only (zero network calls)")
	auditCmd.Flags().BoolVar(&triageDryRun, "triage-dry-run", false, "print prompts that would be sent without making API calls")
	auditCmd.Flags().StringVar(&geminiModel, "gemini-model", "", "Gemini model name (falls back to GEMINI_MODEL env)")
	auditCmd.Flags().IntVar(&triageConcurrency, "triage-concurrency", 3, "concurrency pool size for triage workers")
	auditCmd.Flags().IntVar(&maxFindings, "max-findings", 50, "maximum number of findings to triage")
	auditCmd.Flags().IntVar(&triageContextLines, "triage-context-lines", 10, "context lines included in triage prompt")
	auditCmd.Flags().IntVar(&triageRPM, "triage-rpm", 0, "requests per minute limit for triage (0 = unlimited)")
	auditCmd.Flags().BoolVar(&generateAllowlist, "generate-allowlist", false, "auto-generate .gitleaksignore for false positives")
	auditCmd.Flags().StringVar(&allowlistOutput, "allowlist-output", ".gitleaksignore.suggested", "output path for generated allowlist")
	auditCmd.Flags().BoolVar(&generateReport, "generate-report", false, "generate summary report (markdown or html)")
	auditCmd.Flags().StringVar(&reportType, "report-type", "markdown", "report format: markdown or html")
	auditCmd.Flags().StringVar(&reportOutput, "report-output", "audit-report.md", "output path for summary report")
	auditCmd.Flags().BoolVar(&allowlistDryRun, "allowlist-dry-run", false, "print allowlist suggestions without writing")
	auditCmd.Flags().Float64Var(&allowlistMinConf, "allowlist-min-confidence", 0.8, "minimum confidence for auto-allowlisting")
	auditCmd.Flags().BoolVar(&fixEnabled, "fix", false, "preview auto-fix remediation for hardcoded secrets")
	auditCmd.Flags().BoolVar(&applyFix, "apply-fix", false, "apply auto-fix remediation and commit changes to a branch")
	auditCmd.Flags().StringVar(&fixBranch, "fix-branch", "secretsentinel/remediation", "git branch name for applied fixes")
	auditCmd.Flags().BoolVar(&fixIncludeReview, "fix-include-review", false, "include findings with needs_review verdict in auto-fix")
	auditCmd.Flags().StringVar(&playbookOutput, "playbook", "", "generate credential rotation playbook markdown file")
	auditCmd.Flags().StringVar(&prDescOutput, "pr-description", "", "generate pull request remediation description markdown file")
	auditCmd.Flags().BoolVar(&withBlast, "with-blast", false, "run blast-radius & git lineage analysis on findings")
	auditCmd.Flags().StringVar(&verifyCmd, "verify-cmd", "", "optional command to run inside the fix worktree to verify remediation")
}
