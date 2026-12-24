package cmd

import (
	"fmt"
	"os"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/zricethezav/gitleaks/v8/audit"
	"github.com/zricethezav/gitleaks/v8/internal/blast"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

var (
	blastOutput   string
	blastMarkdown string
	blastMode     string
)

var blastCmd = &cobra.Command{
	Use:   "blast [path]",
	Short: "Analyze blast radius, git lineage, and downstream references for detected secrets",
	Run: func(cmd *cobra.Command, args []string) {
		targetPath := "."
		if len(args) > 0 {
			targetPath = args[0]
		}

		initConfig(targetPath)
		initDiagnostics()

		cfg := Config(cmd)
		detector := Detector(cmd, cfg, targetPath)

		var (
			findings []report.Finding
			err      error
		)

		findings, err = detector.DetectSource(
			cmd.Context(),
			&sources.Files{
				Config:          &cfg,
				FollowSymlinks:  detector.FollowSymlinks,
				MaxFileSize:     detector.MaxTargetMegaBytes * 1_000_000,
				Path:            targetPath,
				Sema:            detector.Sema,
				MaxArchiveDepth: detector.MaxArchiveDepth,
			},
		)
		if err != nil {
			log.Fatal().Err(err).Msg("blast scan failed")
		}

		var results []blast.BlastResult
		for _, f := range findings {
			ef := audit.EnrichedFinding{
				Fingerprint:  f.Fingerprint,
				RuleID:       f.RuleID,
				Description:  f.Description,
				File:         f.File,
				StartLine:    f.StartLine,
				EndLine:      f.EndLine,
				MaskedSecret: audit.MaskSecret(f.Secret),
				SecretLength: len(f.Secret),
				RawSecret:    f.Secret,
				PathType:     audit.DetectPathType(f.File),
			}
			ef.RiskScore, ef.RiskLevel, ef.RiskFactors, ef.RiskImpact = audit.CalculateRisk(ef)

			res, err := blast.AnalyzeFinding(targetPath, ef)
			if err != nil {
				log.Warn().Err(err).Str("file", f.File).Msg("blast analysis failed for finding")
				continue
			}
			results = append(results, res)
		}

		jsonBytes, err := blast.RenderJSON(results)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to render blast JSON")
		}

		if blastOutput != "" {
			if err := os.WriteFile(blastOutput, jsonBytes, 0644); err != nil {
				log.Fatal().Err(err).Msg("failed to write blast JSON")
			}
			log.Info().Str("path", blastOutput).Msg("wrote blast-radius JSON")
		} else {
			fmt.Println(string(jsonBytes))
		}

		if blastMarkdown != "" {
			md := blast.RenderMarkdownSection(results)
			if err := os.WriteFile(blastMarkdown, []byte(md), 0644); err != nil {
				log.Fatal().Err(err).Msg("failed to write blast Markdown")
			}
			log.Info().Str("path", blastMarkdown).Msg("wrote blast-radius Markdown")
		}
	},
}

func init() {
	blastCmd.Flags().StringVarP(&blastOutput, "output", "o", "", "output path for blast-radius JSON")
	blastCmd.Flags().StringVar(&blastMarkdown, "markdown", "", "output path for blast-radius Markdown + Mermaid section")
	blastCmd.Flags().StringVar(&blastMode, "mode", "dir", "scan mode (dir)")
	rootCmd.AddCommand(blastCmd)
}
