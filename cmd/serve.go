package cmd

import (
	"fmt"
	"net/http"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/zricethezav/gitleaks/v8/internal/dashboard"
)

var (
	servePort int
	serveDir  string
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the SecretSentinel web dashboard and API server",
	Run: func(cmd *cobra.Command, args []string) {
		srv := dashboard.NewServer(serveDir)
		addr := fmt.Sprintf("127.0.0.1:%d", servePort)
		log.Info().Str("url", "http://"+addr).Str("dir", serveDir).Msg("starting SecretSentinel dashboard server")
		if err := http.ListenAndServe(addr, srv.Handler()); err != nil {
			log.Fatal().Err(err).Msg("dashboard server stopped")
		}
	},
}

func init() {
	serveCmd.Flags().IntVar(&servePort, "port", 8080, "port to listen on")
	serveCmd.Flags().StringVar(&serveDir, "dir", "dashboard", "path to dashboard static files")
	rootCmd.AddCommand(serveCmd)
}
