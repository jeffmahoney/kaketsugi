// kkt is the Kaketsugi CLI — the command-line interface for the CVE backport
// automation pipeline.
package main

import (
	"os"

	"github.com/spf13/cobra"
)

var (
	// Flags
	apiURL     string
	configPath string
)

func main() {
	root := &cobra.Command{
		Use:   "kkt",
		Short: "Kaketsugi — CVE backport automation pipeline",
		Long: `kkt is the CLI for the Kaketsugi (掛け継ぎ) CVE backport automation
pipeline. It provides authentication, pipeline status inspection, and
human intervention workflows for SUSE Linux product maintenance.`,
		SilenceUsage: true,
	}

	root.PersistentFlags().StringVar(&apiURL, "api-url", envOrDefault("KKT_API_URL", "https://kkt.suse.internal"), "kkt API server URL")
	root.PersistentFlags().StringVar(&configPath, "config", envOrDefault("KKT_CONFIG", ""), "config file path")

	root.AddCommand(
		newLoginCmd(),
		newElevateCmd(),
		newLogoutCmd(),
		newListCmd(),
		newStatusCmd(),
		newCheckoutCmd(),
		newSubmitCmd(),
		newApproveCmd(),
		newRejectCmd(),
		newCancelCmd(),
		newReprioritizeCmd(),
		newLogCmd(),
		newVersionCmd(),
	)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
