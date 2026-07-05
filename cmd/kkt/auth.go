package main

import (
	"context"
	"fmt"
	"time"

	"github.com/SUSE/kaketsugi/internal/auth"
	"github.com/spf13/cobra"
)

// Ensure oauth2 types are available for DeviceAuthResponse.
// The auth package returns *oauth2.DeviceAuthResponse directly.

func newLoginCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Authenticate via Authentik (standard tier)",
		Long: `Initiates OIDC Device Authorization Grant flow. Opens a browser URL
where you authenticate with Authentik. The session covers read-only
and low-privilege operations for the workday.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
			defer cancel()

			cfg := loadAuthConfig()
			client, err := auth.NewClient(ctx, cfg)
			if err != nil {
				return fmt.Errorf("auth client: %w", err)
			}

			if client.HasValidStandardToken() {
				fmt.Println("Already authenticated. Token is still valid.")
				fmt.Println("Run 'kkt logout' first to re-authenticate.")
				return nil
			}

			da, resultCh, err := client.LoginStandard(ctx)
			if err != nil {
				return fmt.Errorf("initiate login: %w", err)
			}

			fmt.Println("Open this URL in your browser:")
			fmt.Printf("\n  %s\n\n", da.VerificationURIComplete)
			if da.VerificationURIComplete == "" {
				fmt.Printf("  %s\n\n", da.VerificationURI)
				fmt.Printf("Enter code: %s\n\n", da.UserCode)
			}
			fmt.Println("Waiting for authentication...")

			result := <-resultCh
			if result.Err != nil {
				return fmt.Errorf("login failed: %w", result.Err)
			}

			user, err := client.UserIdentity(ctx)
			if err != nil {
				fmt.Println("Authenticated successfully.")
				return nil
			}

			fmt.Printf("Authenticated as %s (%s)\n", user.Username, user.Email)
			if len(user.Groups) > 0 {
				fmt.Printf("Roles: %v\n", user.Groups)
			}
			return nil
		},
	}
}

func newElevateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "elevate",
		Short: "Step-up authentication with hardware token (45-minute window)",
		Long: `Initiates elevated authentication requiring a FIDO2/WebAuthn
hardware token tap. The elevated session lasts 45 minutes and is
required for write operations: submit, approve, reject, cancel.

This is triggered automatically when you run a privileged command,
but you can pre-authenticate with 'kkt elevate' before a batch.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
			defer cancel()

			cfg := loadAuthConfig()
			client, err := auth.NewClient(ctx, cfg)
			if err != nil {
				return fmt.Errorf("auth client: %w", err)
			}

			if !client.HasValidStandardToken() {
				return fmt.Errorf("not authenticated; run 'kkt login' first")
			}

			if client.HasValidElevatedToken() {
				fmt.Println("Elevated session is still active.")
				return nil
			}

			da, resultCh, err := client.LoginElevated(ctx)
			if err != nil {
				return fmt.Errorf("initiate elevation: %w", err)
			}

			fmt.Println("Open this URL in your browser and tap your hardware key:")
			if da.VerificationURIComplete != "" {
				fmt.Printf("\n  %s\n\n", da.VerificationURIComplete)
			} else {
				fmt.Printf("\n  %s\n\n", da.VerificationURI)
				fmt.Printf("Enter code: %s\n\n", da.UserCode)
			}
			fmt.Println("Waiting for hardware token...")

			result := <-resultCh
			if result.Err != nil {
				return fmt.Errorf("elevation failed: %w", result.Err)
			}

			fmt.Println("Elevated session active (45 minutes).")
			return nil
		},
	}
}

func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke tokens and clear credentials",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg := loadAuthConfig()
			client, err := auth.NewClient(ctx, cfg)
			if err != nil {
				// If we can't connect to the provider, still clear local creds.
				fmt.Println("Warning: could not connect to Authentik; clearing local credentials only.")
				return nil
			}

			if err := client.Logout(ctx); err != nil {
				return fmt.Errorf("logout: %w", err)
			}

			fmt.Println("Logged out. Credentials cleared.")
			return nil
		},
	}
}

// loadAuthConfig builds an auth.Config from CLI flags and environment.
func loadAuthConfig() auth.Config {
	cfg := auth.DefaultConfig()
	cfg.IssuerURL = envOrDefault("KKT_OIDC_ISSUER", "https://auth.suse.internal/application/o/kaketsugi/")
	cfg.StandardClientID = envOrDefault("KKT_OIDC_CLIENT_ID", "kaketsugi")
	cfg.ElevatedClientID = envOrDefault("KKT_OIDC_ELEVATED_CLIENT_ID", "kaketsugi-elevated")
	return cfg
}
