package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"text/tabwriter"

	"github.com/SUSE/kaketsugi/internal/auth"
	"github.com/spf13/cobra"
)

// --- API client helpers ---

type apiClient struct {
	baseURL string
	auth    *auth.Client
}

func newAPIClient() (*apiClient, error) {
	cfg := loadAuthConfig()
	client, err := auth.NewClient(context.TODO(), cfg)
	if err != nil {
		return nil, fmt.Errorf("auth client: %w", err)
	}
	return &apiClient{baseURL: apiURL, auth: client}, nil
}

func (a *apiClient) get(path string) ([]byte, error) {
	token, err := a.auth.StandardToken()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("GET", a.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API returned %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

// --- Commands ---

func newListCmd() *cobra.Command {
	var intervention bool
	var priority string
	var product string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List active CVEs and work items",
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := newAPIClient()
			if err != nil {
				return err
			}

			path := "/api/v1/cves"
			if intervention {
				path = "/api/v1/interventions"
			}

			// Add query params.
			sep := "?"
			if priority != "" {
				path += sep + "priority=" + priority
				sep = "&"
			}
			if product != "" {
				path += sep + "product=" + product
			}

			data, err := api.get(path)
			if err != nil {
				return err
			}

			// Pretty-print the response.
			var items []map[string]any
			if err := json.Unmarshal(data, &items); err != nil {
				// Might be a different shape; just print raw.
				fmt.Println(string(data))
				return nil
			}

			return printTable(
				[]string{"CVE", "PRIORITY", "STAGE", "PRODUCT", "PACKAGE", "STATUS"},
				items,
				[]string{"cve_id", "priority", "current_stage", "product", "package", "status"},
			)
		},
	}

	cmd.Flags().BoolVar(&intervention, "intervention", false, "Show only work items awaiting human action")
	cmd.Flags().StringVar(&priority, "priority", "", "Filter by priority (critical, high, medium, low)")
	cmd.Flags().StringVar(&product, "product", "", "Filter by product")
	return cmd
}

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status <cve-id>",
		Short: "Show per-product status for a CVE",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			api, err := newAPIClient()
			if err != nil {
				return err
			}

			data, err := api.get("/api/v1/cves/" + args[0])
			if err != nil {
				return err
			}

			// Pretty-print.
			var result map[string]any
			if err := json.Unmarshal(data, &result); err != nil {
				return fmt.Errorf("decode response: %w", err)
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(result)
		},
	}
}

func newCheckoutCmd() *cobra.Command {
	var product string

	cmd := &cobra.Command{
		Use:   "checkout <cve-id>",
		Short: "Check out intervention workspaces locally",
		Long: `Downloads all outstanding intervention workspaces for a CVE to the
current directory. Each workspace contains the package source, patch,
prerequisite analysis, reject files, and a CONTEXT.md summary.

Use --product to check out a single product's workspace.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			api, err := newAPIClient()
			if err != nil {
				return err
			}

			path := fmt.Sprintf("/api/v1/cves/%s/workspaces", args[0])
			if product != "" {
				path += "?product=" + product
			}

			data, err := api.get(path)
			if err != nil {
				return err
			}

			// TODO: download and extract workspace archives
			fmt.Printf("Workspace data received (%d bytes). Extraction not yet implemented.\n", len(data))
			return nil
		},
	}

	cmd.Flags().StringVar(&product, "product", "", "Check out only this product's workspace")
	return cmd
}

func newSubmitCmd() *cobra.Command {
	var all bool
	var notes string

	cmd := &cobra.Command{
		Use:   "submit <workspace-dir | cve-id>",
		Short: "Submit corrected patches back to the pipeline (requires elevated auth)",
		Long: `Packages the modified patch from the workspace and submits it back
to the pipeline for re-processing from the semantic equivalence check
(Stage 8). Requires elevated authentication (hardware token).

Use --all with a CVE ID to submit all modified workspaces at once.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			api, err := newAPIClient()
			if err != nil {
				return err
			}

			// Check for elevated token.
			if !api.auth.HasValidElevatedToken() {
				fmt.Println("Elevated authentication required. Initiating step-up flow...")
				// Auto-trigger elevation.
				elevateCmd := newElevateCmd()
				if err := elevateCmd.RunE(elevateCmd, nil); err != nil {
					return err
				}
			}

			if all {
				fmt.Printf("Submitting all modified workspaces for %s...\n", args[0])
			} else {
				fmt.Printf("Submitting workspace %s...\n", args[0])
			}

			// TODO: package workspace, validate patch applies, POST to API
			_ = notes
			fmt.Println("Submission not yet implemented.")
			return nil
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "Submit all modified workspaces for the given CVE")
	cmd.Flags().StringVar(&notes, "notes", "", "Freeform notes about the changes made")
	return cmd
}

func newApproveCmd() *cobra.Command {
	var comments string

	cmd := &cobra.Command{
		Use:   "approve <work-item-id>",
		Short: "Approve a human review item (requires elevated auth)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			// TODO: validate elevated token, POST approval
			_ = comments
			fmt.Printf("Approval for %s not yet implemented.\n", args[0])
			return nil
		},
	}

	cmd.Flags().StringVar(&comments, "comments", "", "Review comments")
	return cmd
}

func newRejectCmd() *cobra.Command {
	var reason string

	cmd := &cobra.Command{
		Use:   "reject <work-item-id>",
		Short: "Reject a human review item (requires elevated auth)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			// TODO: validate elevated token, POST rejection
			fmt.Printf("Rejection for %s not yet implemented.\n", args[0])
			_ = reason
			return nil
		},
	}

	cmd.Flags().StringVar(&reason, "reason", "", "Rejection reason (required)")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

func newCancelCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "cancel <cve-id>",
		Short: "Cancel pipeline processing for a CVE (requires elevated auth + admin role)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			// TODO: validate elevated token + admin role, POST cancellation
			fmt.Printf("Cancellation for %s not yet implemented.\n", args[0])
			return nil
		},
	}
}

func newReprioritizeCmd() *cobra.Command {
	var priority string

	cmd := &cobra.Command{
		Use:   "reprioritize <cve-id>",
		Short: "Change a CVE's priority (requires elevated auth + admin role)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			// TODO: validate elevated token + admin role, POST reprioritization
			fmt.Printf("Reprioritization of %s to %s not yet implemented.\n", args[0], priority)
			return nil
		},
	}

	cmd.Flags().StringVar(&priority, "priority", "", "New priority (critical, high, medium, low)")
	_ = cmd.MarkFlagRequired("priority")
	return cmd
}

func newLogCmd() *cobra.Command {
	var workItemID string

	cmd := &cobra.Command{
		Use:   "log <cve-id>",
		Short: "View audit log entries for a CVE or work item",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			api, err := newAPIClient()
			if err != nil {
				return err
			}

			path := fmt.Sprintf("/api/v1/cves/%s/audit", args[0])
			if workItemID != "" {
				path += "?work_item_id=" + workItemID
			}

			data, err := api.get(path)
			if err != nil {
				return err
			}

			// Pretty-print audit log.
			var entries []map[string]any
			if err := json.Unmarshal(data, &entries); err != nil {
				fmt.Println(string(data))
				return nil
			}

			return printTable(
				[]string{"TIMESTAMP", "STAGE", "ACTION", "ACTOR", "DECISION"},
				entries,
				[]string{"timestamp", "stage", "action", "actor", "decision"},
			)
		},
	}

	cmd.Flags().StringVar(&workItemID, "work-item", "", "Filter to a specific work item ID")
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print kkt version",
		Run: func(_ *cobra.Command, _ []string) {
			fmt.Println("kkt version 0.1.0-dev")
		},
	}
}

// --- Helpers ---

func strVal(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return "-"
	}
	return fmt.Sprintf("%v", v)
}

func printTable(headers []string, rows []map[string]any, keys []string) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for i, h := range headers {
		if i > 0 {
			if _, err := fmt.Fprint(w, "\t"); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprint(w, h); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	for _, row := range rows {
		for i, k := range keys {
			if i > 0 {
				if _, err := fmt.Fprint(w, "\t"); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprint(w, strVal(row, k)); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	return w.Flush()
}
