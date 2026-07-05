package smash_test

import (
	"context"
	"testing"

	"github.com/SUSE/kaketsugi/internal/smash"
)

func TestListIssues(t *testing.T) {
	_, client := smash.StartTestServer(t)

	resp, err := client.ListIssues(context.Background(), smash.IssueQuery{
		Category: "security",
	})
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}

	if resp.Count != 3 {
		t.Errorf("Count = %d, want 3", resp.Count)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("len(Results) = %d, want 3", len(resp.Results))
	}

	first := resp.Results[0]
	if first.Name != "SUSE-SU-2026:0001" {
		t.Errorf("first issue Name = %q, want %q",
			first.Name, "SUSE-SU-2026:0001")
	}
	if len(first.References) != 1 {
		t.Fatalf("first issue references = %d, want 1",
			len(first.References))
	}
	if first.References[0].Name != "CVE-2026-0001" {
		t.Errorf("first ref Name = %q, want %q",
			first.References[0].Name, "CVE-2026-0001")
	}
}

func TestGetIssue(t *testing.T) {
	_, client := smash.StartTestServer(t)

	issue, err := client.GetIssue(context.Background(), 1002)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if issue.Severity != "moderate" {
		t.Errorf("Severity = %q, want %q",
			issue.Severity, "moderate")
	}
	if issue.State != "analysis" {
		t.Errorf("State = %q, want %q",
			issue.State, "analysis")
	}
}

func TestGetIssueNotFound(t *testing.T) {
	_, client := smash.StartTestServer(t)

	_, err := client.GetIssue(context.Background(), 9999)
	if err == nil {
		t.Fatal("expected error for nonexistent issue")
	}
}
