// kkt is the Kaketsugi CLI tool for interacting with the CVE backport
// automation pipeline.
//
// Commands:
//
//	kkt login       Authenticate via Authentik (standard tier, device flow)
//	kkt elevate     Step-up authentication (FIDO2 hardware token, 45-min window)
//	kkt logout      Revoke tokens and clear credentials
//	kkt list        List active CVEs and work items
//	kkt status      Show per-product status for a CVE
//	kkt checkout    Check out intervention workspaces locally
//	kkt submit      Submit corrected patches back to the pipeline (elevated)
//	kkt approve     Approve a human review item (elevated)
//	kkt reject      Reject a human review item (elevated)
//	kkt cancel      Cancel a CVE's pipeline processing (elevated, admin)
//	kkt reprioritize Change a CVE's priority (elevated, admin)
//	kkt log         View audit log entries for a CVE or work item
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kkt <command> [args]")
		fmt.Fprintln(os.Stderr, "Run 'kkt help' for available commands.")
		os.Exit(1)
	}

	// TODO: implement command dispatch (Phase 0)
	fmt.Fprintf(os.Stderr, "kkt: command %q not yet implemented\n", os.Args[1])
	os.Exit(1)
}
