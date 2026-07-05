package workflows_test

import (
	"context"
	"testing"
	"time"

	"github.com/SUSE/kaketsugi/workflows"
	"github.com/stretchr/testify/mock"

	"go.temporal.io/sdk/temporal"
	tworkflow "go.temporal.io/sdk/workflow"
)

// These tests demonstrate how to test Temporal workflows and activities
// without a Temporal server. The test environment runs entirely in-memory.

// --- Example: testing an activity in isolation ---

// exampleTriageActivity is a sample activity for demonstration.
// Activities use context.Context, NOT workflow.Context.
func exampleTriageActivity(_ context.Context, input workflows.TriageInput) (*workflows.TriageOutput, error) {
	// In production, this wraps the existing Python triage CLI.
	// For testing, the real implementation runs here.
	return &workflows.TriageOutput{
		AIScore:   0.85,
		CVSSScore: 7.5,
		Priority:  "high",
	}, nil
}

func TestTriageActivity(t *testing.T) {
	env := workflows.NewTestActivityEnv(t)
	env.RegisterActivity(exampleTriageActivity)

	input := workflows.TriageInput{
		CVEID:   "CVE-2026-0001",
		RawData: []byte(`{"description": "test"}`),
	}

	result, err := env.ExecuteActivity(exampleTriageActivity, input)
	if err != nil {
		t.Fatalf("activity error: %v", err)
	}

	var output workflows.TriageOutput
	if err := result.Get(&output); err != nil {
		t.Fatalf("decode result: %v", err)
	}

	if output.Priority != "high" {
		t.Errorf("Priority = %q, want %q", output.Priority, "high")
	}
	if output.AIScore != 0.85 {
		t.Errorf("AIScore = %f, want 0.85", output.AIScore)
	}
}

// --- Example: testing a workflow with mocked activities ---

// applyPatchActivity is a stub activity for testing. In production,
// this would be the real PatchApplyActivities.ApplyPatch implementation.
func applyPatchActivity(_ context.Context, _ workflows.ApplyPatchInput) (*workflows.ApplyPatchOutput, error) {
	// Stub — overridden by mocks in tests.
	return nil, nil
}

// exampleProductBackportWorkflow is a simplified workflow for demonstration.
// The real implementation would be more complex with signal handling.
func exampleProductBackportWorkflow(ctx tworkflow.Context, input workflows.ProductBackportInput) (*workflows.ProductBackportOutput, error) {
	actOpts := tworkflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 3,
		},
	}
	ctx = tworkflow.WithActivityOptions(ctx, actOpts)

	// Stage 7: Apply patch. Use function reference, not string name.
	var applyResult workflows.ApplyPatchOutput
	err := tworkflow.ExecuteActivity(ctx, applyPatchActivity, workflows.ApplyPatchInput{
		Strategy: "clean",
	}).Get(ctx, &applyResult)
	if err != nil {
		return &workflows.ProductBackportOutput{
			WorkItemID:    input.TraceID + ":" + input.Product + ":" + input.Package,
			Product:       input.Product,
			Package:       input.Package,
			TerminalState: "failed_manual",
		}, nil
	}

	if !applyResult.Success {
		return &workflows.ProductBackportOutput{
			WorkItemID:    input.TraceID + ":" + input.Product + ":" + input.Package,
			Product:       input.Product,
			Package:       input.Package,
			TerminalState: "failed_manual",
		}, nil
	}

	return &workflows.ProductBackportOutput{
		WorkItemID:    input.TraceID + ":" + input.Product + ":" + input.Package,
		Product:       input.Product,
		Package:       input.Package,
		TerminalState: "sr_created",
		SRID:          "SR-12345",
	}, nil
}

func TestProductBackportWorkflow_CleanApply(t *testing.T) {
	env := workflows.NewTestEnv(t)

	// Register the activity, then mock its return value.
	env.RegisterActivity(applyPatchActivity)
	env.OnActivity(applyPatchActivity, mock.Anything, mock.Anything).
		Return(&workflows.ApplyPatchOutput{
			Success:             true,
			Method:              "clean",
			HumanReviewRequired: false,
		}, nil)

	input := workflows.ProductBackportInput{
		TraceID:  "trace-1",
		CVEID:    "CVE-2026-0001",
		Product:  "SLE-15-SP6",
		Package:  "kernel-source",
		Priority: "high",
	}

	env.ExecuteWorkflow(exampleProductBackportWorkflow, input)

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}

	var result workflows.ProductBackportOutput
	if err := env.GetWorkflowResult(&result); err != nil {
		t.Fatalf("get result: %v", err)
	}

	if result.TerminalState != "sr_created" {
		t.Errorf("TerminalState = %q, want %q", result.TerminalState, "sr_created")
	}
	if result.Product != "SLE-15-SP6" {
		t.Errorf("Product = %q, want %q", result.Product, "SLE-15-SP6")
	}
}

func TestProductBackportWorkflow_ApplyFails(t *testing.T) {
	env := workflows.NewTestEnv(t)

	// Register the activity, then mock failure.
	env.RegisterActivity(applyPatchActivity)
	env.OnActivity(applyPatchActivity, mock.Anything, mock.Anything).
		Return(&workflows.ApplyPatchOutput{
			Success:     false,
			RejectFiles: []string{"drivers/net/ethernet/foo.c.rej"},
		}, nil)

	input := workflows.ProductBackportInput{
		TraceID: "trace-2",
		CVEID:   "CVE-2026-0002",
		Product: "SLE-15-SP5",
		Package: "kernel-source",
	}

	env.ExecuteWorkflow(exampleProductBackportWorkflow, input)

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}

	var result workflows.ProductBackportOutput
	if err := env.GetWorkflowResult(&result); err != nil {
		t.Fatalf("get result: %v", err)
	}

	if result.TerminalState != "failed_manual" {
		t.Errorf("TerminalState = %q, want %q", result.TerminalState, "failed_manual")
	}
}

// --- Example: testing signal handling ---

// exampleWorkflowWithSignal demonstrates testing a workflow that waits
// for a human intervention signal.
func exampleWorkflowWithSignal(ctx tworkflow.Context, input workflows.ProductBackportInput) (*workflows.ProductBackportOutput, error) {
	// Simulate waiting for human intervention.
	signalCh := tworkflow.GetSignalChannel(ctx, workflows.SignalHumanInterventionSubmitted)

	var signal workflows.HumanInterventionSubmittedSignal
	signalCh.Receive(ctx, &signal)

	// After receiving intervention, continue to completion.
	return &workflows.ProductBackportOutput{
		WorkItemID:    input.TraceID + ":" + input.Product + ":" + input.Package,
		Product:       input.Product,
		Package:       input.Package,
		TerminalState: "sr_created",
	}, nil
}

func TestWorkflowWithSignal(t *testing.T) {
	env := workflows.NewTestEnv(t)

	// Schedule a signal to be delivered during workflow execution.
	// The callback runs when the workflow is blocked (waiting for signal).
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(
			workflows.SignalHumanInterventionSubmitted,
			workflows.HumanInterventionSubmittedSignal{
				WorkspaceRef: "/workspaces/trace-3/SLE-15-SP6/glibc",
				Actor:        "jmassaguerpla",
				AuthMethod:   "fido2-webauthn",
				Timestamp:    time.Now(),
			},
		)
	}, 0) // 0 delay = send as soon as workflow blocks.

	input := workflows.ProductBackportInput{
		TraceID: "trace-3",
		CVEID:   "CVE-2026-0003",
		Product: "SLE-15-SP6",
		Package: "glibc",
	}

	env.ExecuteWorkflow(exampleWorkflowWithSignal, input)

	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete after signal")
	}

	var result workflows.ProductBackportOutput
	if err := env.GetWorkflowResult(&result); err != nil {
		t.Fatalf("get result: %v", err)
	}

	if result.TerminalState != "sr_created" {
		t.Errorf("TerminalState = %q, want %q", result.TerminalState, "sr_created")
	}
}
