// Package workflows provides test helpers for Temporal workflow and activity
// testing. Uses the Temporal SDK's built-in test environment — no Temporal
// server required.
//
// The test environment runs workflows synchronously and in-memory:
//   - Timers are auto-advanced (a 30-day workflow timeout completes instantly).
//   - Activities can be mocked or run with real implementations.
//   - Signals can be sent at any point during execution.
//   - Child workflow spawning is tracked and assertable.
//
// Usage:
//
//	func TestMyWorkflow(t *testing.T) {
//	    suite := &testsuite.WorkflowTestSuite{}
//	    env := suite.NewTestWorkflowEnvironment()
//	    // Register activities, mock them, etc.
//	    env.ExecuteWorkflow(MyWorkflow, input)
//	    require.True(t, env.IsWorkflowCompleted())
//	    require.NoError(t, env.GetWorkflowError())
//	}
package workflows

import (
	"testing"

	"go.temporal.io/sdk/testsuite"
)

// NewTestEnv creates a configured Temporal test workflow environment.
// The environment simulates Temporal execution entirely in-memory:
// no server, no database, no network calls.
//
// Activities are NOT automatically registered. For unit tests, mock them:
//
//	env := workflows.NewTestEnv(t)
//	env.OnActivity(myActivity, mock.Anything).Return(result, nil)
//
// For integration tests with real activity implementations:
//
//	env := workflows.NewTestEnv(t)
//	env.RegisterActivity(myRealActivity)
func NewTestEnv(t *testing.T) *testsuite.TestWorkflowEnvironment {
	t.Helper()
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()
	t.Cleanup(func() {
		env.AssertExpectations(t)
	})
	return env
}

// NewTestActivityEnv creates a Temporal test activity environment.
// Use this to test individual activity functions in isolation without
// a workflow wrapping them.
//
//	env := workflows.NewTestActivityEnv(t)
//	result, err := env.ExecuteActivity(MyActivity, input)
func NewTestActivityEnv(t *testing.T) *testsuite.TestActivityEnvironment {
	t.Helper()
	suite := &testsuite.WorkflowTestSuite{}
	return suite.NewTestActivityEnvironment()
}
