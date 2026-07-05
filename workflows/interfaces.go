// Package workflows defines the Temporal workflow and activity interfaces
// for the Kaketsugi CVE backport pipeline.
//
// There are two workflow types:
//   - CVERootWorkflow: one instance per CVE (trace_id). Manages the lifecycle
//     from triage through completion across all affected products.
//   - ProductBackportWorkflow: one instance per (product, package) tuple.
//     Spawned as a child of CVERootWorkflow at the fan-out point (Stage 4).
//     Runs Stages 5–12 for a single product.
package workflows

import (
	"context"
	"time"
)

// --- Workflow Inputs and Outputs ---

// CVERootInput is the input to the CVE root workflow.
type CVERootInput struct {
	TraceID string `json:"trace_id"`
	CVEID   string `json:"cve_id"`
}

// CVERootOutput is the terminal output of the CVE root workflow.
type CVERootOutput struct {
	TraceID         string                           `json:"trace_id"`
	CVEID           string                           `json:"cve_id"`
	TerminalState   string                           `json:"terminal_state"` // "complete", "cancelled"
	ProductOutcomes map[string]ProductBackportOutput `json:"product_outcomes"`
	CompletedAt     time.Time                        `json:"completed_at"`
}

// ProductBackportInput is the input to a product backport child workflow.
type ProductBackportInput struct {
	TraceID   string    `json:"trace_id"`
	CVEID     string    `json:"cve_id"`
	Product   string    `json:"product"`
	Package   string    `json:"package"`
	FixPatch  PatchRef  `json:"fix_patch"`
	SourceRef SourceRef `json:"source_ref"`
	Priority  string    `json:"priority"`
}

// ProductBackportOutput is the terminal output of a product backport child workflow.
type ProductBackportOutput struct {
	WorkItemID    string `json:"work_item_id"`
	Product       string `json:"product"`
	Package       string `json:"package"`
	TerminalState string `json:"terminal_state"` // "sr_created", "already_fixed", "not_affected", "failed_manual", "cancelled"
	SRID          string `json:"sr_id,omitempty"`
}

// --- Signal Types ---

// CVEStateChangedSignal is sent to the root workflow when a CVE's state
// changes in SMASH (disputed, rejected, rescored, amended).
type CVEStateChangedSignal struct {
	NewState  string    `json:"new_state"` // "disputed", "rejected", "rescored", "amended"
	NewScore  *int      `json:"new_score,omitempty"`
	NewFixRef string    `json:"new_fix_ref,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// FixSubmittedSignal is sent to the root workflow when a maintainer provides
// a fix reference for a CVE that had no identified fix.
type FixSubmittedSignal struct {
	FixRef    string    `json:"fix_ref"`
	Submitter string    `json:"submitter"`
	Timestamp time.Time `json:"timestamp"`
}

// HumanInterventionSubmittedSignal is sent to a child workflow when a developer
// submits a corrected patch via `kkt submit`.
type HumanInterventionSubmittedSignal struct {
	WorkspaceRef string    `json:"workspace_ref"`
	Actor        string    `json:"actor"`
	AuthMethod   string    `json:"auth_method"`
	Notes        string    `json:"notes,omitempty"`
	Timestamp    time.Time `json:"timestamp"`
}

// HumanReviewCompletedSignal is sent to a child workflow when a human
// reviewer approves or rejects a patch.
type HumanReviewCompletedSignal struct {
	Verdict   string    `json:"verdict"` // "approved", "rejected"
	Reviewer  string    `json:"reviewer"`
	Comments  string    `json:"comments,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// --- Shared Types ---

// PatchRef identifies a patch and its provenance.
type PatchRef struct {
	CommitHash string `json:"commit_hash"`
	Subject    string `json:"subject"`
	FixesTag   string `json:"fixes_tag,omitempty"`
	PatchURL   string `json:"patch_url,omitempty"`
	Content    []byte `json:"content,omitempty"` // Raw patch content; omitted in NATS messages, populated in activity inputs.
}

// SourceRef identifies a package source for a specific product release.
type SourceRef struct {
	Product    string `json:"product"`
	Package    string `json:"package"`
	SourceType string `json:"source_type"` // "ibs", "git", or plugin-defined
	SourceURL  string `json:"source_url"`
	Revision   string `json:"revision"`
	CacheKey   string `json:"cache_key"`
}

// WorkspaceRef identifies a prepared workspace.
type WorkspaceRef struct {
	WorkItemID string   `json:"work_item_id"`
	Path       string   `json:"path"`
	PatchFiles []string `json:"patch_files"`
	SpecFile   string   `json:"spec_file,omitempty"`
}

// --- Activity Interfaces ---
//
// Each activity corresponds to a pipeline stage. Activities are executed by
// Temporal workers and communicate results back to the workflow. The actual
// implementation may invoke NATS, external CLI tools, or internal Go code.
//
// Activities are grouped by stage. Each stage's activities are registered
// on a dedicated task queue to allow independent scaling.

// MonitorActivities corresponds to Stage 1: SMASH Monitor.
type MonitorActivities interface {
	// PollSMASH checks SMASH for new or changed CVEs since the given cursor.
	// Returns discovered CVEs and the new cursor position.
	PollSMASH(ctx context.Context, input PollSMASHInput) (*PollSMASHOutput, error)
}

type PollSMASHInput struct {
	Cursor    string `json:"cursor"`
	BatchSize int    `json:"batch_size"`
}

type PollSMASHOutput struct {
	Discoveries  []CVEDiscovery   `json:"discoveries"`
	StateChanges []CVEStateChange `json:"state_changes"`
	NewCursor    string           `json:"new_cursor"`
}

type CVEDiscovery struct {
	CVEID       string `json:"cve_id"`
	Description string `json:"description"`
	RawData     []byte `json:"raw_data"` // SMASH API response, preserved for audit.
}

type CVEStateChange struct {
	CVEID    string `json:"cve_id"`
	OldState string `json:"old_state"`
	NewState string `json:"new_state"`
}

// TriageActivities corresponds to Stage 2: Triage & Prioritization.
type TriageActivities interface {
	// Triage invokes the existing triage CLI tool and returns the AI Score
	// and computed priority.
	Triage(ctx context.Context, input TriageInput) (*TriageOutput, error)
}

type TriageInput struct {
	CVEID   string `json:"cve_id"`
	RawData []byte `json:"raw_data"`
}

type TriageOutput struct {
	AIScore      float64 `json:"ai_score"`
	CVSSScore    float64 `json:"cvss_score"`
	EPSSScore    float64 `json:"epss_score"`
	InCISAKEV    bool    `json:"in_cisa_kev"`
	Priority     string  `json:"priority"` // "critical", "high", "medium", "low"
	PriorityRank int     `json:"priority_rank"`
}

// FixAcquisitionActivities corresponds to Stage 3: Fix Acquisition.
type FixAcquisitionActivities interface {
	// FetchFix retrieves the fix patch from the identified source.
	FetchFix(ctx context.Context, input FetchFixInput) (*FetchFixOutput, error)

	// NotifyMaintainer sends an alert requesting fix identification.
	NotifyMaintainer(ctx context.Context, input NotifyMaintainerInput) error
}

type FetchFixInput struct {
	CVEID   string `json:"cve_id"`
	FixRef  string `json:"fix_ref"`  // Commit hash, URL, or other reference.
	FixType string `json:"fix_type"` // "commit", "url", "manual"
}

type FetchFixOutput struct {
	Patch    PatchRef          `json:"patch"`
	Metadata map[string]string `json:"metadata"` // Author, date, Cc: stable, etc.
}

type NotifyMaintainerInput struct {
	CVEID      string   `json:"cve_id"`
	Package    string   `json:"package"`
	Maintainer string   `json:"maintainer"`
	Channels   []string `json:"channels"` // "slack", "email"
}

// ProductScanActivities corresponds to Stage 4: Affected Product Identification.
type ProductScanActivities interface {
	// GetAffectedProducts determines which product releases contain the
	// vulnerable code and do not already have the fix.
	GetAffectedProducts(ctx context.Context, input ProductScanInput) (*ProductScanOutput, error)
}

type ProductScanInput struct {
	CVEID        string   `json:"cve_id"`
	Patch        PatchRef `json:"patch"`
	IntroducedIn string   `json:"introduced_in,omitempty"` // Version or commit where bug was introduced.
}

type ProductScanOutput struct {
	Affected     []AffectedProduct `json:"affected"`
	AlreadyFixed []string          `json:"already_fixed"` // Product names.
	NotAffected  []string          `json:"not_affected"`  // Product names.
}

type AffectedProduct struct {
	Product   string    `json:"product"`
	Package   string    `json:"package"`
	SourceRef SourceRef `json:"source_ref"`
}

// PrereqActivities corresponds to Stage 5: Prerequisite Analysis.
type PrereqActivities interface {
	// AnalyzePrerequisites identifies patches that must be applied before
	// the fix can be applied to the target.
	AnalyzePrerequisites(ctx context.Context, input PrereqInput) (*PrereqOutput, error)
}

type PrereqInput struct {
	SourceRef SourceRef `json:"source_ref"`
	Patch     PatchRef  `json:"patch"`
}

type PrereqOutput struct {
	Prerequisites       []PatchRef `json:"prerequisites"` // Ordered.
	HumanReviewRequired bool       `json:"human_review_required"`
	Reason              string     `json:"reason,omitempty"` // e.g., "unresolved_prerequisites"
}

// WorkspaceActivities corresponds to Stage 6: Workspace Creation.
type WorkspaceActivities interface {
	// CreateWorkspace sets up an isolated workspace with the package source
	// and patches.
	CreateWorkspace(ctx context.Context, input CreateWorkspaceInput) (*CreateWorkspaceOutput, error)

	// ProvisionRemoteWorkspace makes a workspace accessible for human
	// intervention (code-server or SSH).
	ProvisionRemoteWorkspace(ctx context.Context, input ProvisionWorkspaceInput) (*ProvisionWorkspaceOutput, error)

	// CleanupWorkspace removes a workspace after completion.
	CleanupWorkspace(ctx context.Context, workspaceRef WorkspaceRef) error
}

type CreateWorkspaceInput struct {
	WorkItemID    string     `json:"work_item_id"`
	SourceRef     SourceRef  `json:"source_ref"`
	FixPatch      PatchRef   `json:"fix_patch"`
	Prerequisites []PatchRef `json:"prerequisites"`
	PluginType    string     `json:"plugin_type"` // "rpm-spec", "kernel", or plugin-defined.
}

type CreateWorkspaceOutput struct {
	Workspace WorkspaceRef `json:"workspace"`
}

type ProvisionWorkspaceInput struct {
	Workspace     WorkspaceRef `json:"workspace"`
	FailureStage  string       `json:"failure_stage"`
	FailureReason string       `json:"failure_reason"`
	Logs          string       `json:"logs,omitempty"`
}

type ProvisionWorkspaceOutput struct {
	AccessURL string `json:"access_url"` // code-server URL or SSH connection string.
}

// PatchApplyActivities corresponds to Stage 7: Patch Application.
type PatchApplyActivities interface {
	// ApplyPatch attempts to apply the patch using the specified strategy.
	ApplyPatch(ctx context.Context, input ApplyPatchInput) (*ApplyPatchOutput, error)
}

type ApplyPatchInput struct {
	Workspace WorkspaceRef `json:"workspace"`
	Strategy  string       `json:"strategy"` // "clean", "fuzz", "git-merge", "boro-apply"
}

type ApplyPatchOutput struct {
	Success             bool              `json:"success"`
	Method              string            `json:"method"`
	FuzzOffset          *int              `json:"fuzz_offset,omitempty"`
	DiffstatOriginal    map[string]string `json:"diffstat_original,omitempty"`
	DiffstatApplied     map[string]string `json:"diffstat_applied,omitempty"`
	HumanReviewRequired bool              `json:"human_review_required"`
	HumanReviewReasons  []string          `json:"human_review_reasons,omitempty"`
	RejectFiles         []string          `json:"reject_files,omitempty"` // Populated on failure.
}

// EquivalenceActivities corresponds to Stage 8: Semantic Equivalence Check.
type EquivalenceActivities interface {
	// CheckEquivalence compares the original patch against what was applied.
	CheckEquivalence(ctx context.Context, input EquivalenceInput) (*EquivalenceOutput, error)
}

type EquivalenceInput struct {
	Workspace        WorkspaceRef      `json:"workspace"`
	DiffstatOriginal map[string]string `json:"diffstat_original"`
	DiffstatApplied  map[string]string `json:"diffstat_applied"`
}

type EquivalenceOutput struct {
	Risk               string   `json:"risk"` // "low", "medium", "high"
	ContextOnlyChanges []string `json:"context_only_changes,omitempty"`
	NameChanges        []string `json:"name_changes,omitempty"`
	LogicChanges       []string `json:"logic_changes,omitempty"`
}

// ReviewActivities corresponds to Stage 9: Review.
type ReviewActivities interface {
	// Review dispatches to the appropriate review tool (Sashiko, Boro, or plugin).
	Review(ctx context.Context, input ReviewInput) (*ReviewOutput, error)
}

type ReviewInput struct {
	Workspace  WorkspaceRef `json:"workspace"`
	PluginType string       `json:"plugin_type"` // "kernel" → Sashiko, "linux-pkg" → Boro, or plugin-defined.
	Provenance []byte       `json:"provenance"`  // JSON-encoded provenance block.
}

type ReviewOutput struct {
	Verdict  string   `json:"verdict"` // "pass", "fail", "pass_with_comments"
	Reviewer string   `json:"reviewer"`
	Comments []string `json:"comments,omitempty"`
}

// BuildActivities corresponds to Stage 10: Build.
type BuildActivities interface {
	// SubmitBuild commits the package to a temporary IBS project and waits for result.
	SubmitBuild(ctx context.Context, input BuildInput) (*BuildOutput, error)

	// CleanupProject removes a temporary IBS project.
	CleanupProject(ctx context.Context, ibsProject string) error
}

type BuildInput struct {
	Workspace  WorkspaceRef `json:"workspace"`
	Product    string       `json:"product"`
	IBSProject string       `json:"ibs_project"` // Naming convention: home:<svc>:cve:<trace_id>:<product>
}

type BuildOutput struct {
	Success       bool              `json:"success"`
	IBSProject    string            `json:"ibs_project"`
	BuildLogURL   string            `json:"build_log_url"`
	Architectures map[string]string `json:"architectures"` // arch → "succeeded"/"failed"/"excluded"
}

// TestActivities corresponds to Stage 11: Test.
type TestActivities interface {
	// RunTests executes the test harness for the package.
	RunTests(ctx context.Context, input TestInput) (*TestOutput, error)
}

type TestInput struct {
	BuildOutput BuildOutput `json:"build_output"`
	Product     string      `json:"product"`
	Package     string      `json:"package"`
	PluginType  string      `json:"plugin_type"`
}

type TestOutput struct {
	Success bool   `json:"success"`
	Harness string `json:"harness"`
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Skipped int    `json:"skipped"`
	LogURL  string `json:"log_url"`
}

// SubmitActivities corresponds to Stage 12: Submit Request Generation.
type SubmitActivities interface {
	// CreateSubmitRequest generates an SR in IBS.
	CreateSubmitRequest(ctx context.Context, input SubmitInput) (*SubmitOutput, error)
}

type SubmitInput struct {
	Workspace  WorkspaceRef `json:"workspace"`
	Product    string       `json:"product"`
	Package    string       `json:"package"`
	CVEIDs     []string     `json:"cve_ids"`    // May include batched CVEs.
	Provenance []byte       `json:"provenance"` // JSON-encoded provenance block.
	IBSProject string       `json:"ibs_project"`
}

type SubmitOutput struct {
	SRID        string `json:"sr_id"`
	SubmitURL   string `json:"submit_url"`
	Description string `json:"description"`
}

// --- Signal Channel Names ---
// These constants define the Temporal signal channel names used by workflows.
const (
	SignalCVEStateChanged            = "cve.state_changed"
	SignalFixSubmitted               = "fix.submitted"
	SignalHumanInterventionSubmitted = "human_intervention.submitted"
	SignalHumanReviewCompleted       = "human_review.completed"
	SignalCancel                     = "cancel"
)

// --- Task Queue Names ---
// Each stage has its own task queue to allow independent worker scaling.
const (
	TaskQueueMonitor      = "kkt-monitor"
	TaskQueueTriage       = "kkt-triage"
	TaskQueueFixAcquire   = "kkt-fix-acquire"
	TaskQueueProductScan  = "kkt-product-scan"
	TaskQueuePrereq       = "kkt-prereq"
	TaskQueueWorkspace    = "kkt-workspace"
	TaskQueuePatchApply   = "kkt-patch-apply"
	TaskQueueEquivalence  = "kkt-equivalence"
	TaskQueueReview       = "kkt-review"
	TaskQueueBuild        = "kkt-build"
	TaskQueueTest         = "kkt-test"
	TaskQueueSubmit       = "kkt-submit"
	TaskQueueOrchestrator = "kkt-orchestrator"
)

// --- Search Attribute Keys ---
// Registered with Temporal for workflow visibility queries.
const (
	SearchAttrCVEID        = "KktCveId"
	SearchAttrProduct      = "KktProduct"
	SearchAttrPackage      = "KktPackage"
	SearchAttrPriority     = "KktPriority"
	SearchAttrCurrentStage = "KktCurrentStage"
)
