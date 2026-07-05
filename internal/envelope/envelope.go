// Package envelope provides the core message envelope types for the
// Kaketsugi pipeline. Every inter-stage message is wrapped in an Envelope.
// The provenance block accumulates through the pipeline; each stage appends
// to it, no stage overwrites prior entries.
package envelope

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Stage identifies a pipeline stage.
type Stage string

const (
	StageMonitor           Stage = "monitor"
	StageTriage            Stage = "triage"
	StageFixAcquisition    Stage = "fix_acquisition"
	StageProductScan       Stage = "product_scan"
	StagePrereqAnalysis    Stage = "prereq_analysis"
	StageWorkspace         Stage = "workspace"
	StagePatchApply        Stage = "patch_apply"
	StageEquivalence       Stage = "equivalence"
	StageReview            Stage = "review"
	StageBuild             Stage = "build"
	StageTest              Stage = "test"
	StageSubmit            Stage = "submit"
	StageOrchestrator      Stage = "orchestrator"
	StageHumanIntervention Stage = "human_intervention"
)

// EventType identifies a specific event within a stage.
type EventType string

const (
	EventCVEDiscovered     EventType = "cve.discovered"
	EventCVEStateChanged   EventType = "cve.state_changed"
	EventCVETriaged        EventType = "cve.triaged"
	EventFixAcquired       EventType = "fix.acquired"
	EventFixPendingInput   EventType = "fix.pending_input"
	EventProductAffected   EventType = "product.affected"
	EventProductFixed      EventType = "product.already_fixed"
	EventProductUnaffected EventType = "product.not_affected"
	EventPrereqResolved    EventType = "prerequisites.resolved"
	EventWorkspaceReady    EventType = "workspace.ready"
	EventPatchApplied      EventType = "patch.applied"
	EventPatchFailed       EventType = "patch.failed"
	EventEquivChecked      EventType = "equivalence.checked"
	EventReviewPassed      EventType = "review.passed"
	EventReviewFailed      EventType = "review.failed"
	EventBuildSucceeded    EventType = "build.succeeded"
	EventBuildFailed       EventType = "build.failed"
	EventTestPassed        EventType = "test.passed"
	EventTestFailed        EventType = "test.failed"
	EventSRCreated         EventType = "sr.created"
	EventInterventionReq   EventType = "intervention.requested"
	EventInterventionSub   EventType = "intervention.submitted"
)

// Priority levels for CVE processing.
type Priority string

const (
	PriorityCritical Priority = "critical"
	PriorityHigh     Priority = "high"
	PriorityMedium   Priority = "medium"
	PriorityLow      Priority = "low"
)

// PatchApplyMethod describes how a patch was applied.
type PatchApplyMethod string

const (
	ApplyClean    PatchApplyMethod = "clean"
	ApplyFuzz     PatchApplyMethod = "fuzz"
	ApplyGitMerge PatchApplyMethod = "git-merge"
	ApplyBoro     PatchApplyMethod = "boro-apply"
	ApplyManual   PatchApplyMethod = "manual"
)

// EquivalenceRisk classifies the semantic divergence risk.
type EquivalenceRisk string

const (
	RiskLow    EquivalenceRisk = "low"
	RiskMedium EquivalenceRisk = "medium"
	RiskHigh   EquivalenceRisk = "high"
)

// ReviewVerdict is the outcome of a review.
type ReviewVerdict string

const (
	VerdictPass         ReviewVerdict = "pass"
	VerdictFail         ReviewVerdict = "fail"
	VerdictPassComments ReviewVerdict = "pass_with_comments"
)

// SchemaVersion is the current envelope schema version.
const SchemaVersion = "1.0.0"

// Envelope is the standard wrapper for every inter-stage message.
type Envelope struct {
	TraceID       string          `json:"trace_id"`
	CVEID         string          `json:"cve_id"`
	WorkItemID    string          `json:"work_item_id"`
	Stage         Stage           `json:"stage"`
	EventType     EventType       `json:"event_type"`
	Timestamp     time.Time       `json:"timestamp"`
	SchemaVersion string          `json:"schema_version"`
	Provenance    Provenance      `json:"provenance"`
	Payload       json.RawMessage `json:"payload"`
}

// Provenance accumulates through the pipeline. Each stage appends; no stage
// overwrites prior entries.
type Provenance struct {
	PatchApplyMethod    *PatchApplyMethod   `json:"patch_apply_method"`
	FuzzOffset          *int                `json:"fuzz_offset,omitempty"`
	DiffstatOriginal    map[string]any      `json:"diffstat_original,omitempty"`
	DiffstatApplied     map[string]any      `json:"diffstat_applied,omitempty"`
	Prerequisites       []Prerequisite      `json:"prerequisites"`
	HumanReviewRequired bool                `json:"human_review_required"`
	HumanReviewReasons  []string            `json:"human_review_reasons"`
	HumanInterventions  []HumanIntervention `json:"human_interventions"`
	EquivalenceRisk     *EquivalenceRisk    `json:"equivalence_risk,omitempty"`
	ReviewResults       *ReviewResults      `json:"review_results,omitempty"`
	BuildResults        *BuildResults       `json:"build_results,omitempty"`
	TestResults         *TestResults        `json:"test_results,omitempty"`
}

// Prerequisite describes a patch that must be applied before the fix.
type Prerequisite struct {
	CommitHash string  `json:"commit_hash"`
	Subject    string  `json:"subject"`
	Status     string  `json:"status"` // "included", "missing", "not_required"
	PatchFile  *string `json:"patch_file,omitempty"`
}

// HumanIntervention records a developer's manual intervention.
type HumanIntervention struct {
	Actor         string    `json:"actor"`
	Timestamp     time.Time `json:"timestamp"`
	FailureStage  string    `json:"failure_stage"`
	FailureReason string    `json:"failure_reason"`
	Notes         string    `json:"notes,omitempty"`
	AuthMethod    string    `json:"auth_method"`
}

// ReviewResults captures the outcome of a review stage.
type ReviewResults struct {
	Reviewer string   `json:"reviewer"`
	Verdict  string   `json:"verdict"`
	Comments []string `json:"comments,omitempty"`
}

// BuildResults captures the outcome of a build stage.
type BuildResults struct {
	IBSProject    string            `json:"ibs_project"`
	BuildLogURL   string            `json:"build_log_url"`
	Architectures map[string]string `json:"architectures"`
}

// TestResults captures the outcome of a test stage.
type TestResults struct {
	Harness string `json:"harness"`
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Skipped int    `json:"skipped"`
	LogURL  string `json:"log_url"`
}

// NewTraceID generates a new UUID v7 trace ID (time-ordered).
func NewTraceID() string {
	id, err := uuid.NewV7()
	if err != nil {
		// Fall back to v4 if v7 generation fails (should not happen).
		return uuid.New().String()
	}
	return id.String()
}

// NewWorkItemID constructs a work item ID from components.
// For pre-fan-out stages, use "_" for product and pkg.
func NewWorkItemID(traceID, product, pkg string) string {
	return fmt.Sprintf("%s:%s:%s", traceID, product, pkg)
}

// New creates a new Envelope with required fields populated.
// Payload should be set separately by marshaling stage-specific data.
func New(traceID, cveID, workItemID string, stage Stage, eventType EventType) *Envelope {
	return &Envelope{
		TraceID:       traceID,
		CVEID:         cveID,
		WorkItemID:    workItemID,
		Stage:         stage,
		EventType:     eventType,
		Timestamp:     time.Now().UTC(),
		SchemaVersion: SchemaVersion,
		Provenance: Provenance{
			Prerequisites:      make([]Prerequisite, 0),
			HumanReviewReasons: make([]string, 0),
			HumanInterventions: make([]HumanIntervention, 0),
		},
	}
}

// SetPayload marshals the given value and sets it as the envelope's payload.
func (e *Envelope) SetPayload(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}
	e.Payload = data
	return nil
}

// UnmarshalPayload unmarshals the envelope's payload into the given value.
func (e *Envelope) UnmarshalPayload(v any) error {
	if e.Payload == nil {
		return fmt.Errorf("payload is nil")
	}
	return json.Unmarshal(e.Payload, v)
}

// Marshal serializes the envelope to JSON.
func (e *Envelope) Marshal() ([]byte, error) {
	return json.Marshal(e)
}

// Unmarshal deserializes an envelope from JSON.
func Unmarshal(data []byte) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("unmarshal envelope: %w", err)
	}
	return &env, nil
}

// Validate performs basic structural validation on the envelope.
func (e *Envelope) Validate() error {
	if e.TraceID == "" {
		return fmt.Errorf("trace_id is required")
	}
	if e.CVEID == "" {
		return fmt.Errorf("cve_id is required")
	}
	if e.WorkItemID == "" {
		return fmt.Errorf("work_item_id is required")
	}
	if e.Stage == "" {
		return fmt.Errorf("stage is required")
	}
	if e.EventType == "" {
		return fmt.Errorf("event_type is required")
	}
	if e.Timestamp.IsZero() {
		return fmt.Errorf("timestamp is required")
	}
	if e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %q (expected %q)", e.SchemaVersion, SchemaVersion)
	}
	return nil
}

// AddHumanReviewReason appends a reason for human review and sets the flag.
func (p *Provenance) AddHumanReviewReason(reason string) {
	p.HumanReviewRequired = true
	// Avoid duplicates.
	for _, r := range p.HumanReviewReasons {
		if r == reason {
			return
		}
	}
	p.HumanReviewReasons = append(p.HumanReviewReasons, reason)
}

// AddIntervention records a human intervention.
func (p *Provenance) AddIntervention(intervention HumanIntervention) {
	p.HumanInterventions = append(p.HumanInterventions, intervention)
}
