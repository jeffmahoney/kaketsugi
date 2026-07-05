package envelope

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNewEnvelope(t *testing.T) {
	traceID := "01912345-6789-7abc-8def-0123456789ab"
	cveID := "CVE-2026-1234"
	workItemID := traceID + ":SLE-15-SP6:kernel-source"

	env := New(traceID, cveID, workItemID, StagePatchApply, EventPatchApplied)

	if env.TraceID != traceID {
		t.Errorf("TraceID = %q, want %q", env.TraceID, traceID)
	}
	if env.CVEID != cveID {
		t.Errorf("CVEID = %q, want %q", env.CVEID, cveID)
	}
	if env.SchemaVersion != SchemaVersion {
		t.Errorf("SchemaVersion = %q, want %q", env.SchemaVersion, SchemaVersion)
	}
	if env.Provenance.HumanReviewRequired {
		t.Error("HumanReviewRequired should be false by default")
	}
	if len(env.Provenance.Prerequisites) != 0 {
		t.Error("Prerequisites should be empty by default")
	}
}

func TestSetAndUnmarshalPayload(t *testing.T) {
	type testPayload struct {
		Strategy string `json:"strategy"`
		Success  bool   `json:"success"`
	}

	env := New("trace-1", "CVE-2026-0001", "trace-1:_:_", StagePatchApply, EventPatchApplied)

	input := testPayload{Strategy: "clean", Success: true}
	if err := env.SetPayload(input); err != nil {
		t.Fatalf("SetPayload: %v", err)
	}

	var output testPayload
	if err := env.UnmarshalPayload(&output); err != nil {
		t.Fatalf("UnmarshalPayload: %v", err)
	}
	if output.Strategy != "clean" || !output.Success {
		t.Errorf("payload roundtrip: got %+v, want %+v", output, input)
	}
}

func TestMarshalUnmarshalRoundtrip(t *testing.T) {
	env := New("trace-1", "CVE-2026-0001", "trace-1:SLE-15-SP6:glibc", StageReview, EventReviewPassed)
	method := ApplyFuzz
	env.Provenance.PatchApplyMethod = &method
	offset := 3
	env.Provenance.FuzzOffset = &offset
	env.Provenance.AddHumanReviewReason("fuzz_applied")

	if err := env.SetPayload(map[string]string{"reviewer": "sashiko"}); err != nil {
		t.Fatalf("SetPayload: %v", err)
	}

	data, err := env.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	restored, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if restored.CVEID != env.CVEID {
		t.Errorf("CVEID = %q, want %q", restored.CVEID, env.CVEID)
	}
	if *restored.Provenance.PatchApplyMethod != ApplyFuzz {
		t.Errorf("PatchApplyMethod = %v, want %v", *restored.Provenance.PatchApplyMethod, ApplyFuzz)
	}
	if *restored.Provenance.FuzzOffset != 3 {
		t.Errorf("FuzzOffset = %d, want 3", *restored.Provenance.FuzzOffset)
	}
	if !restored.Provenance.HumanReviewRequired {
		t.Error("HumanReviewRequired should be true after AddHumanReviewReason")
	}
	if len(restored.Provenance.HumanReviewReasons) != 1 || restored.Provenance.HumanReviewReasons[0] != "fuzz_applied" {
		t.Errorf("HumanReviewReasons = %v, want [fuzz_applied]", restored.Provenance.HumanReviewReasons)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*Envelope)
		wantErr bool
	}{
		{
			name:    "valid envelope",
			modify:  func(e *Envelope) {},
			wantErr: false,
		},
		{
			name:    "missing trace_id",
			modify:  func(e *Envelope) { e.TraceID = "" },
			wantErr: true,
		},
		{
			name:    "missing cve_id",
			modify:  func(e *Envelope) { e.CVEID = "" },
			wantErr: true,
		},
		{
			name:    "missing work_item_id",
			modify:  func(e *Envelope) { e.WorkItemID = "" },
			wantErr: true,
		},
		{
			name:    "missing stage",
			modify:  func(e *Envelope) { e.Stage = "" },
			wantErr: true,
		},
		{
			name:    "missing event_type",
			modify:  func(e *Envelope) { e.EventType = "" },
			wantErr: true,
		},
		{
			name:    "zero timestamp",
			modify:  func(e *Envelope) { e.Timestamp = time.Time{} },
			wantErr: true,
		},
		{
			name:    "wrong schema version",
			modify:  func(e *Envelope) { e.SchemaVersion = "99.0.0" },
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := New("trace-1", "CVE-2026-0001", "trace-1:_:_", StageMonitor, EventCVEDiscovered)
			tt.modify(env)
			err := env.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAddHumanReviewReasonDedup(t *testing.T) {
	p := &Provenance{
		HumanReviewReasons: make([]string, 0),
	}
	p.AddHumanReviewReason("fuzz_applied")
	p.AddHumanReviewReason("fuzz_applied")
	p.AddHumanReviewReason("semantic_divergence")

	if len(p.HumanReviewReasons) != 2 {
		t.Errorf("expected 2 reasons after dedup, got %d: %v", len(p.HumanReviewReasons), p.HumanReviewReasons)
	}
}

func TestNewWorkItemID(t *testing.T) {
	id := NewWorkItemID("trace-1", "SLE-15-SP6", "kernel-source")
	if id != "trace-1:SLE-15-SP6:kernel-source" {
		t.Errorf("WorkItemID = %q, want %q", id, "trace-1:SLE-15-SP6:kernel-source")
	}
}

func TestPayloadNilError(t *testing.T) {
	env := New("trace-1", "CVE-2026-0001", "trace-1:_:_", StageMonitor, EventCVEDiscovered)
	var out map[string]string
	if err := env.UnmarshalPayload(&out); err == nil {
		t.Error("expected error when unmarshaling nil payload")
	}
}

func TestJSONFieldNames(t *testing.T) {
	env := New("trace-1", "CVE-2026-0001", "trace-1:_:_", StageMonitor, EventCVEDiscovered)
	data, _ := env.Marshal()

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal to map: %v", err)
	}

	required := []string{"trace_id", "cve_id", "work_item_id", "stage", "event_type", "timestamp", "schema_version", "provenance"}
	for _, field := range required {
		if _, ok := raw[field]; !ok {
			t.Errorf("missing JSON field %q", field)
		}
	}
}
