package kktnats_test

import (
	"testing"
	"time"

	"github.com/SUSE/kaketsugi/internal/envelope"
	kktnats "github.com/SUSE/kaketsugi/internal/nats"
)

func TestPublishAndConsume(t *testing.T) {
	// StartTestServer gives us an embedded NATS server with JetStream
	// and a connected client — no external dependencies needed.
	_, client := kktnats.StartTestServer(t)

	// Create an envelope.
	traceID := envelope.NewTraceID()
	env := envelope.New(
		traceID,
		"CVE-2026-0001",
		envelope.NewWorkItemID(traceID, "_", "_"),
		envelope.StageMonitor,
		envelope.EventCVEDiscovered,
	)
	if err := env.SetPayload(map[string]string{"description": "test CVE"}); err != nil {
		t.Fatalf("set payload: %v", err)
	}

	// Publish.
	kktnats.PublishTestEnvelope(t, client, env, envelope.PriorityMedium)

	// Consume and verify.
	received := kktnats.WaitForMessage(t, client,
		"test-triage",
		"kkt.stage.monitor.cve.discovered",
		3*time.Second,
	)

	if received.CVEID != "CVE-2026-0001" {
		t.Errorf("CVEID = %q, want %q", received.CVEID, "CVE-2026-0001")
	}
	if received.EventType != envelope.EventCVEDiscovered {
		t.Errorf("EventType = %q, want %q", received.EventType, envelope.EventCVEDiscovered)
	}
	if received.TraceID != traceID {
		t.Errorf("TraceID = %q, want %q", received.TraceID, traceID)
	}

	var payload map[string]string
	if err := received.UnmarshalPayload(&payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["description"] != "test CVE" {
		t.Errorf("payload description = %q, want %q", payload["description"], "test CVE")
	}
}

func TestFanOutSubjects(t *testing.T) {
	_, client := kktnats.StartTestServer(t)

	traceID := envelope.NewTraceID()

	// Create a post-fan-out envelope with product and package.
	env := envelope.New(
		traceID,
		"CVE-2026-0002",
		envelope.NewWorkItemID(traceID, "SLE-15-SP6", "kernel-source"),
		envelope.StagePatchApply,
		envelope.EventPatchApplied,
	)
	method := envelope.ApplyClean
	env.Provenance.PatchApplyMethod = &method

	kktnats.PublishTestEnvelope(t, client, env, envelope.PriorityHigh)

	// Consume with a wildcard filter matching the product.
	received := kktnats.WaitForMessage(t, client,
		"test-equivalence",
		"kkt.stage.patch_apply.patch.applied.>",
		3*time.Second,
	)

	if received.CVEID != "CVE-2026-0002" {
		t.Errorf("CVEID = %q, want %q", received.CVEID, "CVE-2026-0002")
	}
	if *received.Provenance.PatchApplyMethod != envelope.ApplyClean {
		t.Errorf("PatchApplyMethod = %v, want %v", *received.Provenance.PatchApplyMethod, envelope.ApplyClean)
	}
}

func TestAuditPublish(t *testing.T) {
	_, client := kktnats.StartTestServer(t)

	event := kktnats.NewAuditEvent(
		"trace-1",
		"trace-1:SLE-15-SP6:glibc",
		"patch_apply",
		"apply_clean",
		"kkt-patch-apply",
	)
	event.Decision = "success"
	event.InputHash = kktnats.HashData([]byte("test input"))
	event.OutputHash = kktnats.HashData([]byte("test output"))

	ctx := t
	_ = ctx // audit publish test just verifies no error
	// The audit stream doesn't have a consumer set up in the test helper,
	// but the publish should succeed against the KKT_AUDIT stream.
	if err := client.PublishAudit(t.Context(), event); err != nil {
		t.Fatalf("publish audit event: %v", err)
	}
}
