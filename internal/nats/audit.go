package kktnats

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

// AuditEvent is a structured audit log entry emitted by every stage.
type AuditEvent struct {
	TraceID    string    `json:"trace_id"`
	WorkItemID string    `json:"work_item_id"`
	Stage      string    `json:"stage"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor"` // Service name or human username.
	Timestamp  time.Time `json:"timestamp"`
	InputHash  string    `json:"input_hash"`
	OutputHash string    `json:"output_hash"`
	Decision   string    `json:"decision"`
	Rationale  string    `json:"rationale,omitempty"`
	PriorHash  string    `json:"prior_hash"` // Hash of the preceding audit event for tamper evidence.
}

// Marshal serializes the audit event to JSON.
func (a *AuditEvent) Marshal() ([]byte, error) {
	return json.Marshal(a)
}

// HashData computes the SHA-256 hash of arbitrary data, returning a hex string.
// Used to populate InputHash and OutputHash fields.
func HashData(data []byte) string {
	h := sha256.Sum256(data)
	return fmt.Sprintf("%x", h[:])
}

// NewAuditEvent creates an audit event with common fields populated.
func NewAuditEvent(traceID, workItemID, stage, action, actor string) *AuditEvent {
	return &AuditEvent{
		TraceID:    traceID,
		WorkItemID: workItemID,
		Stage:      stage,
		Action:     action,
		Actor:      actor,
		Timestamp:  time.Now().UTC(),
	}
}
