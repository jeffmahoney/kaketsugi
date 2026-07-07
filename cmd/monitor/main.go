// kkt-monitor is the Stage 1 pipeline service. It polls the SMASH API
// for new and changed security issues and emits cve.discovered and
// cve.state_changed events to the pipeline event bus.
//
// Polling strategy:
//   - On each tick, query /api/issues/ filtered to category=security with
//     min_modification_date set to the last successful poll timestamp.
//   - For each returned issue, compare against the local state cache:
//   - New issue (not in cache) → emit cve.discovered.
//   - Known issue with changed state → emit cve.state_changed.
//   - Known issue with other changes (severity, etc.) → emit cve.state_changed.
//   - Update the local state cache and advance the cursor.
//
// The cursor (last poll timestamp) is persisted to a file so restarts
// resume from where they left off.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/renameio/v2"

	"github.com/SUSE/kaketsugi/internal/envelope"
	"github.com/SUSE/kaketsugi/internal/smash"
)

// issueState tracks the last-seen state of an issue for change detection.
type issueState struct {
	State    string `json:"state"`
	Severity string `json:"severity"`
}

// actionableStates are SMASH issue states where work may still be needed.
// Issues in any other state (Ignore, Resolved, Deleted, etc.) are skipped
// unless they're already being tracked (in which case a state_changed event
// is emitted so the orchestrator can cancel in-flight work).
var actionableStates = map[string]bool{
	"new":      true,
	"analysis": true,
	"analyzed": true,
}

// isActionable returns true if the issue state indicates work may be needed.
func isActionable(state string) bool {
	return actionableStates[strings.ToLower(state)]
}

// hasAffectedPackages returns true if at least one affected_packages entry
// has a relation indicating work is needed (i.e., "Affected").
func hasAffectedPackages(pkgs []smash.AffectedPackage) bool {
	for _, pkg := range pkgs {
		if pkg.Relation != nil && pkg.Relation.String() == "Affected" {
			return true
		}
	}
	return false
}

// monitorState holds the persistent cursor and state cache.
type monitorState struct {
	LastPoll   time.Time          `json:"last_poll"`
	IssueCache map[int]issueState `json:"issue_cache"`
}

// Config holds monitor configuration.
type monitorConfig struct {
	SMASHBaseURL string
	SMASHToken   string
	NATSUrl      string
	PollInterval time.Duration
	StatePath    string
	Debug        bool
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx, cancel := signal.NotifyContext(
		context.Background(), syscall.SIGINT, syscall.SIGTERM,
	)
	defer cancel()

	cfg := monitorConfig{
		SMASHBaseURL: envOrDefault("SMASH_API_URL", "https://smash.suse.internal"),
		SMASHToken:   envOrDefault("SMASH_API_TOKEN", ""),
		NATSUrl:      envOrDefault("NATS_URL", "nats://localhost:4222"),
		PollInterval: parseDuration(envOrDefault("POLL_INTERVAL", "60s"), 60*time.Second),
		StatePath:    envOrDefault("STATE_PATH", "/var/lib/kkt-monitor/state.json"),
		Debug:        os.Getenv("KKT_DEBUG") == "1" || hasFlag("--debug"),
	}

	// Initialize SMASH client.
	smashClient := smash.NewClient(smash.Config{
		BaseURL: cfg.SMASHBaseURL,
		Token:   cfg.SMASHToken,
	})

	// Initialize publisher (NATS or stdout).
	var pub Publisher
	if cfg.Debug {
		logger.Info("debug mode: events will be written to stdout")
		pub = &debugPublisher{}
	} else {
		var err error
		pub, err = newNATSPublisher(cfg.NATSUrl, logger)
		if err != nil {
			logger.Error("failed to connect to NATS", "error", err)
			os.Exit(1)
		}
	}
	defer pub.Close()

	// Load or initialize state.
	state := loadState(cfg.StatePath, logger)

	monitor := &Monitor{
		smash:  smashClient,
		pub:    pub,
		state:  state,
		cfg:    cfg,
		logger: logger,
		mu:     sync.Mutex{},
	}

	logger.Info("monitor starting",
		"poll_interval", cfg.PollInterval,
		"cursor", state.LastPoll,
		"cached_issues", len(state.IssueCache),
	)

	monitor.run(ctx)
}

// Monitor polls SMASH and emits pipeline events.
type Monitor struct {
	smash  *smash.Client
	pub    Publisher
	state  *monitorState
	cfg    monitorConfig
	logger *slog.Logger
	mu     sync.Mutex
}

func (m *Monitor) run(ctx context.Context) {
	// Run an immediate poll, then tick on the interval.
	m.poll(ctx)

	ticker := time.NewTicker(m.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.logger.Info("monitor shutting down")
			return
		case <-ticker.C:
			m.poll(ctx)
		}
	}
}

func (m *Monitor) poll(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.logger.Debug("polling SMASH",
		"min_modification_date", m.state.LastPoll,
	)

	query := smash.IssueQuery{
		Category:            "security",
		MinModificationDate: &m.state.LastPoll,
		Ordering:            "modified_date",
		PageSize:            100,
	}

	issues, err := m.smash.ListAllIssues(ctx, query)
	if err != nil {
		m.logger.Error("SMASH poll failed", "error", err)
		return
	}

	m.logger.Info("poll complete",
		"issues_returned", len(issues),
	)

	var newCount, changedCount, skippedCount int
	var latestMod time.Time

	for _, issue := range issues {
		// Track the latest modification date for the cursor.
		if issue.ModifiedDate != nil && issue.ModifiedDate.After(latestMod) {
			latestMod = *issue.ModifiedDate
		}

		// Extract CVE ID from references.
		cveID := extractCVEID(issue)
		if cveID == "" {
			m.logger.Debug("skipping issue without CVE reference",
				"issue_id", issue.ID,
				"name", issue.Name,
			)
			continue
		}

		cached, known := m.state.IssueCache[issue.ID]

		if known {
			// Tracked issue — check for state or severity changes.
			if cached.State != issue.State || cached.Severity != issue.Severity {
				if err := m.emitStateChanged(ctx, issue, cveID, cached); err != nil {
					m.logger.Error("emit cve.state_changed failed",
						"cve_id", cveID,
						"error", err,
					)
					continue
				}
				changedCount++

				// Update cache with new state.
				m.state.IssueCache[issue.ID] = issueState{
					State:    issue.State,
					Severity: issue.Severity,
				}

				// If it transitioned to a terminal state, remove from cache
				// so we don't keep tracking it.
				if !isActionable(issue.State) {
					delete(m.state.IssueCache, issue.ID)
				}
			}
			continue
		}

		// New issue — only emit if it's in an actionable state and has
		// affected packages that need work.
		if !isActionable(issue.State) {
			skippedCount++
			continue
		}

		// Skip issues with no affected packages or where all packages
		// are already "Released", "Not affected", or "Ignore".
		if len(issue.AffectedPackages) > 0 && !hasAffectedPackages(issue.AffectedPackages) {
			skippedCount++
			continue
		}

		if err := m.emitDiscovered(ctx, issue, cveID); err != nil {
			m.logger.Error("emit cve.discovered failed",
				"cve_id", cveID,
				"error", err,
			)
			continue
		}
		newCount++

		// Cache the issue so we track future state changes.
		m.state.IssueCache[issue.ID] = issueState{
			State:    issue.State,
			Severity: issue.Severity,
		}
	}

	// Advance cursor.
	if !latestMod.IsZero() {
		// Add a small delta to avoid re-processing the last item.
		m.state.LastPoll = latestMod.Add(1 * time.Second)
	}

	if newCount > 0 || changedCount > 0 || skippedCount > 0 {
		m.logger.Info("events emitted",
			"new", newCount,
			"changed", changedCount,
			"skipped", skippedCount,
		)
	}

	saveState(m.cfg.StatePath, m.state, m.logger)
}

// --- Event emission ---

// DiscoveredPayload is the payload for cve.discovered events.
type DiscoveredPayload struct {
	IssueID          int                     `json:"issue_id"`
	IssueName        string                  `json:"issue_name"`
	Description      string                  `json:"description"`
	Summary          string                  `json:"summary"`
	Severity         string                  `json:"severity"`
	UIURL            string                  `json:"ui_url"`
	References       []smash.Reference       `json:"references"`
	CVSS             []smash.CVSSEntry       `json:"cvss"`
	AffectedPackages []smash.AffectedPackage `json:"affected_packages"`
}

func (m *Monitor) emitDiscovered(ctx context.Context, issue smash.Issue, cveID string) error {
	traceID := envelope.NewTraceID()
	workItemID := envelope.NewWorkItemID(traceID, "_", "_")

	env := envelope.New(
		traceID, cveID, workItemID,
		envelope.StageMonitor,
		envelope.EventCVEDiscovered,
	)

	payload := DiscoveredPayload{
		IssueID:          issue.ID,
		IssueName:        issue.Name,
		Description:      issue.Description,
		Summary:          issue.Summary,
		Severity:         issue.Severity,
		UIURL:            issue.UIURL,
		References:       issue.References,
		CVSS:             issue.CVSS,
		AffectedPackages: issue.AffectedPackages,
	}
	if err := env.SetPayload(payload); err != nil {
		return fmt.Errorf("set payload: %w", err)
	}

	priority := severityToPriority(issue.Severity)
	if err := m.pub.Publish(ctx, env, priority); err != nil {
		return fmt.Errorf("publish: %w", err)
	}

	m.logger.Info("cve.discovered",
		"cve_id", cveID,
		"trace_id", traceID,
		"severity", issue.Severity,
		"issue_id", issue.ID,
	)
	return nil
}

// StateChangedPayload is the payload for cve.state_changed events.
type StateChangedPayload struct {
	IssueID     int    `json:"issue_id"`
	IssueName   string `json:"issue_name"`
	OldState    string `json:"old_state"`
	NewState    string `json:"new_state"`
	OldSeverity string `json:"old_severity"`
	NewSeverity string `json:"new_severity"`
}

func (m *Monitor) emitStateChanged(
	ctx context.Context,
	issue smash.Issue,
	cveID string,
	prev issueState,
) error {
	// For state changes, we don't create a new trace — the orchestrator
	// should match this to the existing CVE by cve_id. Use a placeholder
	// trace_id that the orchestrator will resolve.
	traceID := envelope.NewTraceID()
	workItemID := envelope.NewWorkItemID(traceID, "_", "_")

	env := envelope.New(
		traceID, cveID, workItemID,
		envelope.StageMonitor,
		envelope.EventCVEStateChanged,
	)

	payload := StateChangedPayload{
		IssueID:     issue.ID,
		IssueName:   issue.Name,
		OldState:    prev.State,
		NewState:    issue.State,
		OldSeverity: prev.Severity,
		NewSeverity: issue.Severity,
	}
	if err := env.SetPayload(payload); err != nil {
		return fmt.Errorf("set payload: %w", err)
	}

	priority := severityToPriority(issue.Severity)
	if err := m.pub.Publish(ctx, env, priority); err != nil {
		return fmt.Errorf("publish: %w", err)
	}

	m.logger.Info("cve.state_changed",
		"cve_id", cveID,
		"issue_id", issue.ID,
		"old_state", prev.State,
		"new_state", issue.State,
	)
	return nil
}

// --- Helpers ---

// extractCVEID finds the first CVE-* reference name from an issue.
func extractCVEID(issue smash.Issue) string {
	for _, ref := range issue.References {
		if len(ref.Name) > 4 && ref.Name[:4] == "CVE-" {
			return ref.Name
		}
	}
	return ""
}

func severityToPriority(severity string) envelope.Priority {
	switch severity {
	case "critical":
		return envelope.PriorityCritical
	case "important":
		return envelope.PriorityHigh
	case "moderate":
		return envelope.PriorityMedium
	default:
		return envelope.PriorityLow
	}
}

// --- State persistence ---

func loadState(path string, logger *slog.Logger) *monitorState {
	data, err := os.ReadFile(path)
	if err != nil {
		logger.Info("no existing state, starting fresh",
			"path", path,
		)
		return &monitorState{
			LastPoll:   time.Now().Add(-24 * time.Hour),
			IssueCache: make(map[int]issueState),
		}
	}
	var state monitorState
	if err := json.Unmarshal(data, &state); err != nil {
		logger.Warn("corrupt state file, starting fresh",
			"path", path,
			"error", err,
		)
		return &monitorState{
			LastPoll:   time.Now().Add(-24 * time.Hour),
			IssueCache: make(map[int]issueState),
		}
	}
	if state.IssueCache == nil {
		state.IssueCache = make(map[int]issueState)
	}
	return &state
}

func saveState(path string, state *monitorState, logger *slog.Logger) {
	data, err := json.Marshal(state)
	if err != nil {
		logger.Error("marshal state failed", "error", err)
		return
	}
	if err := renameio.WriteFile(path, data, 0o600); err != nil {
		logger.Error("save state failed",
			"path", path,
			"error", err,
		)
	}
}

func parseDuration(s string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return fallback
	}
	return d
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func hasFlag(name string) bool {
	for _, arg := range os.Args[1:] {
		if arg == name {
			return true
		}
	}
	return false
}
