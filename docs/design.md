# Kaketsugi (kkt) — CVE Backport Automation Pipeline Design Specification

## Overview

A Kubernetes-native pipeline of loosely coupled microservices that automates the lifecycle of a CVE fix from ingestion through submit request. Each stage consumes from and emits to a pipeline-owned event bus (NATS JetStream), carries all required context in its message envelope, and is independently scalable. Orchestration is managed by Temporal.

## Architecture Principles

- **Event-driven choreography with centralized orchestration.** Stages communicate via a pipeline-owned event bus (NATS JetStream — available in the SUSE Application Collection, lightweight, Kubernetes-native, persistent, replayable). This is distinct from the IBS RabbitMQ instance, which the pipeline consumes read-only for build result notifications (Stage 10). A dedicated orchestrator service built on Temporal (self-hosted, PostgreSQL persistence backend) watches the event stream and maintains aggregate CVE state (one CVE → N product work items). Temporal provides durable execution across long-lived workflows (days/weeks per CVE), native fan-out via child workflows, signal-driven human-in-the-loop waits, and per-child cancellation on CVE state changes.
- **Stateless stages.** Each stage receives a self-contained message envelope and produces output events. No shared mutable state between stages.
- **Plugin architecture.** Package-type-specific behavior (patch naming, spec file manipulation, review method, test harness) is dispatched through a plugin interface keyed on package type. Default plugins handle the common RPM-with-spec-patches case and the kernel-source case.
- **Reproducible, disposable workspaces.** Work directories are created on demand, backed by content-addressable storage (OBS source links or git refs), and reaped on completion. Preserved on failure for human intervention — developers pick up a workspace that is fully prepared with source, patches, reject files, and context, not a bare ticket.
- **Audit log.** Every stage emits structured audit events to a tamper-evident log (append-only, signed). Required for Common Criteria compliance and operational forensics.
- **Serialization per (package, product).** Work items targeting the same (package, product release) tuple are serialized in the queue to prevent concurrent patch-application conflicts.

## Message Envelope

Every inter-stage message carries a standard envelope:

```
{
  "trace_id":        "<globally unique, assigned at ingestion>",
  "cve_id":          "CVE-YYYY-NNNNN",
  "work_item_id":    "<trace_id>:<product>:<package>",
  "stage":           "<emitting stage name>",
  "timestamp":       "<ISO 8601>",
  "provenance": {
    "patch_apply_method":  null | "clean" | "fuzz" | "git-merge" | "manual" | ...,
    "fuzz_offset":         null | <int>,
    "diffstat_original":   null | { ... },
    "diffstat_applied":    null | { ... },
    "prerequisites":       [],
    "human_review_required": false,
    "human_review_reasons":  [],
    "human_interventions":   []
  },
  "payload":         { <stage-specific data> }
}
```

The `provenance` block accumulates through the pipeline. Each stage appends to it; no stage overwrites prior entries. The review stage and human reviewers use provenance to calibrate confidence.

---

## Pipeline Stages

### Stage 0: CVE Ingestion (out of scope)

CVEs are ingested into SMASH by external processes. This pipeline begins at the SMASH boundary.

---

### Stage 1: SMASH Monitor

**Input:** SMASH API polling (or webhook if available).
**Output:** `cve.discovered` event, or `cve.state_changed` event.

Watches SMASH for:
- New CVE entries → emits `cve.discovered`.
- State transitions on existing CVEs (disputed, rejected, amended, rescored) → emits `cve.state_changed`. The orchestrator uses state changes to deprioritize, cancel, or re-route in-flight work items.

Polling interval is configurable; default 60s. Deduplicates against a local cursor (last-seen timestamp or sequence ID).

---

### Stage 2: Triage & Prioritization

**Input:** `cve.discovered` event.
**Output:** `cve.triaged` event with severity classification and priority score.

Uses existing CLI triage tooling (wrapped as a container). The tool produces an "AI Score" which is the primary prioritization signal. Additional factors are used to adjust queue priority:
- Exploit availability: CISA KEV membership, EPSS score above threshold.
- Affected-product count (estimated; refined at Stage 4).
- Package criticality tier (kernel, glibc, openssl = tier 1; etc.).
- CVSS base score (from SMASH or NVD) — used as a weak signal only; the AI Score has better discrimination.

Priority score determines queue ordering. The orchestrator may re-prioritize on `cve.state_changed`.

---

### Stage 3: Fix Acquisition

**Input:** `cve.triaged` event.
**Output:** `fix.acquired` event (patch content + metadata) or `fix.pending_input` event.

**Branch: fix identified (common for kernel CVEs)**
- Fetch the patch from the referenced commit (git or URL).
- Extract: commit hash, author, subject line, `Fixes:` tag (if present), `Cc: stable` (if present).
- Emit `fix.acquired` with patch content and metadata.

**Branch: no fix identified**
- Look up the package maintainer from SMASH or a maintained roster.
- Dispatch alert (Slack, email, browser notification — configurable per maintainer).
- Expose a CLI/API endpoint for the maintainer to submit a patch reference.
- On receipt, validate and emit `fix.acquired`.
- Timeout policy: escalate after configurable interval (default 72h for non-critical, 24h for critical).

All fixes are discrete patches. Version bumps are prohibited by policy.

---

### Stage 4: Affected Product Identification

**Input:** `fix.acquired` event (includes `Fixes:` tag or manually identified introduction point).
**Output:** One `product.affected` event per affected (product, package) tuple.

Determines the version at which the vulnerability was introduced. Then, for each active product release stream:

1. Retrieve the package source for that release. Source of truth is pluggable:
   - **Default (IBS):** Download the package source via IBS APIs.
   - **Kernel plugin:** Use the kernel-source git repository.
   - Other source backends registered via the plugin interface.
2. Check whether the vulnerable code path exists in that release's version.
3. **Already-fixed detection:** Before emitting, check whether the fix is already present:
   - Kernel: check if the patch is in `series.conf` or if the commit is an ancestor of the release branch.
   - RPM packages: check spec file patch list, changelog entries, or patch content matching.
   - If already fixed → emit `product.already_fixed` (audit log only, no further work).
4. If affected and not already fixed → emit `product.affected`.

Downloaded source packages are cached in a content-addressable store keyed on (package, product, source revision). This cache is reused by Stage 6 and across CVEs.

This stage is the fan-out point. The orchestrator tracks all emitted `product.affected` events for a given `trace_id` and manages aggregate completion state.

---

### Stage 5: Prerequisite Analysis

**Input:** `product.affected` event.
**Output:** `prerequisites.resolved` event (patch + ordered list of prerequisite patches, possibly empty).

Determines whether the fix depends on commits not present in the target:

1. **Git history walk (kernel and git-backed packages):** Between the target's base version and the fix commit, identify intervening commits that touch the same files and functions. Filter to those that change interfaces, data structures, or control flow the fix depends on.
2. **Heuristic analysis (non-git packages):** Attempt dry-run patch application. If rejects occur, analyze reject hunks to identify context lines that differ, and search upstream history for the commits that changed them.
3. **Output:** Ordered list of prerequisite patches (may be empty). If prerequisites are identified and cannot be automatically resolved, tag `human_review_required = true` with reason `"unresolved_prerequisites"`.

This is the stage where an LLM-driven analysis module would eventually plug in (out of scope for this iteration).

---

### Stage 6: Workspace Creation

**Input:** `prerequisites.resolved` event.
**Output:** `workspace.ready` event.

For each affected (product, package):

1. Create an isolated workspace directory from the cached source (Stage 4).
2. Copy the fix patch and any prerequisite patches into the workspace.
3. **Patch naming:** `<normalized_subject>-<short_hash>.patch` — the short hash disambiguates collisions from similar commit subjects.
4. **Spec file integration** (plugin-dispatched):
   - **Default (RPM spec):** Add `PatchNNN:` directive and `%patchNNN` application to the spec file.
   - **Kernel plugin:** Add patch to `series.conf` in the appropriate sorted section, following topological upstream commit order.
   - Other package types via registered plugins.
5. Emit `workspace.ready` with workspace path and contents manifest.

Workspaces are reproducible: given the same inputs (source revision + patches), the workspace is identical. On retry, the workspace is recreated from scratch, not resumed.

---

### Stage 7: Patch Application (multi-strategy, sequential)

**Input:** `workspace.ready` event.
**Output:** `patch.applied` event (success) or `patch.failed` event (all strategies exhausted).

Strategies are attempted in order. On first success, emit and proceed. Each strategy updates the `provenance` block.

**Strategy 7a: Clean apply**
- `patch -p1 --dry-run` then `patch -p1`.
- If success → `provenance.patch_apply_method = "clean"`, `human_review_required = false`.

**Strategy 7b: Fuzz apply**
- `patch -p1 --fuzz=2`.
- If success → `provenance.patch_apply_method = "fuzz"`, `provenance.fuzz_offset = <N>`, `human_review_required = true`, reason `"fuzz_applied"`.
- Capture diffstat of what was actually applied vs. the original patch.

**Strategy 7c: Git three-way merge**
- Initialize a temporary git repo, apply via `git apply --3way`.
- If success → `provenance.patch_apply_method = "git-merge"`, `human_review_required = true`, reason `"three_way_merge"`.
- Capture diffstat.

**Strategy 7d: AI-assisted cherry-pick (Boro)**
- Use NVIDIA's [Boro](https://github.com/NVIDIA/boro) `apply` subcommand, which performs `git cherry-pick` with AI-driven conflict resolution, validator gating, and backport gap detection.
- Boro's two-model architecture (bulk model + validation model) provides built-in review of conflict resolutions before committing.
- If success → `provenance.patch_apply_method = "boro-apply"`, `human_review_required = true`, reason `"ai_conflict_resolution"`.
- Capture Boro's JSON output (resolution details, validator decisions, gap check results) as provenance.

**Strategy 7e–7n: Additional strategies (plugin slots)**
- Reserved for future strategies including LLM-driven patch adaptation.
- Each registers with a strategy name and confidence level.

**All strategies exhausted:**
- Emit `patch.failed`. Orchestrator routes to the human intervention system (see "Human Intervention Workspaces" below).
- Workspace is preserved with all reject files, prerequisite analysis, and original patch intact.
- On human submission → re-inject at Stage 8 (semantic equivalence check) with `provenance.patch_apply_method = "manual"`.

---

### Stage 8: Semantic Equivalence Check

**Input:** `patch.applied` event where `patch_apply_method != "clean"`.
**Output:** Updated `patch.applied` event with equivalence analysis in provenance.

When a patch was applied with any method other than clean:

1. Diff the original patch hunks against the actually-applied changes.
2. Identify: context-only differences (low risk), changed variable/function names (medium risk), changed logic (high risk).
3. Append `provenance.diffstat_original`, `provenance.diffstat_applied`, and a risk classification.
4. If high risk → add reason `"semantic_divergence"` to `human_review_reasons`.

For clean applies, this stage is skipped (pass-through).

---

### Stage 9: Review

**Input:** `patch.applied` event (with full provenance).
**Output:** `review.passed` or `review.failed` event.

Dispatch is plugin-based:

- **Kernel plugin:** Submit to Sashiko. Sashiko receives the full provenance envelope, including apply method, prerequisite list, and semantic equivalence analysis.
- **Non-kernel Linux packages:** Use [Boro](https://github.com/NVIDIA/boro) `review` subcommand. Boro shares Sashiko's underlying review prompts but is oriented toward local patch-stack review rather than mailing-list review, making it a natural fit for the pipeline's backport use case. Boro also supports build and boot-test validation via virtme-ng, which can supplement the dedicated build/test stages.
- **Other packages:** Pluggable review implementations registered per package or package class.

If `human_review_required = true`:
- Route to human review queue in addition to (not instead of) automated review.
- Human reviewer sees: original patch, applied diff, provenance block, prerequisite chain, semantic equivalence report.
- Human approval is recorded in the audit log.

If `human_review_required = false` and automated review passes:
- Proceed without human intervention (long-term goal).

**Review failure (automated or human):**
- Emit `review.failed`. Route to the human intervention system with review feedback attached.
- On human submission (corrected patch) → re-inject at Stage 8.

---

### Stage 10: Build

**Input:** `review.passed` event.
**Output:** `build.succeeded` or `build.failed` event.

1. Create a temporary project in IBS (naming convention: `home:<service_account>:cve:<trace_id>:<product>`).
2. Commit the modified package source.
3. Subscribe to build results on the IBS RabbitMQ instance (read-only; this is the IBS-managed bus, not the pipeline event bus).
4. On build result received, translate to a pipeline event and emit on the pipeline event bus:
   - On success → emit `build.succeeded`. Tag the temporary project for cleanup (reap after configurable retention, default 7 days).
   - On failure → emit `build.failed`. Preserve the temporary project. Route to the human intervention system with build logs attached. On human submission (corrected patch) → re-inject at Stage 8.

**Lifecycle management:** A reaper cron job cleans up temporary projects older than the retention period. Projects associated with failed builds are exempt until manually resolved.

---

### Stage 11: Test

**Input:** `build.succeeded` event.
**Output:** `test.passed` or `test.failed` event.

- **Kernel plugin:** Boot test in a throwaway VM (at minimum). Additional test suites per product policy (LTP, kernel selftests, product-specific regression suites).
- **Default:** Run the package's registered test harness. Test harness selection is product-version-specific — the same package may have different test expectations across release streams.
- **No test harness registered:** Tag `human_review_required = true` with reason `"no_automated_tests"`. Emit `test.passed` with caveat.

**Test failure:**
- Emit `test.failed` with test logs and failure summary. Route to the human intervention system.
- On human submission (corrected patch) → re-inject at Stage 8. The previous build and test are invalidated.

---

### Stage 12: Submit Request Generation

**Input:** `test.passed` event.
**Output:** `sr.created` event.

**Batching logic:** Before creating a submit request, check the orchestrator for other work items targeting the same (package, product) that are also at Stage 12 or approaching it. If multiple CVE fixes are ready or nearly ready:
- Aggregate into a single submit request containing all patches.
- The SR description lists all CVE IDs addressed.
- The timeout for batching is short (configurable, default 4h) — don't block a critical fix waiting for a low-priority one.

Create the submit request in IBS. The package maintainer receives the SR for approval. The SR description includes:
- CVE ID(s).
- Patch provenance summary (apply method, review results, test results).
- Link to full audit trail.

---

## Cross-Cutting Concerns

### Orchestrator (Temporal)

**Infrastructure:** Temporal server cluster (self-hosted), PostgreSQL persistence backend, Go SDK for workflow and activity definitions. Deployed in the same Kubernetes cluster as the pipeline stages.

**Workflow structure:**

- **CVE Root Workflow** — one instance per `trace_id`. Spawned on `cve.discovered`. Long-running (days to weeks). Manages the lifecycle from triage through completion across all affected products.
- **Product Backport Child Workflow** — one instance per (product, package) tuple, spawned dynamically by the root workflow at Stage 4 fan-out. Runs Stages 5→12 for a single product. Reports completion or failure back to the parent.

**State machine per CVE Root Workflow:**

```
discovered → triaged → fix_acquired → [fan-out: spawn child per product] →
  awaiting_children → [fan-in: all children terminal] → complete
```

**State machine per Product Backport Child Workflow:**

```
affected → prerequisites_resolved → workspace_ready →
patch_applied → equivalence_checked → reviewed →
built → tested → sr_created

Failure re-injection loop (from any of: patch_applied, reviewed, built, tested):
  → awaiting_human_intervention → [human submits fix] →
  equivalence_checked → reviewed → built → tested → sr_created
```

Terminal states (either level): `already_fixed`, `not_affected`, `failed_manual`, `cancelled`.

**Signal handlers on the root workflow:**
- `cve.state_changed(disputed|rejected)` → cancel all running child workflows, set root state to `cancelled`.
- `cve.state_changed(rescored)` → update priority on queued child workflows (Temporal task queue priority).
- `cve.state_changed(amended)` → cancel running children, restart from Stage 3 with new fix reference.
- `fix.submitted` → resume root workflow from the human-input wait (Stage 3, no-fix branch).

**Signal handlers on child workflows:**
- `human_review.completed(approved|rejected)` → resume child from Stage 9 human review wait.
- `human_intervention.submitted(workspace_ref)` → validate submission, update provenance with intervention record, re-inject at Stage 8 (semantic equivalence check).
- `cancel` → clean up workspace, set state to `cancelled`, report to parent.

**Batching coordination:** Before a child workflow emits `sr.created`, it queries the parent for sibling children targeting the same (package, product) that are at or near Stage 12. The parent applies a short batching window (configurable, default 4h) and aggregates eligible SRs.

**Temporal configuration:**
- Task queue per stage (allows independent worker scaling).
- Activity retry policy: transient failures retry with exponential backoff (max 5 attempts, 1s→30s). Permanent failures (patch rejected, build failed) are non-retryable and route to `failed_manual`.
- Workflow execution timeout: 30 days (configurable). Alert on workflows approaching timeout.
- Search attributes: `cve_id`, `product`, `package`, `priority`, `current_stage` — enables querying across all active workflows for dashboards and operational tooling.

The orchestrator provides APIs for:
- Aggregate CVE status (how many products affected, how many complete, how many blocked).
- Per-product work item status.
- Manual intervention queue (all work items in `awaiting_human_intervention` or awaiting human review input).
- Retry/cancel/reprioritize operations.

### Observability

**Metrics (Prometheus):**
- Pipeline throughput: CVEs/day, work items/day, SRs/day.
- Stage latency: p50/p95/p99 per stage.
- Stage failure rates by failure category.
- Mean time from ingestion to SR.
- Queue depth per stage.
- Human intervention rate and mean time to human response.

**Dashboards (Grafana):**
- Pipeline overview: funnel visualization from ingestion to SR.
- Bottleneck identification: stage with highest queue depth or latency.
- Per-CVE tracking: status of all work items for a given CVE.
- Stuck work item alerting.

**Distributed tracing (OpenTelemetry):**
- `trace_id` propagated through all stages.
- Each stage is a span. Fan-out creates child spans.

### Audit Log

Every stage emits a structured audit event:

```
{
  "trace_id":      "...",
  "work_item_id":  "...",
  "stage":         "...",
  "action":        "...",
  "actor":         "<service_name>" | "<human_username>",
  "timestamp":     "<ISO 8601>",
  "input_hash":    "<SHA-256 of input message>",
  "output_hash":   "<SHA-256 of output message>",
  "decision":      "...",
  "rationale":     "..."
}
```

Stored in an append-only log. Hashed chain (each entry includes hash of prior entry) for tamper evidence. Retained per compliance policy.

### Error Handling & Retry

- Transient failures (network, IBS API timeouts): automatic retry with exponential backoff, configurable max attempts per stage.
- Permanent failures (patch doesn't apply, review/build/test fails): route to human intervention system. No automatic retry.
- Poison messages (malformed envelope, unexpected state): dead-letter queue. Alert on DLQ depth.

### Human Intervention Workspaces

When a work item fails at any stage from patch application (Stage 7) through testing (Stage 11), the developer who picks it up should find a workspace that is ready to work in — not a bare CVE ID and a "figure it out" message.

**Workspace contents (preserved on failure):**

Every intervention workspace contains:
- Package source for the target product release (already checked out).
- The original upstream patch.
- Any prerequisite patches identified at Stage 5.
- Reject files (`.rej`) from failed patch application attempts, if applicable.
- The provenance envelope: how the patch was applied (or why it wasn't), what review/build/test failures occurred, with logs.
- A `CONTEXT.md` generated summary: CVE description, affected function/subsystem, what the pipeline tried, what failed, and why.

**Access model — two modes, developer's choice:**

*Mode 1: Remote workspace (browser or SSH)*
- Workspaces needing intervention are provisioned as persistent, remotely accessible environments (e.g., VS Code Server / code-server, or SSH-accessible containers).
- The developer receives a notification (Slack, email) with a direct link to the workspace.
- The environment has the package build toolchain pre-installed for the target product, so the developer can edit, rebuild, and test locally within the workspace.
- On completion, the developer runs a CLI command (`kkt submit`) from within the workspace that packages the modified patch, records the developer's identity, and signals the Temporal child workflow to resume.

*Mode 2: Local checkout*
- A CLI tool (`kkt checkout <cve-id> [--product <product>]`) pulls all outstanding intervention workspaces for a CVE (or a specific product) to the developer's local machine.
- Without `--product`, all workspaces for that CVE with outstanding interventions are checked out in a single operation.
- Each workspace is a self-contained directory with the same contents as Mode 1.
- The developer works locally using their own tools and environment.
- On completion: `kkt submit <workspace-dir>` uploads the modified workspace contents and signals the Temporal child workflow.

**Submission and re-injection:**

Both modes converge on the same submit path:
1. The submit command captures: modified patch file(s), developer identity, freeform notes (optional).
2. Validates that the modified patch applies cleanly to the workspace's source baseline.
3. Records a `human_intervention` entry in provenance:
   ```
   {
     "actor":           "<developer_username>",
     "timestamp":       "<ISO 8601>",
     "failure_stage":   "patch_application" | "review" | "build" | "test",
     "failure_reason":  "<from original failure event>",
     "notes":           "<developer's description of changes>"
   }
   ```
4. Signals the Temporal child workflow with `human_intervention.submitted`.
5. The child workflow resumes at Stage 8 (semantic equivalence check) with `provenance.patch_apply_method = "manual"` and `human_review_required = true` (human-produced patches still go through automated review, build, and test).

**Bulk operations:**

- `kkt list` — show all work items awaiting intervention, filterable by CVE, product, package, failure stage, priority.
- `kkt checkout <cve-id>` — check out all outstanding workspaces for a CVE.
- `kkt submit --all <cve-id>` — submit all modified workspaces for a CVE in one operation.

**Workspace lifecycle:**

- Workspaces awaiting intervention are retained indefinitely (no automatic reaping).
- Stale workspace alerting: if a workspace has been awaiting intervention for longer than a configurable threshold (default 7 days), escalation notifications are sent.
- On CVE cancellation (disputed/rejected), outstanding intervention workspaces are reaped and developers are notified.

**Temporal integration:**

The child workflow enters an `awaiting_human_intervention` state, which is a Temporal workflow wait on the `human_intervention.submitted` signal. This wait is durable — it survives Temporal server restarts, redeployments, and has no timeout (governed by the workflow-level 30-day execution timeout, extendable). The Temporal search attribute `current_stage = "awaiting_human_intervention"` makes these queryable for dashboards and the `kkt list` CLI.

### Plugin Interface

Plugins register for a `(package_type, stage)` tuple and implement a defined interface per stage:

| Stage | Plugin Method |
|---|---|
| Source retrieval (Stage 4) | `get_source(product, package) → source_ref` |
| Already-fixed check (Stage 4) | `is_fixed(source_ref, patch) → bool` |
| Prerequisite analysis (Stage 5) | `find_prerequisites(source_ref, patch) → [patches]` |
| Spec integration (Stage 6) | `integrate_patch(workspace, patch) → modified_files` |
| Review (Stage 9) | `review(workspace, provenance) → pass/fail` |
| Test (Stage 11) | `test(build_result, product) → pass/fail` |

Default plugins handle standard RPM-with-spec-patches. Kernel plugin overrides all six. Additional plugins can be registered without modifying core pipeline code.

---

## Deployment

### Authentication & Authorization

All human-facing surfaces (web dashboard, CLI, remote workspaces) authenticate via Authentik as the OIDC identity provider. Service-to-service communication uses separate credentials. Every authenticated action is attributed to a specific identity in the audit log.

**Web dashboard (Temporal Web UI, Grafana, kkt dashboard)**
- OIDC Authorization Code flow via Authentik.
- Authentik is configured as an OIDC provider with two application entries: `kkt-web` (standard flow) and `kkt-web-elevated` (requires FIDO2/WebAuthn stage).
- The kkt web dashboard acts as an OIDC relying party. On first access, users are redirected to Authentik for login, then returned with an authorization code exchanged for ID and access tokens.
- Temporal Web UI and Grafana are placed behind the same OIDC proxy (Authentik's built-in proxy provider or a dedicated proxy like OAuth2 Proxy), so a single Authentik session grants read access to all pipeline dashboards.
- Privileged actions in the web UI (cancelling a CVE, approving a review, triggering a reprioritization) prompt a step-up authentication: the browser redirects to Authentik's elevated flow, the developer taps their hardware token, and a short-lived elevated session (45 minutes) is established. The elevated session is scoped to the kkt application — it does not affect other Authentik sessions.
- Group-based access control via Authentik groups mapped to roles:
  - `kkt-viewer`: read-only dashboard access, can view pipeline status and audit logs.
  - `kkt-developer`: can check out workspaces, submit patches, approve human review items (with step-up).
  - `kkt-admin`: can cancel/reprioritize CVEs, manage plugin configuration, access operational controls (with step-up).

**CLI (`kkt` commands) — two-tier authentication**

The CLI separates daily-use read/low-privilege operations from high-consequence actions using two authentication tiers, each with its own Authentik flow and token.

*Tier 1: Standard session (daily login)*

- OIDC Device Authorization Grant (RFC 8628). On first use each day:
  1. `kkt login` initiates the device flow — the CLI displays a URL and a user code.
  2. The developer opens the URL in a browser, authenticates with Authentik (password, SSO, or whatever the standard flow requires).
  3. The CLI polls Authentik's token endpoint and receives access + refresh tokens.
  4. Tokens are stored in `~/.config/kkt/credentials` (file permissions 0600).
- Token lifetime: 1h access token, 12h refresh token. One morning login covers the workday.
- Grants access to: `kkt list`, `kkt checkout`, `kkt status`, `kkt log`, dashboard read access — anything that reads state or checks out workspaces locally.

*Tier 2: Elevated session (hardware token, 45-minute window)*

- Triggered automatically when the developer runs a privileged command (`kkt submit`, `kkt approve`, `kkt cancel`, `kkt reprioritize`) without a valid elevated token.
- Can also be triggered explicitly with `kkt elevate`.
- Flow:
  1. The CLI initiates a second device authorization flow against a separate Authentik application entry (`kkt-elevated`) that requires a FIDO2/WebAuthn authentication stage.
  2. The developer opens the URL, taps their hardware token in the browser.
  3. The CLI receives an elevated access token with an `acr` (Authentication Context Class Reference) claim indicating the hardware-authenticated level.
  4. The elevated token is stored alongside the standard token in `~/.config/kkt/credentials`.
- Elevated token lifetime: 45 minutes, no refresh token. After expiry, the next privileged command triggers the flow again.
- The kkt backend validates the `acr` claim on every privileged API call. If the claim is missing, expired, or indicates a lower authentication level, the request is rejected with a 403 and a message directing the user to run `kkt elevate` or retry the command (which will auto-trigger the flow).

*Tier mapping:*

| Operation | Required tier |
|---|---|
| `kkt list`, `kkt status`, `kkt log` | Standard |
| `kkt checkout` | Standard |
| Dashboard read access | Standard |
| `kkt submit` | Elevated |
| `kkt approve`, `kkt reject` (human review) | Elevated |
| `kkt cancel`, `kkt reprioritize` | Elevated |
| `kkt submit --all` (bulk submit) | Elevated |
| Plugin/pipeline configuration changes | Elevated |

- `kkt logout` revokes both the standard refresh token and any active elevated token, and clears stored credentials.
- The user identity from both token tiers (Authentik username / email) is recorded in the provenance block and audit log for every action. Elevated actions additionally record the authentication method (`fido2-webauthn`) and the timestamp of the hardware token tap.

**Remote workspaces (Mode 1: code-server / SSH)**
- Code-server instances are fronted by Authentik's proxy provider. The developer clicks the workspace link, authenticates once via Authentik if no active session exists, and is proxied through to the code-server instance. No separate credentials for the workspace.
- SSH access (optional): developers register their SSH public keys in Authentik (or a synced LDAP directory). The workspace containers run an SSH server that validates keys against Authentik's LDAP outpost or a synced `authorized_keys` file. SSH sessions are attributed to the key owner in the audit log.

**Service-to-service authentication**
- Pipeline stages authenticate to internal APIs (SMASH, IBS, NATS, Temporal) using service accounts, not user tokens. These are distinct from human identities.
- Authentik service accounts with OIDC Client Credentials Grant are used where the downstream service supports OIDC (e.g., the kkt API itself).
- For services that require static credentials (IBS API keys, SMASH tokens, Slack webhooks), credentials are stored in Kubernetes Secrets (or Vault) and mounted into stage containers. These are not routed through Authentik.
- NATS JetStream: authentication via NATS NKeys or JWT-based auth (NATS has its own auth system; service account credentials are provisioned at deployment time, not through Authentik).
- Temporal: namespace-level access control with mTLS between workers and the Temporal server. The Temporal Web UI is separately gated by the OIDC proxy.

**Authorization model**

The kkt API backend enforces authorization based on Authentik group membership (conveyed via OIDC token claims) and authentication tier (standard vs. elevated, conveyed via the `acr` claim):

| Action | Required role | Required tier |
|---|---|---|
| View pipeline status, audit logs | `kkt-viewer` | Standard |
| `kkt list`, `kkt status`, `kkt log` | `kkt-developer` | Standard |
| `kkt checkout` | `kkt-developer` | Standard |
| `kkt submit` | `kkt-developer` | Elevated |
| Approve/reject human review items | `kkt-developer` | Elevated |
| Cancel/reprioritize CVEs | `kkt-admin` | Elevated |
| Manage plugins, pipeline configuration | `kkt-admin` | Elevated |
| Access Temporal operational controls | `kkt-admin` | Elevated |

Group membership is managed in Authentik. Authentik's OIDC provider is configured to include group claims in the ID token. The kkt backend extracts group membership from the token and evaluates it against the authorization matrix on each request.

### Infrastructure

- Each stage is a container image, deployed as a Kubernetes Deployment. Temporal activity workers are deployed as Deployments with HPA based on task queue depth.
- **Temporal server:** Deployed via Helm chart (from SUSE Application Collection). PostgreSQL backend (dedicated instance or shared with appropriate connection pooling). Temporal Web UI for operational visibility.
- **Pipeline event bus (NATS JetStream):** Clustered, persistent streams with replay (from SUSE Application Collection). All inter-stage communication flows through this. Separate from IBS infrastructure.
- **IBS RabbitMQ:** Consumed read-only by the Stage 10 bridge service for build result notifications. No pipeline messages are published to it.
- Workspace storage: PersistentVolumes or object storage (MinIO/S3) for the content-addressable source cache.
- Secrets: IBS credentials, SMASH API keys, Slack tokens — managed via Kubernetes Secrets or Vault.
- Existing CLI tools are containerized as-is (thin wrapper, stdin/stdout or CLI args, exit code mapping to success/failure events).
