# Kaketsugi Implementation Plan

## Phasing Strategy

The pipeline is implemented in phases that deliver incremental value. Each phase produces a deployable system that handles a progressively larger subset of CVEs without human intervention. The critical constraint is: **no phase should require all phases to be complete before it is useful.**

## Phase 0: Foundation (weeks 1–3)

**Goal:** Infrastructure and interface contracts. No pipeline stages yet, but everything needed to build and deploy them.

**Deliverables:**
- Go module initialized (`go.mod` with Temporal SDK, NATS client, OIDC libraries).
- Message envelope package (`internal/envelope`) with JSON Schema validation, serialization, and deserialization.
- NATS JetStream setup: stream creation, consumer configuration, helper package (`internal/nats`) with publish/subscribe wrappers and envelope-aware message handling.
- Temporal server deployed (Helm, PostgreSQL backend). Search attributes registered. Workflow and activity interfaces compiled (no implementation yet).
- kkt API skeleton: HTTP server with Authentik OIDC integration (standard + elevated tiers), health check, and stub endpoints for `list`, `status`, `log`.
- kkt CLI skeleton: `kkt login`, `kkt logout`, `kkt elevate`, `kkt list` (calls API), `kkt status` (calls API). Device authorization grant flow against Authentik.
- CI pipeline: build, lint (`golangci-lint`), test, container image build for each `cmd/` binary.
- Basic Grafana dashboard with NATS stream metrics and Temporal workflow counts.

**Validation:** `kkt login` authenticates against Authentik. `kkt list` returns an empty list. NATS and Temporal are deployed and healthy. A test message can be published to NATS and consumed by a stub subscriber.

## Phase 1: Happy Path — Clean Apply (weeks 4–8)

**Goal:** End-to-end pipeline for the simplest case: a CVE with an identified fix that applies cleanly to all affected products. Human sign-off at the SR stage.

**Deliverables:**
- Stage 1 (Monitor): SMASH API poller. Emits `cve.discovered` events. Configurable poll interval.
- Stage 2 (Triage): Wrapper around existing Python triage CLI. Containerized Python tool, invoked by Go stage via subprocess. Emits `cve.triaged`.
- Stage 3 (Fix Acquisition): Kernel path only (fetch commit by hash). Park the no-fix-identified and alerting path for Phase 3.
- Stage 4 (Product Scan): IBS source retrieval, already-fixed detection, affected product identification. Emits `product.affected` per product. Source caching.
- Stage 5 (Prereq Analysis): Stub implementation — returns empty prerequisite list. Sufficient for clean-apply cases.
- Stage 6 (Workspace): Create workspace, copy patch, integrate into spec file (RPM-spec plugin). Kernel plugin for `series.conf` integration.
- Stage 7 (Patch Apply): Strategy 7a only (clean apply with `patch -p1`). If clean apply fails, emit `patch.failed` and stop (no fallback strategies yet).
- Stage 8 (Equivalence): Pass-through for clean applies (no equivalence check needed).
- Stage 9 (Review): Sashiko integration for kernel, stub pass-through for non-kernel.
- Stage 10 (Build): IBS temporary project creation, build submission, RabbitMQ result listener, bridge to pipeline event bus.
- Stage 11 (Test): Stub — emit `test.passed` with `no_automated_tests` caveat. Kernel boot test in Phase 3.
- Stage 12 (Submit): SR creation in IBS. No batching yet.
- Temporal orchestrator: CVE root workflow, product backport child workflow, fan-out at Stage 4, fan-in at completion.

**Validation:** A kernel CVE with an upstream fix that applies cleanly to 3+ products flows through the entire pipeline and produces SRs in IBS. The audit log captures every stage transition. `kkt status <cve-id>` shows per-product progress.

**Metrics to track:** What percentage of real incoming CVEs make it through the clean-apply path without human intervention? This number is the baseline for measuring subsequent phases.

## Phase 2: Extended Patch Strategies (weeks 9–12)

**Goal:** Handle CVEs where the fix does not apply cleanly. Reduce the `patch.failed` rate from Phase 1.

**Deliverables:**
- Stage 7b: Fuzz apply (`patch -p1 --fuzz=2`). Captures fuzz offset and diffstat.
- Stage 7c: Git three-way merge (`git apply --3way`). Captures diffstat.
- Stage 7d: Boro `apply` integration (AI-assisted cherry-pick with conflict resolution).
- Stage 8 (Equivalence): Full implementation — diffstat comparison, risk classification (low/medium/high).
- Provenance block now carries rich data through review.
- `human_review_required` flag is set and honored: fuzz/merge/boro-applied patches are routed to human review queue in addition to automated review.

**Validation:** Measure the reduction in `patch.failed` rate vs. Phase 1. Fuzz and git-merge should capture a significant portion of failures. Boro apply should handle cases requiring AI conflict resolution.

## Phase 3: Human Intervention Loop (weeks 13–16)

**Goal:** When automation fails, the developer picks up a prepared workspace, not a bare ticket.

**Deliverables:**
- Workspace provisioning for human intervention: code-server deployment per workspace, Authentik proxy integration.
- `kkt checkout` (local checkout mode) and `kkt submit` (re-injection at Stage 8).
- `kkt elevate` for privileged operations (FIDO2 step-up auth).
- `CONTEXT.md` generation in each intervention workspace: CVE description, what the pipeline tried, what failed, reject files, prerequisite analysis.
- `kkt list --intervention` to show all workspaces awaiting human action.
- Stale workspace alerting.
- Temporal signal handlers for `human_intervention.submitted`.
- Stage 3 no-fix branch: maintainer alerting (Slack, email), CLI-based fix submission, timeout escalation.
- Stage 9 (Review): Boro `review` integration for non-kernel packages.
- Stage 11 (Test): Kernel boot test via VM. Product-version-specific test harness selection.

**Validation:** A CVE that fails patch application is routed to a developer via Slack. The developer runs `kkt checkout`, opens a prepared workspace, fixes the patch, runs `kkt submit`, and the pipeline resumes from Stage 8 through to SR creation.

## Phase 4: Prerequisite Analysis (weeks 17–20)

**Goal:** Handle CVEs where the fix depends on commits not present in the target.

**Deliverables:**
- Stage 5 (Prereq Analysis): Full implementation. Git history walk for kernel and git-backed packages. Heuristic analysis for non-git packages.
- Prerequisite patches are fetched, ordered, and included in the workspace.
- Stage 7 applies prerequisites before the fix patch.
- `human_review_required` is set when prerequisites are identified (these always need human validation).

**Validation:** A kernel CVE whose fix depends on an earlier refactor is handled correctly — the prerequisite is identified, applied, and the fix patch applies on top.

## Phase 5: Batching & Polish (weeks 21–24)

**Goal:** Operational maturity and throughput optimization.

**Deliverables:**
- Stage 12 batching: aggregate multiple CVE fixes for the same (package, product) into a single SR with configurable batching window.
- CVE state change handling: `cve.state_changed` events from SMASH trigger cancellation, reprioritization, or restart of in-flight work items.
- Full Grafana dashboards: pipeline funnel, bottleneck identification, per-CVE tracking, human intervention rate, mean time from ingestion to SR.
- OpenTelemetry distributed tracing integration.
- IBS temporary project reaper cron job.
- Alert routing: PagerDuty/Slack integration for stuck work items, DLQ depth, stale interventions.
- Load testing: simulate 50 concurrent CVEs across 12 products to validate scaling and serialization constraints.

**Validation:** The pipeline handles a realistic daily CVE volume across all product release streams with measured throughput, latency, and human intervention rates. Dashboards provide real-time visibility. Alerts fire correctly for stuck items.

## Phase 6: Continuous Improvement (ongoing)

**Ongoing work after initial delivery:**
- LLM-driven patch adaptation (Stage 7 plugin slot) — out of scope for initial implementation but the plugin interface supports it.
- Additional review plugins for specific package families.
- Expanded test harnesses per product.
- Metrics-driven optimization: identify the highest-failure-rate stages and invest in reducing them.
- Feedback loop: SRs rejected by maintainers feed back into the pipeline as learning data for the triage and review stages.

## Parallel Workstream Opportunities

The interface contracts (JSON schemas, Go interfaces, NATS subjects) enable parallel development after Phase 0:

| Workstream | Can start after | Dependencies |
|---|---|---|
| SMASH monitor (Stage 1) | Phase 0 | SMASH API access |
| Triage wrapper (Stage 2) | Phase 0 | Existing triage CLI |
| IBS integration (Stage 4, 10, 12) | Phase 0 | IBS API access |
| Kernel plugin (series.conf, Sashiko) | Phase 0 | kernel-source repo access |
| kkt CLI (`checkout`, `submit`) | Phase 0 | kkt API skeleton |
| Grafana dashboards | Phase 0 | NATS + Temporal metrics endpoints |
| Authentik configuration | Phase 0 | Authentik admin access |

Three to four developers can work in parallel from the start of Phase 1, each taking a group of stages that share an integration boundary (e.g., Stages 1–3, Stages 4–6, Stages 7–9, Stages 10–12).
