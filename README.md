# Kaketsugi (kkt)

Kaketsugi is a CVE backport automation pipeline for SUSE Linux products. It automates the lifecycle of a security fix from CVE ingestion through submit request generation across 10+ LTS release streams.

Named after the Japanese art of invisible mending — *kaketsugi* (掛け継ぎ) — where damaged fabric is repaired so the mend is indistinguishable from the original. A well-executed backport should be equally invisible. Kaketsugi sits alongside [Sashiko](https://github.com/sashiki-dev/sashiko) (kernel patch review) and [Boro](https://github.com/NVIDIA/boro) (patch review and AI-assisted cherry-pick) in a shared textile-repair metaphor.

## Architecture

Kaketsugi is a Kubernetes-native pipeline of loosely coupled microservices. Each stage consumes from and emits to a NATS JetStream event bus. Orchestration is managed by Temporal. See [docs/design.md](docs/design.md) for the full design specification.

## Repository Structure

```
kaketsugi/
├── cmd/                          # Stage binaries and CLI
│   ├── kkt/                      # CLI tool (login, list, checkout, submit, etc.)
│   ├── api/                      # kkt API backend
│   ├── monitor/                  # Stage 1: SMASH monitor
│   ├── triage/                   # Stage 2: Triage & prioritization
│   ├── fix-acquire/              # Stage 3: Fix acquisition
│   ├── product-scan/             # Stage 4: Affected product identification
│   ├── prereq-analyze/           # Stage 5: Prerequisite analysis
│   ├── workspace/                # Stage 6: Workspace creation
│   ├── patch-apply/              # Stage 7: Patch application (multi-strategy)
│   ├── equivalence/              # Stage 8: Semantic equivalence check
│   ├── review/                   # Stage 9: Review dispatch
│   ├── build/                    # Stage 10: IBS build
│   ├── test/                     # Stage 11: Test execution
│   └── submit/                   # Stage 12: Submit request generation
├── internal/                     # Shared internal packages
│   ├── envelope/                 # Message envelope serialization/validation
│   ├── plugin/                   # Plugin interface definitions
│   ├── auth/                     # Authentik OIDC integration
│   └── nats/                     # NATS JetStream helpers
├── workflows/                    # Temporal workflow and activity definitions
├── schemas/                      # JSON Schemas for message contracts
│   ├── envelope.schema.json      # Core message envelope
│   └── events/                   # Per-event-type payload schemas
├── wrappers/                     # Containers for existing Python CLI tools
│   └── triage/                   # Triage CLI wrapper
├── deploy/                       # Deployment manifests
│   ├── helm/                     # Helm chart
│   └── kustomize/                # Kustomize overlays
└── docs/                         # Documentation
    ├── design.md                 # Full design specification
    ├── go-justification.md       # Language selection rationale
    ├── implementation-plan.md    # Phased implementation plan
    └── nats-topology.md          # NATS stream/subject topology
```

## Key Technologies

| Component | Technology | Source |
|---|---|---|
| Event bus | NATS JetStream | SUSE Application Collection |
| Orchestrator | Temporal | SUSE Application Collection |
| Orchestrator persistence | PostgreSQL | — |
| Identity provider | Authentik (OIDC) | — |
| Kernel patch review | Sashiko | Existing tool |
| Non-kernel patch review / AI apply | Boro | NVIDIA open source |
| Container runtime | Kubernetes | — |

## Documentation

- [Design Specification](docs/design.md) — full pipeline architecture, stage descriptions, and cross-cutting concerns.
- [Go Language Justification](docs/go-justification.md) — rationale for Go as the primary implementation language.
- [Implementation Plan](docs/implementation-plan.md) — phased delivery plan with validation criteria.
- [NATS Topology](docs/nats-topology.md) — stream and subject naming conventions.

## CLI Quick Reference

```bash
# Authenticate (daily, standard tier)
kkt login

# Elevate privileges (45-minute window, requires hardware token)
kkt elevate

# View pipeline status
kkt list                              # All active CVEs
kkt list --intervention               # Work items awaiting human action
kkt status CVE-2026-1234              # Per-product status for a CVE

# Human intervention workflow
kkt checkout CVE-2026-1234            # Check out all outstanding workspaces
kkt checkout CVE-2026-1234 --product SLE-15-SP6
kkt submit <workspace-dir>            # Submit corrected patch (requires elevated)
kkt submit --all CVE-2026-1234        # Submit all modified workspaces

# Administration (requires elevated + kkt-admin role)
kkt cancel CVE-2026-1234
kkt reprioritize CVE-2026-1234 --priority critical

# Session management
kkt logout
```

# License

Apache-2.0: See LICENSE for full text.
