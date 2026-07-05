# NATS JetStream Topology

## Streams

All pipeline events flow through a single JetStream stream with subject-based filtering for consumers. This simplifies management while allowing per-stage consumption.

### Stream: `KKT_PIPELINE`

| Property | Value |
|---|---|
| Subjects | `kkt.stage.>` |
| Storage | File |
| Retention | Limits (configurable, default 30 days) |
| Max Age | 30 days |
| Replicas | 3 (production), 1 (dev) |
| Discard Policy | Old |
| Deduplication Window | 2 minutes |

## Subject Hierarchy

```
kkt.stage.{stage}.{event_type}[.{product}[.{package}]]
```

### Pre-fan-out subjects (no product/package qualifier)

```
kkt.stage.monitor.cve.discovered
kkt.stage.monitor.cve.state_changed
kkt.stage.triage.cve.triaged
kkt.stage.fix_acquisition.fix.acquired
kkt.stage.fix_acquisition.fix.pending_input
```

### Post-fan-out subjects (product and package qualified)

```
kkt.stage.product_scan.product.affected.{product}.{package}
kkt.stage.product_scan.product.already_fixed.{product}.{package}
kkt.stage.product_scan.product.not_affected.{product}.{package}
kkt.stage.prereq_analysis.prerequisites.resolved.{product}.{package}
kkt.stage.workspace.workspace.ready.{product}.{package}
kkt.stage.patch_apply.patch.applied.{product}.{package}
kkt.stage.patch_apply.patch.failed.{product}.{package}
kkt.stage.equivalence.equivalence.checked.{product}.{package}
kkt.stage.review.review.passed.{product}.{package}
kkt.stage.review.review.failed.{product}.{package}
kkt.stage.build.build.succeeded.{product}.{package}
kkt.stage.build.build.failed.{product}.{package}
kkt.stage.test.test.passed.{product}.{package}
kkt.stage.test.test.failed.{product}.{package}
kkt.stage.submit.sr.created.{product}.{package}
```

### Human intervention subjects

```
kkt.stage.intervention.requested.{product}.{package}
kkt.stage.intervention.submitted.{product}.{package}
```

### Orchestrator subjects

```
kkt.stage.orchestrator.cve.cancelled
kkt.stage.orchestrator.cve.reprioritized
kkt.stage.orchestrator.cve.complete
```

## Consumers

Each pipeline stage has a durable pull consumer on the `KKT_PIPELINE` stream, filtered to its input subject(s). Pull-based consumption allows stages to control their own throughput and back-pressure.

| Consumer Name | Filter Subject | Deliver Policy | Ack Policy | Max Ack Pending |
|---|---|---|---|---|
| `stage-triage` | `kkt.stage.monitor.cve.discovered` | All | Explicit | 100 |
| `stage-fix-acquire` | `kkt.stage.triage.cve.triaged` | All | Explicit | 100 |
| `stage-product-scan` | `kkt.stage.fix_acquisition.fix.acquired` | All | Explicit | 50 |
| `stage-prereq` | `kkt.stage.product_scan.product.affected.>` | All | Explicit | 50 |
| `stage-workspace` | `kkt.stage.prereq_analysis.prerequisites.resolved.>` | All | Explicit | 50 |
| `stage-patch-apply` | `kkt.stage.workspace.workspace.ready.>` | All | Explicit | 20 |
| `stage-equivalence` | `kkt.stage.patch_apply.patch.applied.>` | All | Explicit | 50 |
| `stage-equivalence-reentry` | `kkt.stage.intervention.submitted.>` | All | Explicit | 20 |
| `stage-review` | `kkt.stage.equivalence.equivalence.checked.>` | All | Explicit | 20 |
| `stage-build` | `kkt.stage.review.review.passed.>` | All | Explicit | 10 |
| `stage-test` | `kkt.stage.build.build.succeeded.>` | All | Explicit | 10 |
| `stage-submit` | `kkt.stage.test.test.passed.>` | All | Explicit | 10 |
| `orchestrator` | `kkt.stage.>` | All | Explicit | 500 |

### Serialization constraint

To prevent concurrent work on the same (package, product), post-fan-out consumers should be configured with message deduplication or the orchestrator should enforce ordering by only releasing one work item per (package, product) tuple at a time. This is handled at the Temporal workflow level (one child workflow per tuple, sequential activity execution within each child) rather than at the NATS level.

## Audit stream

A separate stream captures audit events, retained indefinitely.

### Stream: `KKT_AUDIT`

| Property | Value |
|---|---|
| Subjects | `kkt.audit.>` |
| Storage | File |
| Retention | Limits |
| Max Age | 0 (unlimited) |
| Replicas | 3 |

```
kkt.audit.{stage}.{action}
```

## Message headers

All NATS messages include the following headers for observability:

| Header | Value |
|---|---|
| `Nats-Msg-Id` | `{trace_id}:{stage}:{event_type}:{timestamp_nanos}` (deduplication) |
| `KKT-Trace-Id` | `{trace_id}` |
| `KKT-Priority` | `critical` / `high` / `medium` / `low` |
| `KKT-Schema-Version` | `1.0.0` |

Priority headers enable future priority-based consumer filtering if needed.
