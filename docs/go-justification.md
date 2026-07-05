# Language Selection: Go as Primary Implementation Language

## Decision

Go is the primary implementation language for all new Kaketsugi (kkt) components: pipeline stages, Temporal workflows and activities, the kkt CLI, and the kkt API backend. Existing Python CLI tools are wrapped in isolated containers with pinned dependencies.

## Context

Kaketsugi is a CVE backport automation pipeline. Its purpose is to reduce the engineering cost of security remediation across 10+ LTS release streams. The choice of implementation language directly affects the system's own maintenance burden — a CVE backporting tool that generates a steady stream of its own dependency CVEs would undermine the project's value proposition.

The team has the most experience with Python, with Go as a secondary skill. Rust was considered but the team does not currently have the developer strength to maintain and audit a Rust codebase. This decision requires upskilling investment in Go for a number of developers. The justification below explains why that investment is warranted.

## Justification

### 1. Minimized CVE surface through smaller dependency trees

A typical Python microservice requires third-party packages for HTTP clients (requests/httpx), async I/O (aiohttp/asyncio ecosystem), data validation (pydantic), TLS certificate handling (cryptography, certifi), and often YAML/TOML parsing. Each package brings transitive dependencies. A representative Python service in this domain might carry 40–80 transitive dependencies.

An equivalent Go service uses the standard library for HTTP clients, TLS, JSON parsing, crypto, and async I/O (goroutines). Third-party dependencies are typically limited to domain-specific needs: the NATS client, the Temporal SDK, and a small number of utility packages. A representative Go service in this domain carries 10–20 transitive dependencies.

Fewer dependencies means fewer components to monitor, fewer CVEs to triage, and fewer remediation cycles. For a system that will run continuously for years, this difference compounds.

### 2. Minimal deployed artifact surface

Go produces statically compiled binaries. The production container can use `scratch` or `distroless` as its base image — the container contains the application binary and nothing else. There is no runtime, no system package manager, no shared libraries, and no interpreter to patch.

A Python deployment carries the CPython runtime, system libraries (libc, libssl, libffi at minimum), pip-installed packages as separate files on disk, and often a full OS layer (even slim Debian images include hundreds of packages). Every one of these is a component that must be tracked for vulnerabilities and remediated when CVEs are published.

The practical impact: when a CVE is published against a system library, Go-based containers are typically not affected (the functionality is compiled into the binary from Go's own implementation). Python containers require an OS-level package update, container rebuild, and redeployment.

### 3. Simpler remediation workflow when dependencies do have CVEs

When a Go dependency has a published CVE:
1. Update the version in `go.mod`.
2. Run `go mod tidy`.
3. Rebuild. The binary is self-contained; there are no version resolution conflicts.
4. Redeploy.

When a Python dependency has a published CVE:
1. Update the version constraint in `requirements.txt` or `pyproject.toml`.
2. Run the resolver. The resolver may fail if the updated package conflicts with other pinned dependencies.
3. If a transitive dependency is the culprit, you may need to update the direct dependency that pins it, which may introduce breaking changes.
4. Rebuild the container (which includes reinstalling all packages and rebuilding any C extensions).
5. Redeploy.

The Go workflow is deterministic and fast. The Python workflow is subject to resolver conflicts, transitive pinning chains, and C extension rebuild failures — all of which the team encounters daily in customer-facing remediation work.

### 4. Call-graph-aware vulnerability detection

Go's `govulncheck` tool, maintained by the Go team and integrated into the toolchain, analyzes the compiled call graph to determine whether your code actually reaches a vulnerable function. This eliminates false positives: if a dependency has a CVE in a function you don't call, `govulncheck` reports it as informational rather than actionable.

Python vulnerability scanners (`pip-audit`, `safety`, `grype`) operate at the package-version level. If you depend on package X version Y and that version has a CVE, it is flagged regardless of whether your code uses the affected functionality. This produces a higher false-positive rate and increases triage burden.

### 5. Operational characteristics suited to the pipeline model

Go's concurrency model (goroutines + channels) maps naturally to pipeline stage processing: each incoming message is handled in a goroutine, with bounded concurrency via worker pools. Memory usage is predictable and low. Startup time is effectively instant (no interpreter initialization, no module imports), which matters for Kubernetes HPA scaling — new pods are ready to process messages within seconds.

Python's concurrency model (asyncio or threading with the GIL) is workable but requires more careful management of I/O-bound vs. CPU-bound work, and startup time is measurably longer due to interpreter initialization and module loading.

### 6. Natural fit with Temporal

The Temporal Go SDK is the most mature and best-documented Temporal SDK. Temporal's programming model (deterministic workflow functions, activity functions with retry policies) aligns naturally with Go's explicit error handling and interface-based design. The Go SDK also has the strongest community support and the most production deployment experience.

## Investment required

The upskilling cost is real but bounded:

- Go's language surface is deliberately small. The specification fits in a single document. Developers proficient in Python or C can be productive in Go within 2–4 weeks.
- The team already has secondary Go experience — this is expansion, not greenfield adoption.
- The pipeline's Go code is primarily plumbing (HTTP handlers, message consumption, subprocess invocation, JSON marshaling). It does not require advanced Go patterns (generics, unsafe, CGo).
- Existing Python CLI tools are not rewritten. They are containerized as-is and invoked by Go stages via subprocess or HTTP. The Python maintenance burden is scoped to those wrappers.

## Risk mitigation

- If a specific stage proves significantly easier to implement in Python (e.g., it relies heavily on an existing Python library with no Go equivalent), it can be implemented in Python within its own container without affecting the rest of the pipeline. The interface contracts (NATS messages, JSON schemas) are language-agnostic.
- The Go standard library's stability guarantees (the Go 1 compatibility promise) mean that Go version upgrades do not typically require code changes, reducing long-term maintenance risk.

## Decision record

| Factor | Go | Python |
|---|---|---|
| Typical transitive dependency count | 10–20 | 40–80 |
| Container base image | `scratch` / `distroless` | Slim OS + runtime |
| OS-level CVE exposure in container | Near zero | Moderate |
| Dependency CVE remediation complexity | Low (go mod tidy) | Medium (resolver conflicts) |
| Vulnerability scanner precision | Call-graph level | Package-version level |
| Temporal SDK maturity | Highest | Good |
| Team familiarity | Secondary | Primary |
| Upskilling cost | 2–4 weeks to productivity | N/A |
| Escape hatch for individual stages | Yes (language-agnostic interfaces) | N/A |
