# Contributing

## Committing changes

This repository uses [lefthook](https://lefthook.dev) to run formatting,
linting, and secret-scanning automatically on every commit. The hooks are
**mandatory** — CI enforces the same checks, so a commit that skips them
locally will just fail later.

### One-time setup

You need the following tools on your `PATH` before you can commit:

| Tool | Purpose | Install |
|------|---------|---------|
| `lefthook` | Git hook manager | `go install github.com/evilmartians/lefthook@latest` (or `zypper install lefthook` or whatever is appropriate for your package manager) |
| `gofumpt` | Stricter `gofmt` | `go install mvdan.cc/gofumpt@latest` |
| `golangci-lint` (v2) | Aggregated linters | [official install script](https://golangci-lint.run/welcome/install/) |
| `gitleaks` | Secret scanning | `brew install gitleaks` (or grab a [release binary](https://github.com/gitleaks/gitleaks/releases)) |
| `python3` | JSON schema validation | System package (`zypper install python3`); only the standard library `json.tool` module is used |
| `yamllint` | YAML lint | `pip install yamllint` (or `zypper install python3-yamllint`) |

For push and CI you'll also need `govulncheck`
(`go install golang.org/x/vuln/cmd/govulncheck@latest`).

Then install the hooks into your local clone — **this step is required and is
not done automatically on clone**:

```bash
lefthook install
```

You only run this once. After that, lefthook detects changes to
`lefthook.yml` and re-syncs itself on subsequent git operations. (If you pull a
change that adds a brand-new hook *type*, you may need to re-run
`lefthook install` that one time.)

### What runs when you commit

On `git commit`, the following happen against your **staged** changes:

- **gofumpt** reformats staged `.go` files and re-stages them.
- **golangci-lint** runs on your changed lines and auto-fixes what it can.
- **go mod tidy** verification fails the commit if `go.mod`/`go.sum` are out of sync.
- **gitleaks** scans the staged diff and blocks the commit if it finds a secret.
- **JSON validation** checks that any staged `.json` files (including schema
  files in `schemas/`) are syntactically valid.
- **yamllint** checks staged `.yaml`/`.yml` files (Helm values, Kustomize
  overlays, CI config) for syntax and formatting issues.
- A **`Signed-off-by`** trailer is added to your commit message automatically
  (see DCO below). Merge and squash commits are left untouched.

If any check fails, the commit is aborted with the reason printed in your
terminal. Fix the issue and commit again.

### Before you push

`git push` triggers a second, heavier set of checks. These run against the
**whole module**, not just staged files, and are the last gate before CI:

- **golangci-lint** runs across the entire codebase (`golangci-lint run ./...`),
  not just your changed lines.
- **go test** runs the full suite with the race detector and randomized test
  order (`go test -race -shuffle=on ./...`).
- **govulncheck** scans your dependency graph for known vulnerabilities that are
  actually reachable from your code (`govulncheck ./...`).

These are slower than the commit hooks by design — expect this to take longer
than a commit. If a check fails, the push is blocked with the reason printed in
your terminal; fix it and push again. Running these locally saves you a
round-trip through CI.

You can run any of them by hand at any time, or trigger the whole pre-push set
without pushing:

```bash
lefthook run pre-push
```

As with commits, `git push --no-verify` bypasses the hooks and defers the
identical checks to CI.

### Developer Certificate of Origin (DCO)

All commits must carry a `Signed-off-by` line certifying that you wrote the
change or otherwise have the right to submit it under the project's license
(see the [DCO](https://developercertificate.org/)). The hook adds this line for
you using your configured git identity, so make sure that identity is correct:

```bash
git config user.name "Your Name"
git config user.email "you@example.com"
```

If those are unset the trailer will be malformed, and CI will reject the commit.
You can always add the sign-off manually with `git commit -s`.

### Bypassing hooks

`git commit --no-verify` skips the hooks. Reserve it for genuine emergencies —
the identical checks run in CI and will block the merge regardless, so skipping
locally only defers the failure.
