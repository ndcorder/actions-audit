# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-03-09

Initial release of actions-audit.

### New Features

- **Workflow scanning** — Scan `.github/workflows/` YAML files for security risks with a single command (`actions-audit scan`).

- **Mutable tag detection** — Flags actions referenced by mutable tags (`@v1`, `@main`) instead of pinned SHA hashes. Suggests pinned alternatives.

- **Permissions audit** — Detects missing top-level `permissions` blocks, overly broad grants like `write-all`, and sensitive scopes set to `write` when `read` may suffice.

- **Risky pattern detection** — Catches dangerous workflow patterns:
  - `pull_request_target` with checkout of PR head (arbitrary code execution from forks)
  - Script injection via `${{ github.event.* }}` interpolation in `run` commands
  - `workflow_run` workflows that download untrusted artifacts

- **Vulnerable action database** — Bundled advisory database cross-references action versions against known CVEs (e.g., tj-actions/changed-files supply chain compromise, actions/checkout code execution).

- **Creator verification** — Reports actions from unverified GitHub organizations, with a built-in allowlist of trusted publishers (actions, github, docker, hashicorp, etc.).

- **Auto-pinning (`--fix`)** — Automatically rewrites workflow files to replace mutable tags with pinned SHA hashes, preserving version comments.

- **Multiple output formats** — Results available as Rich terminal tables (`text`), `json`, `sarif` (for GitHub Code Scanning), and `markdown` tables.

- **Severity filtering (`--severity`)** — Focus on what matters by filtering to `critical`, `high`, `medium`, `low`, or `info` findings.

- **Advisory database management** — Update the bundled vulnerability database from remote source via `actions-audit advisories update`.

- **CI integration** — Exit code 1 when findings are detected, ready for use in CI pipelines.

- **GitHub Action** — Composite action (`action.yml`) for easy integration into any repository's workflows.

- **Pre-commit hook** — `.pre-commit-hooks.yaml` for scanning workflows on every commit.

### Bug Fixes

- Fixed version comparison logic that incorrectly treated multi-digit versions (e.g., `3.10.0`) as less than single-digit versions (`3.6.0`) due to lexicographic string comparison.

- Fixed SARIF output to use POSIX-style paths for cross-platform compatibility with GitHub Code Scanning.

- Fixed `--fix --no-network` silently skipping auto-pinning without user feedback; now displays a warning.

- Removed `@lru_cache` on instance method that prevented garbage collection of HTTP client instances.

- Filtered YAML parser metadata (`__line__` keys) from workflow trigger event detection to prevent missed rule matches.
