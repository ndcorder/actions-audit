# Implementation Plan

## Architecture
- **Models** (`models.py`): Dataclasses for Workflow, Job, Step, Finding, ActionRef, Severity, RuleID
- **Parser** (`parser.py`): YAML parser with line-number tracking via custom SafeLoader
- **Rules** (`rules/`): Modular detection functions, each receives Workflow and returns list[Finding]
- **Scanner** (`scanner.py`): Orchestrator — discovers files, parses, runs rules, filters by severity
- **Formatters** (`formatters/`): text (Rich), JSON, SARIF, Markdown table
- **Fixer** (`fixer.py`): Auto-pin mutable tags to SHA hashes via GitHub API
- **GitHub API** (`github_api.py`): REST client with caching for ref resolution and org verification
- **CLI** (`cli.py`): Typer app with `scan` and `advisories` commands
- **Advisory DB** (`advisories/`): Bundled YAML database of known vulnerable actions

## Implementation Order

1. Models — data structures (no deps)
2. Parser — YAML parsing with line tracking
3. Rules: mutable_tags → permissions → patterns → advisories → creators
4. Rule registry
5. GitHub API client
6. Scanner (orchestrator)
7. Fixer (auto-pin)
8. Formatters: text → json → sarif → markdown
9. CLI
10. Advisory DB update mechanism
11. Tests
12. CI, README, pre-commit hooks

## CLI Commands
- `actions-audit scan [DIR]` — scan workflows (default: `.`)
- `actions-audit scan --fix` — auto-pin to SHA
- `actions-audit scan --format {text,json,sarif,markdown}`
- `actions-audit scan --severity {critical,high,medium,low,info}`
- `actions-audit scan --no-network` — skip network-dependent rules
- `actions-audit advisories update` — update advisory DB
- `actions-audit advisories info` — show DB info

## Key Decisions
- Rules are plain functions (not classes) for simplicity
- Custom YAML loader injects `__line__` keys for line tracking
- GitHub API client uses in-memory dict cache + lru_cache
- Advisory DB is a bundled YAML file, updatable via CLI
- Exit code 1 when findings exist (for CI integration)
