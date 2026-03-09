# actions-audit — Project Specification

**21. actions-audit**

*Scan your GitHub Actions workflows for security risks before attackers
do.*

  --------------------- -------------------------------------------------
  **Language**          Python 3.10+

  **Distribution**      PyPI (pip install actions-audit) + GitHub
                        Action + pre-commit hook

  **Build Time**        5--7 days

  **License**           MIT

  **Category**          Security / CI-CD / Language-Agnostic
  --------------------- -------------------------------------------------

**Problem**

GitHub Actions has no lockfile, no integrity hashes, and no transitive
dependency visibility. Research found 99.7% of repos run
externally-developed Actions, with 97% from unverified creators. Mutable
tags (uses: action@v1) can be silently replaced with malicious code.
GitHub closed a request for built-in lockfile support as \"not planned\"
(issue #2195). No standalone tool comprehensively audits workflow
security.

**Solution**

A CLI tool and GitHub Action that scans .github/workflows/*.yml files
for security risks: mutable action references, missing permissions
blocks, overly broad secrets exposure, known vulnerable action versions,
and risky patterns like pull_request_target with checkout.

**Core Features**

- **Mutable tag detection:** Flags actions referenced by mutable tags
  (@v1, \@main) instead of pinned SHA hashes. Resolves current SHA and
  suggests pinned version.

- **Permissions audit:** Checks for missing top-level permissions block,
  overly broad permissions (contents: write when read suffices), and
  GITHUB_TOKEN exposure.

- **Vulnerable action versions:** Cross-references action versions
  against a maintained advisory database of known vulnerable action
  releases.

- **Risky pattern detection:** Flags pull_request_target with checkout,
  script injection via ${{ github.event.* }}, and workflow_run abuse
  patterns.

- **Creator verification:** Checks if action creators are
  GitHub-verified organizations. Reports unverified creators with
  download counts.

- **Pinning assistant:** Auto-generates a pinned version of each
  workflow file with SHA hashes and version comments.

**Technical Architecture**

Python CLI using PyYAML for workflow parsing. Action metadata fetched
via GitHub REST API (with caching). Advisory database is a YAML file
updated via CI and bundled with releases. Detection rules are modular:
each rule is a function that receives parsed workflow YAML and yields
findings. Output supports text, JSON, SARIF, and Markdown table formats.

**CLI / API Surface**

> actions-audit scan # scan .github/workflows/
>
> actions-audit scan --fix # auto-pin to SHA hashes
>
> actions-audit scan --format sarif # SARIF for GitHub Code Scanning
>
> actions-audit scan --severity high # high-severity only
>
> actions-audit advisories update # update advisory database

**Key Dependencies**

- pyyaml

- httpx

- rich

- typer

**Scope Boundaries**

**In scope:** Workflow YAML scanning, mutable tag detection, permissions
audit, known vulnerabilities, risky patterns, auto-pinning. CLI + GitHub
Action + pre-commit.

**Out of scope:** Runtime monitoring of Actions execution. Self-hosted
runner security. Composite action source code analysis. Secrets
rotation.

**Success Criteria**

- Finds at least 5 issues in the top 100 GitHub repositories' workflows

- Auto-pinning produces valid, working workflow files

- SARIF output integrates cleanly with GitHub Code Scanning

- Blog post on Actions security drives initial visibility