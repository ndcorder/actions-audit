"""Auto-pinning: replace mutable tags with SHA hashes."""

from __future__ import annotations

import re
from pathlib import Path

from actions_audit.github_api import GitHubClient
from actions_audit.models import Finding, RuleID


def fix_workflow(path: Path, findings: list[Finding], client: GitHubClient) -> str | None:
    """Generate a fixed version of a workflow file with pinned SHA hashes.

    Returns the fixed content, or None if no changes were made.
    """
    content = path.read_text(encoding="utf-8")
    mutable_findings = [f for f in findings if f.rule_id == RuleID.MUTABLE_TAG and f.action_ref]

    if not mutable_findings:
        return None

    replacements: dict[str, str] = {}

    for finding in mutable_findings:
        ref = finding.action_ref
        if ref is None or ref.raw in replacements:
            continue
        sha = client.resolve_ref_to_sha(ref.owner, ref.repo, ref.ref)
        if sha:
            pinned = f"{ref.full_name}@{sha}  # {ref.ref}"
            replacements[ref.raw] = pinned

    if not replacements:
        return None

    fixed = content
    for old, new in replacements.items():
        fixed = re.sub(
            rf"uses:\s*{re.escape(old)}",
            f"uses: {new}",
            fixed,
        )

    return fixed if fixed != content else None


def apply_fixes(path: Path, findings: list[Finding], client: GitHubClient) -> bool:
    """Fix a workflow file in-place. Returns True if changes were made."""
    fixed = fix_workflow(path, findings, client)
    if fixed is None:
        return False
    path.write_text(fixed, encoding="utf-8")
    return True
