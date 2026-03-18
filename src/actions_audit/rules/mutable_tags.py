"""Detect actions referenced by mutable tags instead of pinned SHA hashes."""

from __future__ import annotations

import re

from actions_audit.github_api import GitHubClient
from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []

    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            ref = ActionRef.parse(step.uses)
            if ref is None:
                continue
            if ref.is_pinned():
                continue

            findings.append(
                Finding(
                    rule_id=RuleID.MUTABLE_TAG,
                    severity=Severity.HIGH,
                    message=(
                        f"Action '{ref.raw}' uses mutable tag '{ref.ref}'. "
                        f"Pin to a specific SHA hash for reproducibility and security."
                    ),
                    file=workflow.path,
                    line=step.line,
                    action_ref=ref,
                    fix_suggestion=f"Pin {ref.full_name}@{ref.ref} to a full SHA hash.",
                )
            )

    return findings


def fix(
    content: str, findings: list[Finding], client: GitHubClient | None
) -> tuple[str, list[str]]:
    mutable = [f for f in findings if f.rule_id == RuleID.MUTABLE_TAG and f.action_ref]
    if not mutable or client is None:
        return content, []

    replacements: dict[str, str] = {}
    descriptions: list[str] = []

    for finding in mutable:
        ref = finding.action_ref
        if ref is None or ref.raw in replacements:
            continue
        sha = client.resolve_ref_to_sha(ref.owner, ref.repo, ref.ref)
        if sha:
            pinned = f"{ref.full_name}@{sha}  # {ref.ref}"
            replacements[ref.raw] = pinned
            descriptions.append(f"Pinned {ref.raw} to {sha[:7]}...")

    if not replacements:
        return content, []

    fixed = content
    for old, new in replacements.items():
        fixed = re.sub(
            rf"uses:\s*{re.escape(old)}",
            f"uses: {new}",
            fixed,
        )

    if fixed != content:
        return fixed, descriptions
    return content, []
