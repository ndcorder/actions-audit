"""Detect actions referenced by mutable tags instead of pinned SHA hashes."""

from __future__ import annotations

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
