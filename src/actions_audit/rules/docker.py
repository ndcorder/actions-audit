"""Detect unpinned Docker image references."""

from __future__ import annotations

from actions_audit.models import Finding, RuleID, Severity, Workflow


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []

    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses or not step.uses.startswith("docker://"):
                continue
            image = step.uses[len("docker://") :]
            if "@sha256:" in image:
                continue
            findings.append(
                Finding(
                    rule_id=RuleID.UNPINNED_DOCKER,
                    severity=Severity.HIGH,
                    message=(
                        f"Docker image '{step.uses}' is not pinned to a SHA256 digest. "
                        f"Mutable tags can be overwritten with malicious images."
                    ),
                    file=workflow.path,
                    line=step.line,
                    fix_suggestion="Pin the Docker image to a SHA256 digest.",
                )
            )

    return findings
