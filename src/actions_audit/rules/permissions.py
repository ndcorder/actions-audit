"""Check for missing or overly broad permissions blocks."""

from __future__ import annotations

from actions_audit.models import Finding, RuleID, Severity, Workflow

BROAD_PERMISSIONS = {
    "contents": "write",
    "packages": "write",
    "actions": "write",
    "security-events": "write",
    "id-token": "write",
}


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []

    if workflow.permissions is None:
        has_job_perms = all(job.permissions is not None for job in workflow.jobs)
        if not has_job_perms:
            findings.append(
                Finding(
                    rule_id=RuleID.MISSING_PERMISSIONS,
                    severity=Severity.MEDIUM,
                    message=(
                        "Workflow has no top-level 'permissions' block. "
                        "Without explicit permissions, the GITHUB_TOKEN gets default permissions "
                        "which may be overly broad."
                    ),
                    file=workflow.path,
                    line=1,
                    fix_suggestion="Add 'permissions: {}' at the top level to restrict access.",
                )
            )

    _check_permissions_value(workflow.permissions, "top-level", workflow, findings, line=1)

    for job in workflow.jobs:
        _check_permissions_value(
            job.permissions, f"job '{job.id}'", workflow, findings, line=job.line
        )

    return findings


def _check_permissions_value(
    perms: dict[str, str] | str | None,
    context: str,
    workflow: Workflow,
    findings: list[Finding],
    line: int,
) -> None:
    if perms is None:
        return

    if perms == "write-all":
        findings.append(
            Finding(
                rule_id=RuleID.BROAD_PERMISSIONS,
                severity=Severity.HIGH,
                message=(
                    f"The {context} uses 'permissions: write-all', "
                    f"granting full write access. Use specific permissions instead."
                ),
                file=workflow.path,
                line=line,
                fix_suggestion="Replace 'write-all' with specific permissions.",
            )
        )
        return

    if not isinstance(perms, dict):
        return

    for scope, level in perms.items():
        if scope == "__line__":
            continue
        if scope in BROAD_PERMISSIONS and level == "write":
            findings.append(
                Finding(
                    rule_id=RuleID.BROAD_PERMISSIONS,
                    severity=Severity.MEDIUM,
                    message=(
                        f"The {context} grants '{scope}: write'. "
                        f"Consider if read access would suffice."
                    ),
                    file=workflow.path,
                    line=line,
                    fix_suggestion=f"Change '{scope}: write' to '{scope}: read' if possible.",
                )
            )
