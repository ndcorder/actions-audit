"""Check for missing or overly broad permissions blocks."""

from __future__ import annotations

from actions_audit.models import ActionRef, Finding, Job, RuleID, Severity, Workflow

BROAD_PERMISSIONS = {
    "contents": "write",
    "packages": "write",
    "actions": "write",
    "security-events": "write",
    "id-token": "write",
}


_OIDC_ACTIONS = {
    "aws-actions/configure-aws-credentials",
    "google-github-actions/auth",
    "azure/login",
    "hashicorp/vault-action",
}

_PUBLISH_ACTIONS = {
    "docker/build-push-action",
}


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []
    _check_excessive_token_scope(workflow, findings)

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


def _check_excessive_token_scope(workflow: Workflow, findings: list[Finding]) -> None:
    for job in workflow.jobs:
        perms = _effective_permissions(job, workflow)
        if not isinstance(perms, dict):
            continue

        step_actions = _collect_step_actions(job)

        if perms.get("id-token") == "write":
            if not step_actions & _OIDC_ACTIONS:
                findings.append(
                    Finding(
                        rule_id=RuleID.EXCESSIVE_TOKEN_SCOPE,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Job '{job.id}' has 'id-token: write' but no OIDC actions. "
                            f"The id-token permission should only be granted when needed."
                        ),
                        file=workflow.path,
                        line=job.line,
                        fix_suggestion=(
                            "Remove 'id-token: write' if no OIDC authentication is needed."
                        ),
                    )
                )

        if perms.get("packages") == "write":
            if not step_actions & _PUBLISH_ACTIONS:
                findings.append(
                    Finding(
                        rule_id=RuleID.EXCESSIVE_TOKEN_SCOPE,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Job '{job.id}' has 'packages: write' but no publishing actions. "
                            f"The packages permission should only be granted when needed."
                        ),
                        file=workflow.path,
                        line=job.line,
                        fix_suggestion=(
                            "Remove 'packages: write' if no package publishing is needed."
                        ),
                    )
                )


def _effective_permissions(job: Job, workflow: Workflow) -> dict[str, str] | str | None:
    if job.permissions is not None:
        return job.permissions
    return workflow.permissions


def _collect_step_actions(job: Job) -> set[str]:
    actions: set[str] = set()
    for step in job.steps:
        if step.uses:
            ref = ActionRef.parse(step.uses)
            if ref:
                actions.add(ref.full_name)
    return actions
