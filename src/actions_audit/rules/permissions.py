"""Check for missing or overly broad permissions blocks."""

from __future__ import annotations

import re

from actions_audit.github_api import GitHubClient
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


def fix(
    content: str, findings: list[Finding], client: GitHubClient | None
) -> tuple[str, list[str]]:
    missing = [f for f in findings if f.rule_id == RuleID.MISSING_PERMISSIONS]
    if not missing:
        return content, []

    # Already has a top-level permissions block — nothing to do
    if re.search(r"^permissions\s*:", content, re.MULTILINE):
        return content, []

    # Find the end of the `on:` block to insert after it.
    # The `on:` block ends at the next top-level key (a line starting with a non-space, non-comment
    # character that isn't part of `on:`).
    on_match = re.search(r"^on\s*:", content, re.MULTILINE)
    if not on_match:
        # `true:` is how YAML parses bare `on:` — some workflows use this
        on_match = re.search(r"^true\s*:", content, re.MULTILINE)
    if not on_match:
        return content, []

    # Walk lines after the `on:` line to find where the block ends
    lines = content.split("\n")
    on_line_idx = content[: on_match.start()].count("\n")
    insert_idx = on_line_idx + 1

    for i in range(on_line_idx + 1, len(lines)):
        line = lines[i]
        stripped = line.lstrip()
        # Skip blank lines and comments
        if not stripped or stripped.startswith("#"):
            continue
        # If it's indented or empty, still part of `on:` block
        if line[0] in (" ", "\t"):
            insert_idx = i + 1
            continue
        # Found next top-level key
        insert_idx = i
        break
    else:
        insert_idx = len(lines)

    # Insert the permissions block
    permission_block = "permissions:\n  contents: read\n"
    lines.insert(insert_idx, permission_block.rstrip())

    return "\n".join(lines), ["Added default permissions: contents: read"]
