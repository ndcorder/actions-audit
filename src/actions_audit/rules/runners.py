"""Detect self-hosted runner risks on externally-triggered workflows."""

from __future__ import annotations

from actions_audit.models import Finding, RuleID, Severity, Workflow

_EXTERNAL_TRIGGERS = {
    "pull_request_target",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
}

_GITHUB_HOSTED_RUNNERS = {
    "ubuntu-latest",
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-20.04",
    "windows-latest",
    "windows-2022",
    "windows-2025",
    "windows-2019",
    "macos-latest",
    "macos-14",
    "macos-15",
    "macos-13",
}


def check(workflow: Workflow) -> list[Finding]:
    if not workflow.trigger_events & _EXTERNAL_TRIGGERS:
        return []

    findings: list[Finding] = []

    for job in workflow.jobs:
        runs_on = job.raw.get("runs-on")
        if runs_on is None:
            continue
        if _is_self_hosted(runs_on):
            findings.append(
                Finding(
                    rule_id=RuleID.SELF_HOSTED_RUNNER_RISK,
                    severity=Severity.HIGH,
                    message=(
                        f"Job '{job.id}' uses a self-hosted or custom runner on a workflow "
                        f"triggered by external events "
                        f"({', '.join(workflow.trigger_events & _EXTERNAL_TRIGGERS)}). "
                        f"Attackers can execute arbitrary code on your infrastructure."
                    ),
                    file=workflow.path,
                    line=job.line,
                    fix_suggestion=(
                        "Use GitHub-hosted runners for workflows triggered by external events, "
                        "or restrict the trigger conditions."
                    ),
                )
            )

    return findings


def _is_self_hosted(runs_on: str | list[str]) -> bool:
    if isinstance(runs_on, str):
        return runs_on.lower() not in _GITHUB_HOSTED_RUNNERS
    if isinstance(runs_on, list):
        return any(label.lower() not in _GITHUB_HOSTED_RUNNERS for label in runs_on)
    return False
