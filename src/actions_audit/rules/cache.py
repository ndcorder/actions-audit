"""Detect cache poisoning risks in pull request workflows."""

from __future__ import annotations

from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow

_CACHE_WRITE_ACTIONS = {"actions/cache", "actions/cache/save"}


def _uses_path(uses: str) -> str:
    """Extract the path portion before '@' from a uses string."""
    if "@" in uses:
        return uses.rsplit("@", 1)[0]
    return uses


def check(workflow: Workflow) -> list[Finding]:
    if "pull_request" not in workflow.trigger_events:
        return []

    findings: list[Finding] = []

    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            path = _uses_path(step.uses)
            if path not in _CACHE_WRITE_ACTIONS:
                continue
            ref = ActionRef.parse(step.uses)
            findings.append(
                Finding(
                    rule_id=RuleID.CACHE_POISONING,
                    severity=Severity.MEDIUM,
                    message=(
                        f"Action '{step.uses}' is used in a pull_request-triggered workflow. "
                        f"PRs from forks share the cache namespace, allowing cache poisoning."
                    ),
                    file=workflow.path,
                    line=step.line,
                    action_ref=ref,
                    fix_suggestion=(
                        "Use a cache key scoped to the PR "
                        "(e.g., include `github.event.pull_request.number`) "
                        "or use `actions/cache/restore` (read-only) in PR workflows."
                    ),
                )
            )

    return findings
