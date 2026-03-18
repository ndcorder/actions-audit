"""Detect dangerous environment variable defaults."""

from __future__ import annotations

from actions_audit.models import Finding, RuleID, Severity, Workflow

_DANGEROUS_VARS: dict[str, str] = {
    "ACTIONS_ALLOW_UNSECURE_COMMANDS": (
        "Re-enables deprecated set-env and add-path commands which are exploitable."
    ),
    "ACTIONS_RUNNER_DEBUG": ("Enables runner diagnostic logging which can leak secrets."),
}


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []

    _check_env(workflow.env, "workflow", workflow, findings, line=1)

    for job in workflow.jobs:
        _check_env(job.env, f"job '{job.id}'", workflow, findings, line=job.line)
        for step in job.steps:
            _check_env(step.env, "step", workflow, findings, line=step.line)

    return findings


def _check_env(
    env: dict[str, str],
    context: str,
    workflow: Workflow,
    findings: list[Finding],
    line: int,
) -> None:
    for var_name, reason in _DANGEROUS_VARS.items():
        val = env.get(var_name)
        if val is not None and str(val).lower() == "true":
            findings.append(
                Finding(
                    rule_id=RuleID.DANGEROUS_DEFAULTS,
                    severity=Severity.MEDIUM,
                    message=(f"The {context} sets '{var_name}' to 'true'. {reason}"),
                    file=workflow.path,
                    line=line,
                    fix_suggestion=f"Remove '{var_name}' or set it to 'false'.",
                )
            )
