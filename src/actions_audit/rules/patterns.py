"""Detect risky workflow patterns."""

from __future__ import annotations

import re

from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow

INJECTION_PATTERN = re.compile(
    r"\$\{\{\s*github\.event\."
    r"(issue\.title|issue\.body|pull_request\.title|pull_request\.body"
    r"|comment\.body|review\.body|head_ref|commits\[.*?\]\.message"
    r"|commits\[.*?\]\.author\.name|pages\[.*?\]\.page_name)"
)

DANGEROUS_CONTEXTS = re.compile(r"\$\{\{\s*github\.event\.\S+\s*\}\}")


_SECURITY_ACTIONS = {
    "github/codeql-action",
    "ossf/scorecard-action",
    "aquasecurity/trivy-action",
    "snyk/actions",
    "actions/dependency-review-action",
    "securego/gosec",
    "returntocorp/semgrep",
}


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []
    _check_pr_target_checkout(workflow, findings)
    _check_script_injection(workflow, findings)
    _check_workflow_run_abuse(workflow, findings)
    _check_continue_on_error_security(workflow, findings)
    return findings


def _check_pr_target_checkout(workflow: Workflow, findings: list[Finding]) -> None:
    if "pull_request_target" not in workflow.trigger_events:
        return

    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            ref = ActionRef.parse(step.uses)
            if ref and ref.repo == "checkout":
                has_pr_ref = False
                for key, val in step.with_.items():
                    if key == "ref" and isinstance(val, str):
                        if "pull_request" in val or "head" in val or "github.event" in val:
                            has_pr_ref = True
                            break
                if has_pr_ref:
                    findings.append(
                        Finding(
                            rule_id=RuleID.PR_TARGET_CHECKOUT,
                            severity=Severity.CRITICAL,
                            message=(
                                "pull_request_target workflow checks out PR head code. "
                                "This allows arbitrary code execution from forks with access "
                                "to repository secrets."
                            ),
                            file=workflow.path,
                            line=step.line,
                            action_ref=ref,
                            fix_suggestion=(
                                "Use 'pull_request' trigger instead, or avoid checking out "
                                "the PR head ref in pull_request_target workflows."
                            ),
                        )
                    )


def _check_script_injection(workflow: Workflow, findings: list[Finding]) -> None:
    for job in workflow.jobs:
        for step in job.steps:
            if not step.run:
                continue
            for match in INJECTION_PATTERN.finditer(step.run):
                findings.append(
                    Finding(
                        rule_id=RuleID.SCRIPT_INJECTION,
                        severity=Severity.HIGH,
                        message=(
                            f"Script injection risk: '${{{{ github.event.{match.group(1)} }}}}' "
                            f"is used directly in a run command. An attacker could inject "
                            f"arbitrary commands via this input."
                        ),
                        file=workflow.path,
                        line=step.line,
                        fix_suggestion=(
                            "Pass the value through an environment variable instead of "
                            "interpolating it directly in the script."
                        ),
                    )
                )

            if not INJECTION_PATTERN.search(step.run) and DANGEROUS_CONTEXTS.search(step.run):
                for match in DANGEROUS_CONTEXTS.finditer(step.run):
                    findings.append(
                        Finding(
                            rule_id=RuleID.SCRIPT_INJECTION,
                            severity=Severity.MEDIUM,
                            message=(
                                f"Potential script injection: '{match.group(0)}' "
                                f"used in a run command. Review if this input is user-controlled."
                            ),
                            file=workflow.path,
                            line=step.line,
                            fix_suggestion=(
                                "Pass the value through an environment variable instead."
                            ),
                        )
                    )


def _check_workflow_run_abuse(workflow: Workflow, findings: list[Finding]) -> None:
    if "workflow_run" not in workflow.trigger_events:
        return

    on = workflow.on
    if isinstance(on, dict):
        wr = on.get("workflow_run", {})
        if isinstance(wr, dict):
            types = wr.get("types", [])
            if "completed" in types or not types:
                for job in workflow.jobs:
                    for step in job.steps:
                        if step.uses and "artifact" in step.uses.lower():
                            findings.append(
                                Finding(
                                    rule_id=RuleID.WORKFLOW_RUN_ABUSE,
                                    severity=Severity.HIGH,
                                    message=(
                                        "workflow_run triggered workflow downloads artifacts. "
                                        "Artifacts from untrusted PRs may contain malicious data."
                                    ),
                                    file=workflow.path,
                                    line=step.line,
                                    fix_suggestion=(
                                        "Validate artifact contents before using them. "
                                        "Do not execute scripts from downloaded artifacts."
                                    ),
                                )
                            )


def _check_continue_on_error_security(workflow: Workflow, findings: list[Finding]) -> None:
    for job in workflow.jobs:
        for step in job.steps:
            if not step.raw.get("continue-on-error"):
                continue
            if not step.uses:
                continue
            ref = ActionRef.parse(step.uses)
            if ref is None:
                continue
            if any(ref.full_name.startswith(sa) for sa in _SECURITY_ACTIONS):
                findings.append(
                    Finding(
                        rule_id=RuleID.CONTINUE_ON_ERROR_SECURITY,
                        severity=Severity.MEDIUM,
                        message=(
                            f"Security action '{ref.full_name}' has 'continue-on-error: true'. "
                            f"Security scan failures will not block the pipeline."
                        ),
                        file=workflow.path,
                        line=step.line,
                        action_ref=ref,
                        fix_suggestion=(
                            "Remove `continue-on-error` from security scanning steps "
                            "— failures should block the pipeline."
                        ),
                    )
                )
