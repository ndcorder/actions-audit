"""Detect risky workflow patterns."""

from __future__ import annotations

import re

from actions_audit.github_api import GitHubClient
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


# Full pattern to capture the entire `${{ github.event.xxx }}` expression
_FULL_INJECTION_EXPR = re.compile(
    r"\$\{\{\s*github\.event\."
    r"(issue\.title|issue\.body|pull_request\.title|pull_request\.body"
    r"|comment\.body|review\.body|head_ref|commits\[.*?\]\.message"
    r"|commits\[.*?\]\.author\.name|pages\[.*?\]\.page_name)"
    r"\s*\}\}"
)


def _expr_to_env_name(expr: str) -> str:
    short = expr
    if short.startswith("github.event."):
        short = short[len("github.event.") :]
    name = re.sub(r"[\.\[\]]", "_", short).strip("_").upper()
    name = re.sub(r"_+", "_", name)
    return name


def fix(
    content: str, findings: list[Finding], client: GitHubClient | None
) -> tuple[str, list[str]]:
    injection_findings = [f for f in findings if f.rule_id == RuleID.SCRIPT_INJECTION]
    if not injection_findings:
        return content, []

    lines = content.split("\n")
    changes: list[str] = []
    processed_lines: set[int] = set()

    for finding in injection_findings:
        target_line = finding.line - 1  # convert to 0-indexed
        if target_line in processed_lines:
            continue

        run_line_idx = _find_run_line(lines, target_line)
        if run_line_idx is None:
            continue

        run_content = _get_run_content(lines, run_line_idx)
        if not run_content:
            continue

        matches = list(_FULL_INJECTION_EXPR.finditer(run_content))
        if not matches:
            continue

        env_mappings: dict[str, str] = {}
        for m in matches:
            expr = m.group(1)
            env_name = _expr_to_env_name(expr)
            env_mappings[env_name] = m.group(0)

        step_start = _find_step_start(lines, run_line_idx)
        if step_start is None:
            continue
        step_indent = len(lines[step_start]) - len(lines[step_start].lstrip())
        prop_indent = " " * (step_indent + 2)

        run_end = _get_run_end(lines, run_line_idx)
        for i in range(run_line_idx, run_end + 1):
            for env_name, expr in env_mappings.items():
                lines[i] = lines[i].replace(expr, f"${env_name}")

        _add_env_to_step(lines, step_start, run_line_idx, prop_indent, env_mappings)

        processed_lines.add(target_line)
        for expr_name in env_mappings:
            for m in matches:
                if _expr_to_env_name(m.group(1)) == expr_name:
                    changes.append(f"Extracted github.event.{m.group(1)} to env var {expr_name}")
                    break

    if not changes:
        return content, []

    return "\n".join(lines), changes


def _find_run_line(lines: list[str], near: int) -> int | None:
    for i in range(max(0, near - 2), min(len(lines), near + 3)):
        stripped = lines[i].lstrip()
        if stripped.startswith("run:") or stripped.startswith("run :"):
            return i
    return None


def _get_run_content(lines: list[str], run_line_idx: int) -> str:
    parts = [lines[run_line_idx]]
    run_end = _get_run_end(lines, run_line_idx)
    for i in range(run_line_idx + 1, run_end + 1):
        parts.append(lines[i])
    return "\n".join(parts)


def _get_run_end(lines: list[str], run_line_idx: int) -> int:
    run_line = lines[run_line_idx]
    run_stripped = run_line.lstrip()
    run_indent = len(run_line) - len(run_stripped)

    if "|" in run_stripped.split(":", 1)[-1] or ">" in run_stripped.split(":", 1)[-1]:
        i = run_line_idx + 1
        while i < len(lines):
            if not lines[i].strip():
                i += 1
                continue
            line_indent = len(lines[i]) - len(lines[i].lstrip())
            if line_indent <= run_indent:
                break
            i += 1
        return i - 1
    return run_line_idx


def _find_step_start(lines: list[str], run_line_idx: int) -> int | None:
    for i in range(run_line_idx, -1, -1):
        stripped = lines[i].lstrip()
        if stripped.startswith("- "):
            return i
    return None


def _add_env_to_step(
    lines: list[str],
    step_start: int,
    run_line_idx: int,
    prop_indent: str,
    env_mappings: dict[str, str],
) -> None:
    step_end = _find_step_end(lines, step_start)
    step_indent = len(lines[step_start]) - len(lines[step_start].lstrip())

    existing_env_idx = None
    for i in range(step_start + 1, step_end + 1):
        stripped = lines[i].lstrip()
        line_indent = len(lines[i]) - len(lines[i].lstrip())
        if line_indent == step_indent + 2 and stripped.startswith("env:"):
            existing_env_idx = i
            break

    env_value_indent = prop_indent + "  "

    if existing_env_idx is not None:
        insert_at = existing_env_idx + 1
        while insert_at <= step_end and insert_at < len(lines):
            stripped = lines[insert_at].lstrip()
            line_indent = len(lines[insert_at]) - len(lines[insert_at].lstrip())
            if not stripped:
                insert_at += 1
                continue
            if line_indent <= step_indent + 2:
                break
            insert_at += 1
        for env_name, expr in env_mappings.items():
            lines.insert(insert_at, f"{env_value_indent}{env_name}: {expr}")
            insert_at += 1
    else:
        new_lines = [f"{prop_indent}env:"]
        for env_name, expr in env_mappings.items():
            new_lines.append(f"{env_value_indent}{env_name}: {expr}")
        for j, new_line in enumerate(new_lines):
            lines.insert(run_line_idx + j, new_line)


def _find_step_end(lines: list[str], step_start: int) -> int:
    step_indent = len(lines[step_start]) - len(lines[step_start].lstrip())
    for i in range(step_start + 1, len(lines)):
        stripped = lines[i].lstrip()
        if not stripped:
            continue
        line_indent = len(lines[i]) - len(lines[i].lstrip())
        if line_indent <= step_indent and stripped.startswith("- "):
            return i - 1
        if line_indent < step_indent:
            return i - 1
    return len(lines) - 1
