"""Detect artifact poisoning risks from download-artifact followed by execution."""

from __future__ import annotations

import re

from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow

_EXEC_PATTERNS = re.compile(
    r"\./|bash\s|sh\s|chmod\s|source\s|python\s|node\s|perl\s|ruby\s|exec\s"
)


def check(workflow: Workflow) -> list[Finding]:
    findings: list[Finding] = []

    for job in workflow.jobs:
        download_steps: list[tuple[int, str]] = []

        for i, step in enumerate(job.steps):
            if step.uses:
                ref = ActionRef.parse(step.uses)
                if ref and ref.full_name == "actions/download-artifact":
                    path = step.with_.get("path", ".")
                    download_steps.append((i, str(path)))
                    continue

            if step.run and download_steps:
                for _, dl_path in download_steps:
                    if _references_download(step.run, dl_path):
                        findings.append(
                            Finding(
                                rule_id=RuleID.ARTIFACT_POISONING,
                                severity=Severity.HIGH,
                                message=(
                                    f"Step executes content after downloading artifacts "
                                    f"(download path: '{dl_path}'). "
                                    f"Downloaded artifacts may contain malicious code."
                                ),
                                file=workflow.path,
                                line=step.line,
                                fix_suggestion=(
                                    "Validate artifact contents before execution. "
                                    "Never run scripts directly from downloaded artifacts."
                                ),
                            )
                        )
                        break

    return findings


def _references_download(run_script: str, download_path: str) -> bool:
    if download_path != "." and download_path in run_script:
        return True
    if _EXEC_PATTERNS.search(run_script):
        return True
    return False
