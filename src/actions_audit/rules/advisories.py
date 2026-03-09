"""Check action versions against known vulnerability advisories."""

from __future__ import annotations

from pathlib import Path

import yaml

from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow

ADVISORIES_FILE = Path(__file__).parent.parent / "advisories" / "data" / "advisories.yml"


def _load_advisories() -> list[dict]:
    if not ADVISORIES_FILE.exists():
        return []
    with open(ADVISORIES_FILE) as f:
        data = yaml.safe_load(f)
    return data if isinstance(data, list) else []


def _version_matches(ref: str, affected_versions: list[str]) -> bool:
    """Check if a ref matches any of the affected version patterns."""
    for pattern in affected_versions:
        if pattern.startswith("<="):
            # Simple version comparison: strip prefix 'v' and compare
            threshold = pattern[2:].lstrip("v")
            ref_clean = ref.lstrip("v")
            if ref_clean == threshold or ref_clean < threshold:
                return True
        elif pattern.startswith("<"):
            threshold = pattern[1:].lstrip("v")
            ref_clean = ref.lstrip("v")
            if ref_clean < threshold:
                return True
        elif ref == pattern or ref == f"v{pattern}" or ref.lstrip("v") == pattern.lstrip("v"):
            return True
    return False


def check(workflow: Workflow) -> list[Finding]:
    advisories = _load_advisories()
    if not advisories:
        return []

    findings: list[Finding] = []

    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            ref = ActionRef.parse(step.uses)
            if ref is None:
                continue

            for advisory in advisories:
                if advisory.get("action") != ref.full_name:
                    continue
                affected = advisory.get("affected_versions", [])
                if _version_matches(ref.ref, affected):
                    sev = Severity(advisory.get("severity", "high"))
                    findings.append(
                        Finding(
                            rule_id=RuleID.VULNERABLE_ACTION,
                            severity=sev,
                            message=(
                                f"Action '{ref.raw}' has a known vulnerability: "
                                f"{advisory.get('description', 'No description')}. "
                                f"CVE: {advisory.get('cve', 'N/A')}."
                            ),
                            file=workflow.path,
                            line=step.line,
                            action_ref=ref,
                            fix_suggestion=(
                                f"Update to {advisory.get('fixed_version', 'latest')}."
                            ),
                            metadata={"cve": advisory.get("cve"), "advisory": advisory},
                        )
                    )

    return findings
