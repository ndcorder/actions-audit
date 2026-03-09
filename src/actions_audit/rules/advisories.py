"""Check action versions against known vulnerability advisories."""

from __future__ import annotations

from pathlib import Path

import yaml

from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow

ADVISORIES_FILE = Path(__file__).parent.parent / "advisories" / "data" / "advisories.yml"


def _load_advisories() -> list[dict]:
    if not ADVISORIES_FILE.exists():
        return []
    with open(ADVISORIES_FILE, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data if isinstance(data, list) else []


def _parse_version_tuple(v: str) -> tuple[int, ...] | None:
    """Try to parse a version string into a tuple of ints for comparison."""
    v = v.lstrip("v")
    parts = v.split(".")
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def _version_matches(ref: str, affected_versions: list[str]) -> bool:
    """Check if a ref matches any of the affected version patterns."""
    for pattern in affected_versions:
        if pattern.startswith("<="):
            threshold = _parse_version_tuple(pattern[2:])
            ref_tuple = _parse_version_tuple(ref)
            if threshold is not None and ref_tuple is not None:
                if ref_tuple <= threshold:
                    return True
            else:
                # Fall back to string comparison for non-semver
                if ref.lstrip("v") == pattern[2:].lstrip("v"):
                    return True
        elif pattern.startswith("<"):
            threshold = _parse_version_tuple(pattern[1:])
            ref_tuple = _parse_version_tuple(ref)
            if threshold is not None and ref_tuple is not None:
                if ref_tuple < threshold:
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
