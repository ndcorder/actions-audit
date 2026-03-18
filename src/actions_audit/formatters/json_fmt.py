"""JSON output formatter."""

from __future__ import annotations

import json

from actions_audit.models import Finding, Severity


def format_json(findings: list[Finding]) -> str:
    """Format findings as JSON."""
    results = []
    for f in findings:
        entry: dict = {
            "rule_id": f.rule_id.value,
            "severity": f.severity.value,
            "message": f.message,
            "file": str(f.file),
            "line": f.line,
        }
        if f.action_ref:
            entry["action"] = f.action_ref.raw
        if f.fix_suggestion:
            entry["fix_suggestion"] = f.fix_suggestion
        results.append(entry)

    summary = {sev.value: 0 for sev in Severity}
    for f in findings:
        summary[f.severity.value] += 1
    summary["total"] = len(findings)

    return json.dumps({"findings": results, "summary": summary}, indent=2)
