"""SARIF output formatter for GitHub Code Scanning integration."""

from __future__ import annotations

import json

from actions_audit.models import Finding, Severity

SARIF_SEVERITY_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def format_sarif(findings: list[Finding]) -> str:
    """Format findings as SARIF JSON."""
    rules: list[dict] = []
    results: list[dict] = []
    seen_rules: set[str] = set()

    for f in findings:
        rule_id = f.rule_id.value
        if rule_id not in seen_rules:
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id.replace("-", " ").title().replace(" ", ""),
                    "shortDescription": {"text": rule_id.replace("-", " ").title()},
                    "defaultConfiguration": {"level": SARIF_SEVERITY_MAP.get(f.severity, "note")},
                }
            )
            seen_rules.add(rule_id)

        result: dict = {
            "ruleId": rule_id,
            "level": SARIF_SEVERITY_MAP.get(f.severity, "note"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file.as_posix()},
                        "region": {"startLine": max(f.line, 1)},
                    }
                }
            ],
        }
        if f.fix_suggestion:
            result["fixes"] = [{"description": {"text": f.fix_suggestion}, "artifactChanges": []}]
        results.append(result)

    sarif = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "actions-audit",
                        "version": "0.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
