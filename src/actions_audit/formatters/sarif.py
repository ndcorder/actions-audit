"""SARIF output formatter for GitHub Code Scanning integration."""

from __future__ import annotations

import json

from actions_audit.models import Finding, Severity
from actions_audit.rule_metadata import RULE_METADATA, get_rule_help_uri

SARIF_SEVERITY_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _build_rule(rule_id: str, level: str) -> dict:
    """Build a SARIF rule descriptor with metadata."""
    meta = RULE_METADATA.get(rule_id)
    rule: dict = {
        "id": rule_id,
        "name": rule_id.replace("-", " ").title().replace(" ", ""),
        "shortDescription": {"text": meta["short"] if meta else rule_id.replace("-", " ").title()},
        "defaultConfiguration": {"level": level},
        "helpUri": get_rule_help_uri(rule_id),
    }
    if meta:
        rule["fullDescription"] = {"text": meta["full"]}
        rule["properties"] = {"tags": meta["tags"]}
    return rule


def format_sarif(findings: list[Finding]) -> str:
    """Format findings as SARIF JSON."""
    rules: list[dict] = []
    results: list[dict] = []
    seen_rules: set[str] = set()
    rule_index: dict[str, int] = {}

    for f in findings:
        rule_id = f.rule_id.value
        level = SARIF_SEVERITY_MAP.get(f.severity, "note")

        if rule_id not in seen_rules:
            rule_index[rule_id] = len(rules)
            rules.append(_build_rule(rule_id, level))
            seen_rules.add(rule_id)

        result: dict = {
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": level,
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
            result["fixes"] = [
                {
                    "description": {"text": f.fix_suggestion},
                    "artifactChanges": [],
                }
            ]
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
