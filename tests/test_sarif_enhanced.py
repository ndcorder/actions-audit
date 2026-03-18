"""Tests for enhanced SARIF output: rule metadata, severity mapping, fix suggestions."""

from __future__ import annotations

import json
from pathlib import Path

from actions_audit.formatters.sarif import SARIF_SEVERITY_MAP, format_sarif
from actions_audit.models import Finding, RuleID, Severity
from actions_audit.rule_metadata import RULE_METADATA


def _make_finding(
    rule_id: RuleID = RuleID.MUTABLE_TAG,
    severity: Severity = Severity.HIGH,
    message: str = "test",
    fix: str | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        file=Path("ci.yml"),
        line=10,
        fix_suggestion=fix,
    )


class TestSARIFRulesArray:
    def test_rules_included_in_output(self) -> None:
        findings = [_make_finding()]
        sarif = json.loads(format_sarif(findings))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1
        assert rules[0]["id"] == "mutable-tag"

    def test_rule_has_full_description(self) -> None:
        findings = [_make_finding()]
        sarif = json.loads(format_sarif(findings))
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        assert "fullDescription" in rule
        assert "text" in rule["fullDescription"]
        assert len(rule["fullDescription"]["text"]) > 10

    def test_rule_has_help_uri(self) -> None:
        findings = [_make_finding()]
        sarif = json.loads(format_sarif(findings))
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        assert "helpUri" in rule
        assert "actions-audit" in rule["helpUri"]
        assert "mutable-tag" in rule["helpUri"]

    def test_rule_has_tags(self) -> None:
        findings = [_make_finding()]
        sarif = json.loads(format_sarif(findings))
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        assert "properties" in rule
        assert "tags" in rule["properties"]
        assert "security" in rule["properties"]["tags"]

    def test_rule_short_description(self) -> None:
        findings = [_make_finding()]
        sarif = json.loads(format_sarif(findings))
        rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        expected = RULE_METADATA["mutable-tag"]["short"]
        assert rule["shortDescription"]["text"] == expected

    def test_deduplicated_rules(self) -> None:
        findings = [_make_finding(), _make_finding(message="another")]
        sarif = json.loads(format_sarif(findings))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1

    def test_multiple_rules(self) -> None:
        findings = [
            _make_finding(RuleID.MUTABLE_TAG, Severity.HIGH),
            _make_finding(RuleID.SCRIPT_INJECTION, Severity.HIGH),
        ]
        sarif = json.loads(format_sarif(findings))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 2
        rule_ids = {r["id"] for r in rules}
        assert rule_ids == {"mutable-tag", "script-injection"}

    def test_rule_index_in_results(self) -> None:
        findings = [
            _make_finding(RuleID.MUTABLE_TAG),
            _make_finding(RuleID.SCRIPT_INJECTION),
            _make_finding(RuleID.MUTABLE_TAG, message="second"),
        ]
        sarif = json.loads(format_sarif(findings))
        results = sarif["runs"][0]["results"]
        assert results[0]["ruleIndex"] == 0
        assert results[1]["ruleIndex"] == 1
        assert results[2]["ruleIndex"] == 0


class TestSARIFSeverityMapping:
    def test_critical_maps_to_error(self) -> None:
        assert SARIF_SEVERITY_MAP[Severity.CRITICAL] == "error"

    def test_high_maps_to_error(self) -> None:
        assert SARIF_SEVERITY_MAP[Severity.HIGH] == "error"

    def test_medium_maps_to_warning(self) -> None:
        assert SARIF_SEVERITY_MAP[Severity.MEDIUM] == "warning"

    def test_low_maps_to_note(self) -> None:
        assert SARIF_SEVERITY_MAP[Severity.LOW] == "note"

    def test_info_maps_to_note(self) -> None:
        assert SARIF_SEVERITY_MAP[Severity.INFO] == "note"

    def test_severity_in_sarif_output(self) -> None:
        findings = [_make_finding(severity=Severity.CRITICAL)]
        sarif = json.loads(format_sarif(findings))
        result = sarif["runs"][0]["results"][0]
        assert result["level"] == "error"

    def test_medium_severity_in_output(self) -> None:
        findings = [_make_finding(severity=Severity.MEDIUM)]
        sarif = json.loads(format_sarif(findings))
        result = sarif["runs"][0]["results"][0]
        assert result["level"] == "warning"


class TestSARIFFixSuggestions:
    def test_fix_suggestion_included(self) -> None:
        findings = [_make_finding(fix="Pin action to SHA hash")]
        sarif = json.loads(format_sarif(findings))
        result = sarif["runs"][0]["results"][0]
        assert "fixes" in result
        assert len(result["fixes"]) == 1
        assert result["fixes"][0]["description"]["text"] == "Pin action to SHA hash"
        assert "artifactChanges" in result["fixes"][0]

    def test_no_fix_when_none(self) -> None:
        findings = [_make_finding(fix=None)]
        sarif = json.loads(format_sarif(findings))
        result = sarif["runs"][0]["results"][0]
        assert "fixes" not in result

    def test_empty_results_valid_sarif(self) -> None:
        sarif = json.loads(format_sarif([]))
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["results"] == []
        assert sarif["runs"][0]["tool"]["driver"]["rules"] == []


class TestRuleMetadataCompleteness:
    def test_all_rule_ids_have_metadata(self) -> None:
        for rule_id in RuleID:
            assert rule_id.value in RULE_METADATA, f"Missing metadata for {rule_id.value}"

    def test_metadata_has_required_fields(self) -> None:
        for rule_id, meta in RULE_METADATA.items():
            assert "short" in meta, f"{rule_id} missing 'short'"
            assert "full" in meta, f"{rule_id} missing 'full'"
            assert "tags" in meta, f"{rule_id} missing 'tags'"
            assert "security" in meta["tags"], f"{rule_id} missing 'security' tag"
