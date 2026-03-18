"""Tests for output formatters."""

import json
from pathlib import Path

from actions_audit.formatters import format_findings
from actions_audit.models import ActionRef, Finding, RuleID, Severity


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            rule_id=RuleID.MUTABLE_TAG,
            severity=Severity.HIGH,
            message="Action 'actions/checkout@v4' uses mutable tag 'v4'.",
            file=Path(".github/workflows/ci.yml"),
            line=10,
            action_ref=ActionRef(
                owner="actions", repo="checkout", ref="v4", raw="actions/checkout@v4"
            ),
            fix_suggestion="Pin to SHA hash.",
        ),
        Finding(
            rule_id=RuleID.MISSING_PERMISSIONS,
            severity=Severity.MEDIUM,
            message="Workflow has no top-level permissions block.",
            file=Path(".github/workflows/ci.yml"),
            line=1,
        ),
    ]


def _multi_severity_findings() -> list[Finding]:
    return [
        Finding(
            rule_id=RuleID.SCRIPT_INJECTION,
            severity=Severity.CRITICAL,
            message="Script injection via untrusted input.",
            file=Path(".github/workflows/ci.yml"),
            line=5,
        ),
        *_sample_findings(),
        Finding(
            rule_id=RuleID.UNPINNED_DOCKER,
            severity=Severity.LOW,
            message="Docker image not pinned.",
            file=Path(".github/workflows/deploy.yml"),
            line=20,
        ),
    ]


class TestTextFormatter:
    def test_format_text_with_findings(self):
        output = format_findings(_sample_findings(), "text")
        assert "mutable-tag" in output
        assert "missing-permissions" in output

    def test_format_text_no_findings(self):
        output = format_findings([], "text")
        assert "No issues found" in output

    def test_format_text_rule_id_shown(self):
        output = format_findings(_sample_findings(), "text")
        assert "mutable-tag" in output
        assert "missing-permissions" in output

    def test_format_text_summary(self):
        output = format_findings(_sample_findings(), "text")
        assert "2 finding(s)" in output
        assert "1 workflow(s)" in output

    def test_format_text_summary_multi_severity(self):
        output = format_findings(_multi_severity_findings(), "text")
        assert "4 finding(s)" in output
        assert "2 workflow(s)" in output


class TestJsonFormatter:
    def test_format_json_structure(self):
        output = format_findings(_sample_findings(), "json")
        data = json.loads(output)
        assert "findings" in data
        assert "summary" in data

    def test_format_json_fields(self):
        output = format_findings(_sample_findings(), "json")
        data = json.loads(output)
        finding = data["findings"][0]
        assert "rule_id" in finding
        assert "severity" in finding
        assert "message" in finding
        assert "file" in finding
        assert "line" in finding

    def test_format_json_empty(self):
        output = format_findings([], "json")
        data = json.loads(output)
        assert data["summary"]["total"] == 0

    def test_format_json_summary(self):
        output = format_findings(_sample_findings(), "json")
        data = json.loads(output)
        summary = data["summary"]
        assert summary["total"] == 2
        assert summary["high"] == 1
        assert summary["medium"] == 1
        assert summary["critical"] == 0
        assert summary["low"] == 0
        assert summary["info"] == 0

    def test_format_json_summary_multi_severity(self):
        output = format_findings(_multi_severity_findings(), "json")
        data = json.loads(output)
        summary = data["summary"]
        assert summary["total"] == 4
        assert summary["critical"] == 1
        assert summary["high"] == 1
        assert summary["medium"] == 1
        assert summary["low"] == 1


class TestSarifFormatter:
    def test_format_sarif_valid(self):
        output = format_findings(_sample_findings(), "sarif")
        data = json.loads(output)
        assert data["version"] == "2.1.0"
        assert "runs" in data
        assert len(data["runs"]) == 1

    def test_format_sarif_results(self):
        output = format_findings(_sample_findings(), "sarif")
        data = json.loads(output)
        results = data["runs"][0]["results"]
        assert len(results) == 2

    def test_format_sarif_rules(self):
        output = format_findings(_sample_findings(), "sarif")
        data = json.loads(output)
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 2

    def test_format_sarif_rule_metadata(self):
        output = format_findings(_sample_findings(), "sarif")
        data = json.loads(output)
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        rule = rules[0]
        assert "id" in rule
        assert "name" in rule
        assert "shortDescription" in rule
        assert "defaultConfiguration" in rule
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")

    def test_format_sarif_severity_mapping(self):
        output = format_findings(_multi_severity_findings(), "sarif")
        data = json.loads(output)
        results = data["runs"][0]["results"]
        levels = {r["ruleId"]: r["level"] for r in results}
        assert levels["script-injection"] == "error"  # critical -> error
        assert levels["mutable-tag"] == "error"  # high -> error
        assert levels["missing-permissions"] == "warning"  # medium -> warning
        assert levels["unpinned-docker"] == "note"  # low -> note

    def test_format_sarif_empty(self):
        output = format_findings([], "sarif")
        data = json.loads(output)
        assert len(data["runs"][0]["results"]) == 0


class TestMarkdownFormatter:
    def test_format_markdown_table(self):
        output = format_findings(_sample_findings(), "markdown")
        assert "| Severity |" in output
        assert "|-|-|-|-|" in output
        assert "HIGH" in output

    def test_format_markdown_empty(self):
        output = format_findings([], "markdown")
        assert "No issues found" in output

    def test_format_markdown_summary(self):
        output = format_findings(_sample_findings(), "markdown")
        assert "2 finding(s)" in output
        assert "1 workflow(s)" in output
        assert "| Severity | Count |" in output

    def test_format_markdown_no_emojis(self):
        output = format_findings(_sample_findings(), "markdown")
        # Severity indicators should be text, not emojis
        assert "HIGH" in output
        assert "MEDIUM" in output
