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


class TestTextFormatter:
    def test_format_text_with_findings(self):
        output = format_findings(_sample_findings(), "text")
        assert "MUTABLE" in output or "mutable" in output.lower()
        assert "2 issue(s)" in output

    def test_format_text_no_findings(self):
        output = format_findings([], "text")
        assert "No issues found" in output


class TestJsonFormatter:
    def test_format_json_structure(self):
        output = format_findings(_sample_findings(), "json")
        data = json.loads(output)
        assert "findings" in data
        assert "total" in data
        assert data["total"] == 2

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
        assert data["total"] == 0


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

    def test_format_markdown_total(self):
        output = format_findings(_sample_findings(), "markdown")
        assert "2 issue(s)" in output
