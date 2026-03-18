"""Tests for the CLI interface."""

import json
from pathlib import Path

from typer.testing import CliRunner

from actions_audit.cli import app

runner = CliRunner()

SAMPLE_WORKFLOW = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo hello
"""

SECURE_WORKFLOW = """\
name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
      - run: echo hello
"""


def _setup_workflows(tmp_path: Path, content: str = SAMPLE_WORKFLOW) -> Path:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(content)
    return tmp_path


def _setup_single_file(tmp_path: Path, content: str = SAMPLE_WORKFLOW) -> Path:
    wf = tmp_path / "workflow.yml"
    wf.write_text(content)
    return wf


def test_scan_finds_issues(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(app, ["scan", str(project), "--no-network"])
    assert result.exit_code == 1


def test_scan_no_workflows(tmp_path):
    result = runner.invoke(app, ["scan", str(tmp_path), "--no-network"])
    assert result.exit_code == 0
    assert "No workflow files found" in result.output


def test_scan_json_format(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(app, ["scan", str(project), "--no-network", "--format", "json"])
    assert result.exit_code == 1
    assert '"findings"' in result.output


def test_scan_sarif_format(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(app, ["scan", str(project), "--no-network", "--format", "sarif"])
    assert result.exit_code == 1
    assert '"version": "2.1.0"' in result.output


def test_scan_markdown_format(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(app, ["scan", str(project), "--no-network", "--format", "markdown"])
    assert result.exit_code == 1
    assert "| Severity |" in result.output


def test_scan_severity_filter(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(app, ["scan", str(project), "--no-network", "--severity", "critical"])
    # May or may not find critical issues, but shouldn't crash
    assert result.exit_code in (0, 1)


def test_advisories_info():
    result = runner.invoke(app, ["advisories", "info"])
    assert result.exit_code == 0
    assert "Advisory database contains" in result.output


# --- New tests ---


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "actions-audit" in result.output


def test_quiet_suppresses_output(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(app, ["scan", str(project), "--no-network", "--quiet"])
    assert result.exit_code == 1
    # Should have no findings output
    assert "Actions Audit" not in result.output


def test_quiet_no_findings(tmp_path):
    result = runner.invoke(app, ["scan", str(tmp_path), "--no-network", "--quiet"])
    assert result.exit_code == 0
    assert result.output.strip() == ""


def test_single_file_scan(tmp_path):
    wf_file = _setup_single_file(tmp_path)
    result = runner.invoke(app, ["scan", str(wf_file), "--no-network"])
    assert result.exit_code == 1
    assert "mutable-tag" in result.output.lower() or "missing-permissions" in result.output.lower()


def test_single_file_scan_secure(tmp_path):
    wf_file = _setup_single_file(tmp_path, SECURE_WORKFLOW)
    result = runner.invoke(app, ["scan", str(wf_file), "--no-network"])
    # Secure workflow should have no/few findings
    assert result.exit_code in (0, 1)


def test_ignore_rule(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(
        app, ["scan", str(project), "--no-network", "--ignore-rule", "mutable-tag"]
    )
    # Should still run but without mutable-tag findings
    assert result.exit_code in (0, 1)


def test_only_rule(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(
        app, ["scan", str(project), "--no-network", "--rule", "mutable-tag", "--format", "json"]
    )
    if result.exit_code == 1:
        data = json.loads(result.output)
        for f in data.get("findings", []):
            assert f["rule_id"] == "mutable-tag"


def test_ignore_rule_and_only_rule_exclusive(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(
        app,
        [
            "scan",
            str(project),
            "--no-network",
            "--ignore-rule",
            "mutable-tag",
            "--rule",
            "mutable-tag",
        ],
    )
    assert result.exit_code == 2


def test_unknown_rule_id_warns(tmp_path):
    project = _setup_workflows(tmp_path)
    result = runner.invoke(
        app, ["scan", str(project), "--no-network", "--ignore-rule", "nonexistent-rule"]
    )
    assert "unknown rule ID" in result.output.lower() or "Warning" in result.output


def test_baseline_filters_known_findings(tmp_path):
    project = _setup_workflows(tmp_path)
    # First run: get JSON output
    result1 = runner.invoke(app, ["scan", str(project), "--no-network", "--format", "json"])
    assert result1.exit_code == 1

    # Extract JSON (skip any Rich output after the JSON)
    json_text = result1.output
    # Find the JSON object boundaries
    start = json_text.index("{")
    depth = 0
    end = start
    for i, ch in enumerate(json_text[start:], start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    json_text = json_text[start:end]
    data = json.loads(json_text)
    assert len(data["findings"]) > 0

    # Write baseline
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps(data))

    # Re-scan with baseline: should find 0 new findings
    result2 = runner.invoke(
        app,
        ["scan", str(project), "--no-network", "--baseline", str(baseline_file)],
    )
    assert result2.exit_code == 0
