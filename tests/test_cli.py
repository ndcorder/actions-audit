"""Tests for the CLI interface."""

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
